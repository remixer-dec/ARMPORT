#!/usr/bin/env bash
# Read-only installed-fixture and contract probes plus rejected app-private copies.
set -euo pipefail

adb_bin="${ADB:-adb}"
package=com.armport.remote.worker
scratch=files/cd0-probe.so

if ! command -v "$adb_bin" >/dev/null 2>&1; then
  echo 'device_binding=UNAVAILABLE reason=ADB_MISSING' >&2
  exit 1
fi

package_paths=$("$adb_bin" shell pm path "$package" | tr -d '\r')
apk_path=$(printf '%s\n' "$package_paths" | sed -n 's/^package:\(.*\/base\.apk\)$/\1/p' | head -n 1)
if [[ -z "$apk_path" ]]; then
  echo 'device_binding=UNAVAILABLE reason=PACKAGE_PATH_MISSING' >&2
  exit 1
fi

lib_dir="${apk_path%/base.apk}/lib/arm"
fixture="$lib_dir/libarmport_fixture.so"
helper="$lib_dir/libarmport_worker_child.so"
alternate="$lib_dir/libarmport_worker_native.so"

cleanup() {
  "$adb_bin" shell run-as "$package" rm -f "$scratch" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

probe() {
  local mode="$1"
  local fixture_path="$2"
  local status
  if "$adb_bin" shell run-as "$package" "$helper" "$mode" "$fixture_path" >/dev/null; then
    status=0
  else
    status=$?
  fi
  printf '%s' "$status"
}

baseline_status=$(probe --probe "$fixture")
if [[ "$baseline_status" != 0 ]]; then
  echo "device_binding=FAIL gate=installed_baseline exit=$baseline_status"
  exit 2
fi

entry_status=$(probe --probe-entry-mismatch "$fixture")
if [[ "$entry_status" != 3 ]]; then
  echo "device_binding=FAIL gate=entry_mismatch exit=$entry_status"
  exit 2
fi

abi_status=$(probe --probe-abi-mismatch "$fixture")
if [[ "$abi_status" != 3 ]]; then
  echo "device_binding=FAIL gate=abi_version_mismatch exit=$abi_status"
  exit 2
fi

"$adb_bin" shell run-as "$package" cp "$fixture" "$scratch" >/dev/null
"$adb_bin" shell run-as "$package" dd if=/dev/zero "of=$scratch" bs=1 count=1 seek=0 conv=notrunc >/dev/null 2>&1
altered_status=$(probe --probe "$scratch")
if [[ "$altered_status" != 3 ]]; then
  echo "device_binding=FAIL gate=altered_bytes exit=$altered_status"
  exit 2
fi

"$adb_bin" shell run-as "$package" cp "$alternate" "$scratch" >/dev/null
alternate_status=$(probe --probe "$scratch")
if [[ "$alternate_status" != 3 ]]; then
  echo "device_binding=FAIL gate=alternate_library exit=$alternate_status"
  exit 2
fi

if ! "$adb_bin" shell run-as "$package" rm -f "$scratch" >/dev/null; then
  echo 'device_binding=FAIL gate=cleanup'
  exit 2
fi
trap - EXIT
echo 'device_binding=PASS baseline=0 entry_mismatch=3 abi_version_mismatch=3 altered_bytes=3 alternate_library=3 cleanup=PASS'
