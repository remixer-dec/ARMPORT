#!/usr/bin/env bash
# Run on the remote builder after installation; verify bytes before live entry.
set -euo pipefail
[[ "$#" -eq 4 || "$#" -eq 5 ]] || { echo 'usage: capture-m1-android.sh ADB_HOST SERIAL BUILT_LIBRARIES NEW_OUTPUT [EXPECTED_APK]' >&2; exit 2; }
server=$1
serial=$2
libraries=$3
output=$4
package=com.taleworlds.mbwarband
sdk=${ANDROID_SDK_ROOT:-/opt/android-sdk}
adb_cmd=("$sdk/platform-tools/adb" -H "$server" -s "$serial")
# ADB shell must not consume a script streamed over SSH stdin.
device_adb() { timeout 45 "${adb_cmd[@]}" "$@" </dev/null; }
[ ! -e "$output" ] || { echo 'SR_E4_CAPTURE_OUTPUT_EXISTS' >&2; exit 2; }
mkdir -p "$output"
device_adb shell dumpsys package "$package" > "$output/package.txt"
awk '/primaryCpuAbi=|versionCode=|dataDir=|lastUpdateTime=/' "$output/package.txt"
grep -q 'primaryCpuAbi=arm64-v8a' "$output/package.txt" || { echo 'SR_E4_ABI_GATE_FAILED' >&2; exit 1; }
if [ "$#" -eq 5 ]; then
  installed_apk=$(device_adb shell pm path "$package" | tr -d '\r' | awk '/^package:.*\/base.apk$/ { print substr($0,9); exit }')
  [ -n "$installed_apk" ] || { echo 'SR_E4_BASE_APK_MISSING' >&2; exit 1; }
  device_adb pull "$installed_apk" "$output/installed.apk" > "$output/pull-installed-apk.txt" 2>&1
  cmp -s "$output/installed.apk" "$5" || { echo 'SR_E4_INSTALLED_APK_DIFFERS' >&2; exit 1; }
  echo 'installed_apk=PASS'
fi
native_dir=$(awk '/legacyNativeLibraryDir=/{line=$0; sub(/\r$/,"",line); print substr(line,index(line,"=")+1); exit}' "$output/package.txt")
# APK install paths contain '=' characters. Preserve the complete path.
native_dir=${native_dir%$'\r'}
[ -n "$native_dir" ] || { echo 'SR_E4_NATIVE_DIRECTORY_MISSING' >&2; exit 1; }
for lib in libMBExpMobile.so libfmodex.so; do
  device_adb pull "$native_dir/arm64/$lib" "$output/$lib" > "$output/pull-$lib.txt" 2>&1
  cmp -s "$output/$lib" "$libraries/$lib" || { echo "SR_E4_INSTALLED_BYTES_DIFFER lib=$lib" >&2; exit 1; }
done
echo 'installed_libraries=PASS'
device_adb shell am force-stop "$package"
stamp=$(device_adb shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
# Preserve timeout/failure as evidence; an Activity Manager success is not M1.
set +e
timeout 35 "${adb_cmd[@]}" shell am start -W -n "$package/.MBNativeActivity" </dev/null > "$output/am-start.txt" 2>&1
start_status=$?
set -e
echo "am_start_exit=$start_status" > "$output/capture-status.tsv"
sleep 3
device_adb logcat -d -v threadtime -T "$stamp" > "$output/logcat.txt"
if grep -Eq 'SR-REPORT fatal|JNI DETECTED|Fatal signal' "$output/logcat.txt"; then
  device_adb shell am force-stop "$package"
  echo 'capture_stop=FIRST_RUNTIME_FAILURE' >> "$output/capture-status.tsv"
fi
device_adb shell dumpsys activity activities > "$output/activity.txt"
cat "$output/am-start.txt"
grep -E 'armport-sr|JNI DETECTED|Fatal signal|ANativeActivity|android_main' "$output/logcat.txt" > "$output/logcat-filtered.txt" || true
head -45 "$output/logcat-filtered.txt"
echo 'sr-e4-capture=RECORDED milestone=REQUIRES_REVIEW'
