#!/usr/bin/env bash
# Exercise native payload ownership on the host, or compile for an ARM32 device.
set -euo pipefail
worker_root=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$worker_root/.." && pwd)
test_tmp=$(mktemp -d "${TMPDIR:-/tmp}/armport-payload.XXXXXX")
trap 'rm -rf "$test_tmp"' EXIT
# The included worker translation unit requires its build label. This host
# test executes no fixture or readiness code and supplies no artifact identity.
printf '%s\n' '#pragma once' '#define ARMPORT_FIXTURE_BUILD_ID "host-payload-test-only"' > "$test_tmp/fixture_build_manifest.h"
includes=(-I"$test_tmp")
native_root="$root/native"
if [ "${1:-}" = --android ]; then
  [ "$#" -eq 1 ] || { echo "usage: $0 [--android]" >&2; exit 2; }
  test_ndk="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
  test_cxx="$test_ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/armv7a-linux-androideabi24-clang++"
  native_root="${ARMPORT_SHARED_NATIVE_ROOT:-$worker_root/shared-native}"
  flags=(-O2 -static-libstdc++ -fuse-ld=lld)
  mkdir -p "$worker_root/out"
  test_binary="$worker_root/out/native-payload-tests"
else
  [ "$#" -eq 0 ] || { echo "usage: $0 [--android]" >&2; exit 2; }
  test_java_home=${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}
  includes+=(-I"$test_java_home/include" -I"$test_java_home/include/linux")
  test_cxx="${CXX:-g++}"
  flags=(-O1 -g -fsanitize=address,undefined)
  test_binary="$test_tmp/payload-tests"
fi
for component in sr_function sr_oracle sr_guest_support sr_image sr_vectors sr_form_exec; do
  includes+=(-I"$native_root/$component")
done
"$test_cxx" -std=c++17 "${flags[@]}" \
  -ffunction-sections -fdata-sections "${includes[@]}" \
  "$worker_root/src/app/src/test/cpp/native_payload_tests.cpp" \
  "$worker_root/src/app/src/main/cpp/sha256.cpp" \
  -Wl,--gc-sections -ldl -pthread -o "$test_binary"
if [ "${1:-}" = --android ]; then
  echo "native_payload_android=COMPILED binary=$test_binary"
else
  "$test_binary"
fi
