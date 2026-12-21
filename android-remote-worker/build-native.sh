#!/usr/bin/env bash
# Build the trusted ARM32 fixture, its fresh-process helper, and the JNI adapter.
# The toolchain path is configurable and all dependency resolution stays offline.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TC="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
API="${ANDROID_API:-24}"
CC="$TC/bin/armv7a-linux-androideabi${API}-clang"
CXX="$TC/bin/armv7a-linux-androideabi${API}-clang++"
A64CC="$TC/bin/aarch64-linux-android${API}-clang"
CPP="$ROOT/src/app/src/main/cpp"
if [ -n "${ARMPORT_SHARED_NATIVE_ROOT:-}" ]; then
  SHARED_NATIVE="$ARMPORT_SHARED_NATIVE_ROOT"
elif [ -d "$ROOT/../native/sr_oracle" ]; then
  SHARED_NATIVE="$ROOT/../native"
else
  SHARED_NATIVE="$ROOT/shared-native"
fi
OUT="$ROOT/src/app/src/main/jniLibs/armeabi-v7a"
C2_INPUT="${ARMPORT_C2_INPUT_ROOT:-$ROOT/c2-input}"
NM="$TC/bin/llvm-nm"
READELF="$TC/bin/llvm-readelf"
FIXTURE="$OUT/libarmport_fixture.so"
MANIFEST="$CPP/fixture_build_manifest.h"

[ -x "$CC" ] || { echo "missing ARM32 compiler: $CC" >&2; exit 1; }
[ -x "$CXX" ] || { echo "missing ARM32 C++ compiler: $CXX" >&2; exit 1; }
[ -x "$A64CC" ] || { echo "missing AArch64 compiler: $A64CC" >&2; exit 1; }
[ -x "$NM" ] || { echo "missing LLVM symbol reader: $NM" >&2; exit 1; }
[ -x "$READELF" ] || { echo "missing LLVM ELF reader: $READELF" >&2; exit 1; }
[ -r "$SHARED_NATIVE/sr_oracle/instance_oracle_abi.h" ] || {
  echo "missing shared SR oracle ABI: $SHARED_NATIVE/sr_oracle/instance_oracle_abi.h" >&2
  exit 1
}
[ -r "$SHARED_NATIVE/sr_vectors/sr_vectors.c" ] || {
  echo "missing shared SR vector generator: $SHARED_NATIVE/sr_vectors/sr_vectors.c" >&2
  exit 1
}
[ -r "$SHARED_NATIVE/sr_function/function_batch_abi.h" ] || {
  echo "missing shared SR function ABI: $SHARED_NATIVE/sr_function/function_batch_abi.h" >&2
  exit 1
}
[ -r "$SHARED_NATIVE/sr_guest_support/support_oracle_abi.h" ] &&
  [ -r "$SHARED_NATIVE/sr_guest_support/sr_guest_support_abi.h" ] || {
  echo "missing shared SR support ABI: $SHARED_NATIVE/sr_guest_support" >&2
  exit 1
}
[ -r "$SHARED_NATIVE/sr_image/loader_oracle_abi.h" ] || {
  echo "missing shared SR loader ABI: $SHARED_NATIVE/sr_image/loader_oracle_abi.h" >&2
  exit 1
}
for product_image in libfmodex.so libMBExpMobile.so; do
  [ -r "$C2_INPUT/$product_image" ] || {
    echo "missing SR-C2 product image: $C2_INPUT/$product_image" >&2
    exit 1
  }
done
# SR-C4 synthetic EH fixture (built and audited by tools/sr_c4_fixture_build.py).
[ -r "$C2_INPUT/libsr_c4_eh_fixture.so" ] || {
  echo "missing SR-C4 fixture image: $C2_INPUT/libsr_c4_eh_fixture.so" >&2
  exit 1
}
mkdir -p "$OUT"
mkdir -p "$ROOT/out"
cp "$C2_INPUT/libfmodex.so" "$OUT/libfmodex.so"
cp "$C2_INPUT/libMBExpMobile.so" "$OUT/libMBExpMobile.so"
cp "$C2_INPUT/libsr_c4_eh_fixture.so" "$OUT/libsr_c4_eh_fixture.so"

"$A64CC" -fPIE -pie -fuse-ld=lld -O2 -Wall -Wextra -Werror \
  "$CPP/sr_genymotion_probe.c" -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$ROOT/out/sr_genymotion_probe"

"$CC" -shared -fPIC -fuse-ld=lld -O2 -Wall -Wextra -Werror \
  -fvisibility=hidden -DANDROID -I"$CPP" \
  "$CPP/fixture.c" "$CPP/fixture_trampoline.S" \
  -Wl,--version-script,"$CPP/fixture.exports.map" \
  -Wl,-soname,libarmport_fixture.so,-z,relro,-z,now,-z,noexecstack \
  -o "$FIXTURE"

symbol_value() {
  "$NM" --defined-only --format=posix "$FIXTURE" | \
    awk -v symbol="$1" '$1 == symbol { print $3; found = 1 } END { if (!found) exit 1 }'
}

fixture_size="$(wc -c < "$FIXTURE")"
fixture_digest="$(sha256sum "$FIXTURE" | awk '{print $1}')"
entry_value="$(symbol_value armport_fixture_entry_v1)"
source_value="$(symbol_value armport_fixture_source_v1)"
sentinel_value="$(symbol_value armport_fixture_return_sentinel_v1)"
digest_bytes="$(printf '%s' "$fixture_digest" | sed 's/../0x&,/g')"
{
  printf '%s\n' '#pragma once' '#include <stdint.h>'
  printf '#define ARMPORT_FIXTURE_FILE_SIZE UINT64_C(%s)\n' "$fixture_size"
  printf '#define ARMPORT_FIXTURE_ENTRY_VADDR UINTPTR_C(0x%s)\n' "$entry_value"
  printf '#define ARMPORT_FIXTURE_SOURCE_VADDR UINTPTR_C(0x%s)\n' "$source_value"
  printf '#define ARMPORT_FIXTURE_SENTINEL_VADDR UINTPTR_C(0x%s)\n' "$sentinel_value"
  printf 'static constexpr uint8_t ARMPORT_FIXTURE_SHA256[32] = {%s};\n' "$digest_bytes"
  printf 'static constexpr char ARMPORT_FIXTURE_BUILD_ID[] = "sha256:%s";\n' "$fixture_digest"
} > "$MANIFEST.pending"
mv "$MANIFEST.pending" "$MANIFEST"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -I"$CPP" \
  "$CPP/worker_child.cpp" "$CPP/sha256.cpp" -ldl \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_worker_child.so"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  "$CPP/sr_env_child.cpp" \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_sr_env_child.so"

"$CC" -std=c11 -fPIE -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$SHARED_NATIVE/sr_vectors" -I"$SHARED_NATIVE/sr_form_exec" \
  -c "$SHARED_NATIVE/sr_vectors/sr_vectors.c" \
  -o "$ROOT/out/sr_vectors_armv7.o"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$CPP" -I"$SHARED_NATIVE/sr_oracle" -I"$SHARED_NATIVE/sr_vectors" \
  -I"$SHARED_NATIVE/sr_form_exec" \
  "$CPP/instance_oracle.cpp" \
  "$CPP/sha256.cpp" "$ROOT/out/sr_vectors_armv7.o" \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_instance_oracle.so"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$CPP" -I"$SHARED_NATIVE/sr_function" -I"$SHARED_NATIVE/sr_oracle" \
  -I"$SHARED_NATIVE/sr_vectors" \
  -I"$SHARED_NATIVE/sr_form_exec" \
  "$CPP/function_oracle.cpp" "$ROOT/out/sr_vectors_armv7.o" \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_function_oracle.so"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$CPP" -I"$SHARED_NATIVE/sr_guest_support" \
  "$CPP/support_oracle.cpp" "$CPP/sha256.cpp" -ldl \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_support_oracle.so"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$CPP" -I"$SHARED_NATIVE/sr_image" \
  "$CPP/loader_oracle.cpp" "$CPP/sha256.cpp" -ldl \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_loader_oracle.so"

"$CXX" -std=c++17 -fPIE -pie -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -I"$CPP" "$CPP/eh_reference.cpp" "$CPP/sha256.cpp" -ldl \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  -o "$OUT/libarmport_eh_reference.so"

"$CXX" -std=c++17 -shared -fPIC -fuse-ld=lld -static-libstdc++ \
  -O2 -fvisibility=hidden -Wall -Wextra -Werror \
  -DANDROID -I"$CPP" -I"$SHARED_NATIVE/sr_oracle" \
  -I"$SHARED_NATIVE/sr_function" -I"$SHARED_NATIVE/sr_guest_support" \
  -I"$SHARED_NATIVE/sr_image" \
  -I"$SHARED_NATIVE/sr_vectors" -I"$SHARED_NATIVE/sr_form_exec" \
  "$CPP/native_worker.cpp" "$CPP/sha256.cpp" -ldl -llog \
  -Wl,-soname,libarmport_worker_native.so \
  -o "$OUT/libarmport_worker_native.so"

mapfile -t fixture_exports < <(
  "$NM" -D --defined-only --format=posix "$FIXTURE" | awk '{ sub(/@@.*/, "", $1); print $1 }'
)
[ "${#fixture_exports[@]}" -eq 1 ] && [ "${fixture_exports[0]}" = armport_fixture_entry_v1 ] || {
  echo "fixture export allowlist check failed" >&2
  exit 1
}
[ "$("$READELF" -h "$OUT/libarmport_worker_child.so" | awk '/Type:/{print $2; exit}')" = DYN ] || {
  echo "worker child is not a position-independent executable" >&2
  exit 1
}
[ "$("$READELF" -l "$OUT/libarmport_worker_child.so" | awk '/Requesting program interpreter/{print $NF}' | tr -d ']')" = /system/bin/linker ] || {
  echo "worker child has an unexpected program interpreter" >&2
  exit 1
}
for native_binary in "$FIXTURE" "$OUT/libarmport_worker_child.so" \
  "$OUT/libarmport_sr_env_child.so" "$OUT/libarmport_instance_oracle.so" \
  "$OUT/libarmport_function_oracle.so" "$OUT/libarmport_support_oracle.so" \
  "$OUT/libarmport_loader_oracle.so" "$OUT/libarmport_eh_reference.so" \
  "$OUT/libarmport_worker_native.so"; do
  stack_flags="$("$READELF" -W -l "$native_binary" | awk '/GNU_STACK/{print $7; exit}')"
  case "$stack_flags" in
    *E*) echo "native executable stack is forbidden" >&2; exit 1 ;;
  esac
done

echo "built ARM32 fixture, execution helpers, SR oracle, and worker adapter in $OUT"
