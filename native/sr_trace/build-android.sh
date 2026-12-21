#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
GENERATED="${1:?usage: build-android.sh GENERATED_DIR OUTPUT_DIR}"
OUTPUT="${2:?usage: build-android.sh GENERATED_DIR OUTPUT_DIR}"
NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
API="${ANDROID_API:-24}"
CC="$TOOLCHAIN/bin/armv7a-linux-androideabi${API}-clang"
READELF="$TOOLCHAIN/bin/llvm-readelf"
NM="$TOOLCHAIN/bin/llvm-nm"

[ -x "$CC" ] || { echo "missing ARM32 NDK compiler: $CC" >&2; exit 1; }
[ -r "$GENERATED/sr_e1_generated.c" ] && [ -r "$GENERATED/sr_e1_generated.S" ] || {
  echo "missing generated SR-E1 kit: $GENERATED" >&2; exit 1;
}
mkdir -p "$OUTPUT"
"$CC" -std=c11 -shared -fPIC -fuse-ld=lld -O2 -g0 \
  -march=armv7-a -mfpu=neon -mfloat-abi=softfp \
  -fvisibility=hidden -Wall -Wextra -Werror \
  -I"$ROOT" -I"$GENERATED" \
  "$ROOT/sr_e1_trace.c" "$ROOT/sr_e1_observe.c" "$ROOT/sr_e2_payload_capture.c" "$ROOT/sr_e1_gl_diagnostic.c" \
  "$GENERATED/sr_e1_generated.c" "$GENERATED/sr_e1_generated.S" \
  -ldl -landroid -llog \
  -Wl,--version-script,"$ROOT/sr_e1.exports.map" \
  -Wl,--no-undefined,-soname,libsr_e1_trace.so,-z,relro,-z,now,-z,noexecstack \
  -o "$OUTPUT/libsr_e1_trace.so"

mapfile -t exports < <("$NM" -D --defined-only --format=posix "$OUTPUT/libsr_e1_trace.so" | awk '{sub(/@@.*/,"",$1); print $1}')
[ "${#exports[@]}" -eq 1 ] && [ "${exports[0]}" = ANativeActivity_onCreate ] || {
  echo "SR-E1 export allowlist check failed" >&2; exit 1;
}
"$READELF" -h "$OUTPUT/libsr_e1_trace.so" | grep -q 'Class:.*ELF32' || {
  echo "SR-E1 shim is not ELF32" >&2; exit 1;
}
"$READELF" -d "$OUTPUT/libsr_e1_trace.so" | grep -q 'SONAME.*libsr_e1_trace.so' || {
  echo "SR-E1 shim SONAME mismatch" >&2; exit 1;
}
if "$NM" -D --undefined-only --format=posix "$OUTPUT/libsr_e1_trace.so" | awk '{print $1}' | grep -q '^sr_e1_'; then
  echo "SR-E1 shim has an unresolved internal symbol" >&2
  exit 1
fi
echo "sr-e1-build=PASS imports=$(awk '/sr_e1_meta_count =/{value=$5; gsub(/[^0-9]/,"",value); print value}' "$GENERATED/sr_e1_generated.c") exports=1"
