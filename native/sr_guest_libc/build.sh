#!/usr/bin/env bash
# Build the listed 32-bit system functions as a translated guest dependency.
set -euo pipefail
[ "$#" -eq 3 ] || { echo 'usage: build.sh SOURCE_DIR EXPORT_LIST OUTPUT_DIR' >&2; exit 2; }
SRC="$(cd "$1" && pwd)"
EXPORTS="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
OUT="$3"
NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TC="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
[ ! -e "$OUT" ] || { echo 'output already exists' >&2; exit 1; }
[ -s "$EXPORTS" ] || { echo 'the export list is empty' >&2; exit 1; }
if grep -qvE '^[A-Za-z_][A-Za-z0-9_]*$' "$EXPORTS"; then echo 'invalid export list' >&2; exit 1; fi
mkdir -p "$OUT/work"
common=(--target=armv7a-linux-androideabi16 -march=armv7-a -mfloat-abi=softfp
  -mfpu=vfpv3-d16 -marm -fPIC -fno-stack-protector)
objects=()
for source in "$SRC"/*.c; do
  name="$(basename "$source" .c)"
  # Without -fno-builtin the compiler turns these functions into calls to themselves.
  "$TC/bin/clang" "${common[@]}" -std=c11 -D_GNU_SOURCE -O2 -fno-builtin -fno-common \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections \
    -fdata-sections -Wall -Wextra -Werror -c "$source" -o "$OUT/work/$name.o"
  objects+=("$OUT/work/$name.o")
done
{ echo '{ global:'; sed 's/$/;/' "$EXPORTS"; echo 'local: *; };'; } > "$OUT/exports.map"
# System functions stay undefined; the audit checks each one against the import contracts.
"$TC/bin/clang" "${common[@]}" -shared -nostdlib -fuse-ld=lld \
  -Wl,-soname,libc32.so -Wl,--version-script="$OUT/exports.map" \
  -Wl,--no-undefined-version,--unresolved-symbols=ignore-all,--gc-sections \
  -Wl,-z,relro,-z,now,-z,noexecstack -Wl,-z,max-page-size=4096,-z,common-page-size=4096 \
  -Wl,--hash-style=both,--build-id=none "${objects[@]}" -o "$OUT/libc32.so"
"$TC/bin/clang" --version > "$OUT/toolchain.txt"
rm -r "$OUT/work"
echo "built $(wc -l < "$EXPORTS") 32-bit system functions"
