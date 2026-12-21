#!/usr/bin/env bash
# Build the SR-C1 guest support image with the offline NDK r23 toolchain.
#
#   build.sh SOURCE_DIR REQUIRED_SYMBOLS OUTPUT_DIR
#
# REQUIRED_SYMBOLS is the ledger-derived export list written by
# `armport sr support-plan` (one symbol per line, sorted).  This script does
# toolchain work only: compile, dump symbol tables for the provider diff,
# generate the version script, link, and record toolchain identities.  All
# policy (provider diff, ELF audit, gates) lives in armport.sr_support.
set -euo pipefail

[ "$#" -eq 3 ] || { echo "usage: build.sh SOURCE_DIR REQUIRED_SYMBOLS OUTPUT_DIR" >&2; exit 2; }
SRC="$(cd "$1" && pwd)"
REQUIRED="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
OUT="$3"

NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TC="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
# The support image stands in for the guest-era libc: build at the lowest
# armeabi-v7a API level NDK r23 supports (the original APK declares 15).
API="${SR_SUPPORT_API:-16}"
TARGET="armv7a-linux-androideabi$API"
CLANG="$TC/bin/clang"
READELF="$TC/bin/llvm-readelf"
LLD="$TC/bin/ld.lld"

[ -x "$CLANG" ] || { echo "missing NDK clang: $CLANG" >&2; exit 1; }
[ -x "$READELF" ] || { echo "missing NDK llvm-readelf: $READELF" >&2; exit 1; }
[ -r "$REQUIRED" ] || { echo "missing required-symbol list: $REQUIRED" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "output directory must not exist: $OUT" >&2; exit 1; }

single_path() {
    local matches
    mapfile -t matches < <(compgen -G "$1" || true)
    [ "${#matches[@]}" -eq 1 ] || { echo "expected exactly one match for $1" >&2; exit 1; }
    printf '%s\n' "${matches[0]}"
}
BUILTINS="$(single_path "$TC/lib64/clang/*/lib/linux/libclang_rt.builtins-arm-android.a")"
UNWIND="$(single_path "$TC/lib64/clang/*/lib/linux/arm/libunwind.a")"

mapfile -t symbols < <(grep -v '^[[:space:]]*$' "$REQUIRED")
[ "${#symbols[@]}" -gt 0 ] || { echo "required-symbol list is empty" >&2; exit 1; }
for symbol in "${symbols[@]}"; do
    [[ "$symbol" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "invalid symbol: $symbol" >&2; exit 1; }
done
if ! printf '%s\n' "${symbols[@]}" | LC_ALL=C sort -c -u 2>/dev/null; then
    echo "required-symbol list must be sorted and unique" >&2
    exit 1
fi

mkdir -p "$OUT"
WORK="$OUT/work"
mkdir -p "$WORK"

CFLAGS=(
    "--target=$TARGET" -march=armv7-a -mfloat-abi=softfp -mfpu=vfpv3-d16 -marm
    -std=c11 -O2 -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections
    -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables
    -fno-exceptions -fno-common -Wall -Wextra -Werror -I"$SRC"
)
ASFLAGS=("--target=$TARGET" -march=armv7-a -mfloat-abi=softfp -marm -fPIC -Werror)
LDFLAGS=(
    "--target=$TARGET" -shared -nostdlib -fuse-ld=lld
    -Wl,-soname,libsr_guest_support.so
    -Wl,--version-script="$OUT/exports.map"
    -Wl,--no-undefined-version -Wl,-z,defs -Wl,--no-undefined
    -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
    -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096
    -Wl,--hash-style=both -Wl,--build-id=none
    -Wl,-Map="$OUT/link.map"
)
STUB_LDFLAGS=(
    "--target=$TARGET" -shared -nostdlib -fuse-ld=lld
    -Wl,--build-id=none -Wl,--hash-style=both
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
    -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096
)

{
    printf '{\n  global:\n'
    for symbol in "${symbols[@]}"; do printf '    %s;\n' "$symbol"; done
    printf '  local:\n    *;\n};\n'
} > "$OUT/exports.map"

"$CLANG" "${CFLAGS[@]}" -c "$SRC/shims.c" -o "$WORK/shims.o"
"$CLANG" "${ASFLAGS[@]}" -c "$SRC/aeabi_mem.S" -o "$WORK/aeabi_mem.o"

# The NDK libc/liblog linker stubs attach GNU symbol versions to imports.
# SR prelinks this image itself and resolves ordinary symbol names through its
# boundary ledger, so those version records are unnecessary and make the
# generic fail-closed module scanner reject the image. Temporary unversioned
# providers preserve the real SONAME dependencies without entering the output.
"$CLANG" "${ASFLAGS[@]}" -DSR_SUPPORT_STUB_LIBC \
    -c "$SRC/link_stubs.S" -o "$WORK/libc-link-stub.o"
"$CLANG" "${STUB_LDFLAGS[@]}" -Wl,-soname,libc.so \
    "$WORK/libc-link-stub.o" -o "$WORK/libc.so"
"$CLANG" "${ASFLAGS[@]}" -DSR_SUPPORT_STUB_LIBLOG \
    -c "$SRC/link_stubs.S" -o "$WORK/liblog-link-stub.o"
"$CLANG" "${STUB_LDFLAGS[@]}" -Wl,-soname,liblog.so \
    "$WORK/liblog-link-stub.o" -o "$WORK/liblog.so"

# Link both AD-6 archives even though every required symbol is a shim today:
# a future title may resolve a symbol from them, and the link map records
# which members (if any) were pulled.
"$CLANG" "${LDFLAGS[@]}" "$WORK/shims.o" "$WORK/aeabi_mem.o" \
    "$BUILTINS" "$UNWIND" "$WORK/libc.so" "$WORK/liblog.so" \
    -o "$OUT/libsr_guest_support.so"

"$READELF" --syms --wide "$WORK/shims.o" "$WORK/aeabi_mem.o" > "$OUT/symbols-shims.txt"
"$READELF" --syms --wide "$BUILTINS" > "$OUT/symbols-builtins.txt"
"$READELF" --syms --wide "$UNWIND" > "$OUT/symbols-libunwind.txt"

{
    printf 'ndk_revision=%s\n' "$(sed -n 's/^Pkg.Revision *= *//p' "$NDK/source.properties")"
    printf 'clang=%s\n' "$("$CLANG" --version | head -n 1)"
    printf 'lld=%s\n' "$("$LLD" --version | head -n 1)"
    printf 'target=%s\n' "$TARGET"
    printf 'builtins_archive=%s\n' "${BUILTINS#"$TC/"}"
    printf 'builtins_sha256=%s\n' "$(sha256sum "$BUILTINS" | cut -d' ' -f1)"
    printf 'libunwind_archive=%s\n' "${UNWIND#"$TC/"}"
    printf 'libunwind_sha256=%s\n' "$(sha256sum "$UNWIND" | cut -d' ' -f1)"
    printf 'link_stubs=unversioned-libc.so,unversioned-liblog.so\n'
    printf 'cflags=%s\n' "${CFLAGS[*]//$SRC/SRC}"
    printf 'asflags=%s\n' "${ASFLAGS[*]}"
    printf 'ldflags=%s\n' "$(printf '%s ' "${LDFLAGS[@]}" | sed "s#$OUT#OUT#g")"
} > "$OUT/toolchain.txt"

rm -rf "$WORK"
echo "built $OUT/libsr_guest_support.so (${#symbols[@]} required exports)"
