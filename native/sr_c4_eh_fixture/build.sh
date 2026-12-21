#!/usr/bin/env bash
# Build the SR-C4 synthetic EH/returns_twice fixture with the offline NDK r23.
#
#   build.sh SOURCE_DIR LIBFMODEX OUTPUT_DIR
#
# LIBFMODEX is the canonical product libfmodex.so: the fixture imports the
# EHABI unwinder from it, exactly as libMBExpMobile.so does.  Toolchain work
# only; the import/export/member audit lives in tools/sr_c4_fixture_build.py.
set -euo pipefail

[ "$#" -eq 3 ] || { echo "usage: build.sh SOURCE_DIR LIBFMODEX OUTPUT_DIR" >&2; exit 2; }
SRC="$(cd "$1" && pwd)"
FMODEX="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
OUT="$3"

NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TC="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
API=24
TARGET="armv7a-linux-androideabi$API"
CLANG="$TC/bin/clang"
CLANGXX="$TC/bin/clang++"
READELF="$TC/bin/llvm-readelf"
LLD="$TC/bin/ld.lld"
SYSROOT_LIB="$TC/sysroot/usr/lib/arm-linux-androideabi"

[ -x "$CLANGXX" ] || { echo "missing NDK clang++: $CLANGXX" >&2; exit 1; }
[ -r "$FMODEX" ] || { echo "missing libfmodex.so: $FMODEX" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "output directory must not exist: $OUT" >&2; exit 1; }

single_path() {
    local matches
    mapfile -t matches < <(compgen -G "$1" || true)
    [ "${#matches[@]}" -eq 1 ] || { echo "expected exactly one match for $1" >&2; exit 1; }
    printf '%s\n' "${matches[0]}"
}
BUILTINS="$(single_path "$TC/lib64/clang/*/lib/linux/libclang_rt.builtins-arm-android.a")"
UNWIND="$(single_path "$TC/lib64/clang/*/lib/linux/arm/libunwind.a")"
CXXABI_SRC="$NDK/sources/cxx-stl/llvm-libc++abi"
AR="$TC/bin/llvm-ar"
# The NDK's prebuilt libc++abi.a is Thumb-2 with NEON; the product images are
# ~95% A32 with almost no T32, so the same r23 sources are rebuilt for ARM
# state and VFPv3-D16 (no NEON block copies) with the NDK's flags
# (sources/cxx-stl/llvm-libc++abi/Android.mk), except one: the unwinder is
# libgcc's (from libfmodex.so), so LIBCXXABI_USE_LLVM_UNWINDER stays undefined.
# Only then does the personality store the UCB address in VRS r12, which
# libgcc's _Unwind_GetLanguageSpecificData reads.
CXXABI_SOURCES=(
    abort_message cxa_aux_runtime cxa_default_handlers cxa_demangle
    cxa_exception cxa_exception_storage cxa_guard cxa_handlers
    cxa_personality cxa_thread_atexit cxa_unexpected cxa_vector cxa_virtual
    fallback_malloc private_typeinfo stdlib_exception stdlib_new_delete
    stdlib_stdexcept stdlib_typeinfo
)
CXXABI_FLAGS=(
    "--target=$TARGET" -marm -mfpu=vfpv3-d16 -O2 -DNDEBUG -fPIC -frtti -fexceptions
    -ffunction-sections -fdata-sections -std=c++11 -Wno-unknown-attributes -DHAS_THREAD_LOCAL
    -D__STDC_FORMAT_MACROS
    -D_LIBCXXABI_BUILDING_LIBRARY -D_LIBCPP_BUILDING_LIBRARY
    -I"$CXXABI_SRC/include"
    -ffile-prefix-map="$NDK"=NDK
)

# Intermediates stay in the (fresh, never fetched) build directory.
WORK="$SRC/work"
[ ! -e "$WORK" ] || { echo "work directory must not exist: $WORK" >&2; exit 1; }
mkdir -p "$OUT" "$WORK"

CXXFLAGS=(
    "--target=$TARGET" -marm -mfpu=vfpv3-d16 -std=c++17 -O2 -fPIC -fexceptions -fvisibility=hidden
    -Wall -Wextra -Werror -ffile-prefix-map="$SRC"=SRC
)
ASFLAGS=("--target=$TARGET" -fPIC -Werror)
# libfmodex.so precedes the builtins and libunwind archives, so every
# _Unwind_* reference binds to fmodex's exported unwinder (the audit fails if
# any libunwind member is pulled).
LDFLAGS=(
    "--target=$TARGET" -shared -nostdlib -fuse-ld=lld
    -Wl,-soname,libsr_c4_eh_fixture.so
    -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,--strip-debug
    -Wl,-z,defs -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
    -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096
    -Wl,--hash-style=both -Wl,--build-id=none
    -Wl,-Map="$OUT/link.map"
)
STUB_LDFLAGS=(
    "--target=$TARGET" -shared -nostdlib -fuse-ld=lld
    -Wl,--build-id=none -Wl,--hash-style=both -Wl,-z,noexecstack
)

"$CLANGXX" "${CXXFLAGS[@]}" -c "$SRC/fixture.cpp" -o "$WORK/fixture.o"
"$CLANG" "${ASFLAGS[@]}" -c "$SRC/aeabi_clear.S" -o "$WORK/aeabi_clear.o"
for name in "${CXXABI_SOURCES[@]}"; do
    "$CLANGXX" "${CXXABI_FLAGS[@]}" -c "$CXXABI_SRC/src/$name.cpp" -o "$WORK/cxxabi-$name.o"
done
objects=()
for name in "${CXXABI_SOURCES[@]}"; do objects+=("$WORK/cxxabi-$name.o"); done
"$AR" rcsD "$WORK/libc++abi-arm.a" "${objects[@]}"
"$CLANG" "${ASFLAGS[@]}" -c "$SRC/link_stubs.S" -o "$WORK/libc-link-stub.o"
"$CLANG" "${STUB_LDFLAGS[@]}" -Wl,-soname,libc.so "$WORK/libc-link-stub.o" -o "$WORK/libc.so"

"$CLANGXX" "${LDFLAGS[@]}" "$WORK/fixture.o" "$WORK/aeabi_clear.o" \
    "$WORK/libc++abi-arm.a" "$FMODEX" "$WORK/libc.so" "$BUILTINS" "$UNWIND" \
    -o "$OUT/libsr_c4_eh_fixture.so"

{
    printf 'ndk_revision=%s\n' "$(sed -n 's/^Pkg.Revision *= *//p' "$NDK/source.properties")"
    printf 'clang=%s\n' "$("$CLANG" --version | head -n 1)"
    printf 'lld=%s\n' "$("$LLD" --version | head -n 1)"
    printf 'target=%s\n' "$TARGET"
    printf 'libcxxabi_sources_sha256=%s\n' "$(cd "$CXXABI_SRC" && cat src/*.cpp src/*.h | sha256sum | cut -d' ' -f1)"
    printf 'libcxxabi_flags=%s\n' "$(printf '%s ' "${CXXABI_FLAGS[@]}" | sed "s#$NDK#NDK#g")"
    printf 'builtins_sha256=%s\n' "$(sha256sum "$BUILTINS" | cut -d' ' -f1)"
    printf 'libunwind_sha256=%s\n' "$(sha256sum "$UNWIND" | cut -d' ' -f1)"
    printf 'libfmodex_sha256=%s\n' "$(sha256sum "$FMODEX" | cut -d' ' -f1)"
    printf 'cxxflags=%s\n' "${CXXFLAGS[*]//$SRC/SRC}"
    printf 'ldflags=%s\n' "$(printf '%s ' "${LDFLAGS[@]}" | sed "s#$OUT#OUT#g")"
} > "$OUT/toolchain.txt"
"$READELF" --dyn-syms --wide "$OUT/libsr_c4_eh_fixture.so" > "$OUT/dynsyms.txt"

echo "built $OUT/libsr_c4_eh_fixture.so"
