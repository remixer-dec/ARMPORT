#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: build-c5r-android.sh NDK_ROOT INPUT_KIT NEW_OUTPUT_DIR" >&2
    exit 64
fi

ndk_root=$1
input=$2
output=$3
toolchain=$ndk_root/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang

if [ ! -x "$clang" ]; then
    echo "SR_C5R_ANDROID_TOOLCHAIN_MISSING" >&2
    exit 2
fi
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' \
    "$ndk_root/source.properties" | head -n 1)
case "$revision" in
    23.*) ;;
    *) echo "SR_C5R_ANDROID_NDK_NOT_R23" >&2; exit 2 ;;
esac
if [ -e "$output" ]; then
    echo "SR_C5R_ANDROID_OUTPUT_EXISTS" >&2
    exit 2
fi

mkdir -p "$output/embedded" "$output/extracted"
common="-shared -nostdlib++ -fuse-ld=lld -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none"

"$clang" $common -Wl,-soname,libfmodex.so \
    -Wl,--version-script="$input/c5r_fmod_embedded.map" \
    "$input/c5r_translated_fmod.o" "$input/c5r_translated_support.o" \
    "$input/c5r_fmod.o" \
    -Wl,--whole-archive "$input/libsr_runtime.a" "$input/libsr_stubs.a" \
    -Wl,--no-whole-archive -llog -ldl -o "$output/embedded/libfmodex.so"
"$clang" $common -Wl,-soname,libMBExpMobile.so \
    -Wl,--version-script="$input/c5r_mb.map" \
    "$input/c5r_translated_mb.o" "$input/c5r_mb.o" \
    -Wl,--whole-archive "$input/libsr_stubs.a" "$input/libsr_lookup_forwarders.a" \
    -Wl,--no-whole-archive -L"$output/embedded" -Wl,--no-as-needed \
    -l:libfmodex.so -o "$output/embedded/libMBExpMobile.so"
"$clang" $common -Wl,-soname,libsr-c5r-support.so \
    -Wl,--version-script="$input/c5r_support.map" \
    "$input/c5r_translated_support.o" \
    -Wl,--whole-archive "$input/libsr_runtime.a" -Wl,--no-whole-archive \
    -llog -ldl -o "$output/extracted/libsr-c5r-support.so"
"$clang" $common -Wl,-soname,libfmodex.so \
    -Wl,--version-script="$input/c5r_fmod_extracted.map" \
    "$input/c5r_translated_fmod.o" "$input/c5r_fmod.o" \
    -Wl,--whole-archive "$input/libsr_stubs.a" -Wl,--no-whole-archive \
    -L"$output/extracted" -Wl,--no-as-needed -l:libsr-c5r-support.so \
    -o "$output/extracted/libfmodex.so"
"$clang" $common -Wl,-soname,libMBExpMobile.so \
    -Wl,--version-script="$input/c5r_mb.map" \
    "$input/c5r_translated_mb.o" "$input/c5r_mb.o" \
    -Wl,--whole-archive "$input/libsr_stubs.a" "$input/libsr_lookup_forwarders.a" \
    -Wl,--no-whole-archive -L"$output/extracted" -Wl,--no-as-needed \
    -l:libfmodex.so -l:libsr-c5r-support.so \
    -o "$output/extracted/libMBExpMobile.so"

{
    printf 'schema\tarmport_sr_c5r_android_build_v1\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'target\taarch64-linux-android24\n'
    printf 'configurations\t2\n'
    printf 'linked_libraries\t5\n'
    printf 'translated_objects_reused\t3/3\n'
} > "$output/build-record.tsv"

printf 'SR-C5R Android link complete: configurations=2 libraries=5 translated_objects=reused\n'
