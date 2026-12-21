#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
    echo "usage: build-android.sh KIT RUNTIME_SOURCE MARSHAL_SOURCE EXPORT_SOURCE OUTPUT" >&2
    exit 64
fi

kit=$1
runtime=$2
marshal=$3
export_source=$4
output=$5
ndk=${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}
toolchain=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang

if [ ! -x "$clang" ]; then
    echo "SR_D5_ANDROID_TOOLCHAIN_MISSING" >&2
    exit 2
fi
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$ndk/source.properties" | head -n 1)
case "$revision" in
    23.*) ;;
    *) echo "SR_D5_ANDROID_NDK_NOT_R23" >&2; exit 2 ;;
esac
if [ -e "$output" ]; then
    echo "SR_D5_ANDROID_OUTPUT_EXISTS" >&2
    exit 2
fi

mkdir -p "$output/objects"
flags="-D_GNU_SOURCE -march=armv8-a -fPIC -fvisibility=hidden -Wall -Wextra -Werror -I$kit/include -I$runtime -I$marshal -I$export_source"
count=0
for source in "$kit"/*/*.c "$kit"/*/*.S "$export_source/sr_export_bridge.c"; do
    [ -f "$source" ] || continue
    object=$output/objects/$(printf '%03d' "$count")-$(basename "${source%.*}").o
    case "$source" in
        *.c) "$clang" -std=c11 -O2 -fno-builtin $flags -pthread -c "$source" -o "$object" ;;
        *) "$clang" $flags -c "$source" -o "$object" ;;
    esac
    count=$((count + 1))
done

fixture=$export_source/tests
common="-std=c11 -O2 -fno-builtin $flags -pthread"
"$clang" $common -shared -fuse-ld=lld \
    "$kit/libfmodex_so/sr_exports.c" \
    "$kit/libfmodex_so/sr_exports.S" \
    "$kit/libfmodex_so/sr_jni_calls.c" \
    "$kit/libfmodex_so/sr_jni_thunks.S" \
    "$kit/libfmodex_so/sr_jni_trampolines.c" \
    "$fixture/export_fixture_table.c" \
    "$fixture/export_fixture_bridge.c" \
    "$fixture/export_fixture_guest.S" \
    -Wl,--no-undefined -Wl,--build-id=none -Wl,-z,relro -Wl,-z,now \
    -Wl,-z,max-page-size=16384 -Wl,-soname,libfmodex.so \
    -o "$output/libfmodex.so"
"$clang" $common -shared -fuse-ld=lld \
    "$kit/libMBExpMobile_so/sr_exports.c" \
    "$kit/libMBExpMobile_so/sr_exports.S" \
    "$fixture/export_fixture_table.c" \
    -L"$output" -Wl,--no-as-needed -Wl,-rpath,'$ORIGIN' -l:libfmodex.so \
    -Wl,--no-undefined -Wl,--build-id=none -Wl,-z,relro -Wl,-z,now \
    -Wl,-z,max-page-size=16384 -Wl,-soname,libMBExpMobile.so \
    -o "$output/libMBExpMobile.so"

{
    printf 'schema\tarmport_sr_d5_android_compile_v1\n'
    printf 'decision\tPASS\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'target\taarch64-linux-android24\n'
    printf 'sources\t%s\n' "$count"
    printf 'libraries\t2\n'
} > "$output/build-record.tsv"

printf 'SR-D5 Android build PASS: sources=%s libraries=2 target=aarch64-linux-android24\n' "$count"
