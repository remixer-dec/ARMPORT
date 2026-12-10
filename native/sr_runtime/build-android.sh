#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: build-android.sh NDK_ROOT NEW_OUTPUT_DIR" >&2
    exit 64
fi

ndk_root=$1
output=$2
toolchain=$ndk_root/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang
archiver=$toolchain/llvm-ar

if [ ! -x "$clang" ] || [ ! -x "$archiver" ]; then
    echo "SR_RUNTIME_ANDROID_TOOLCHAIN_MISSING" >&2
    exit 2
fi
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$ndk_root/source.properties" | head -n 1)
case "$revision" in
    23.*) ;;
    *) echo "SR_RUNTIME_ANDROID_NDK_NOT_R23" >&2; exit 2 ;;
esac
if [ -e "$output" ]; then
    echo "SR_RUNTIME_ANDROID_OUTPUT_EXISTS" >&2
    exit 2
fi

mkdir -p "$output/objects"
source_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
flags="-std=c11 -D_GNU_SOURCE -march=armv8-a -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror -pthread -I$source_root"
sources="sr_log.c sr_live.c sr_window.c sr_heap.c sr_thread.c sr_dispatch.c sr_ehabi.c sr_trap.c sr_init.c sr_runtime_layout.c sr_variants.c"
objects=
for source in $sources; do
    object=$output/objects/${source%.c}.o
    "$clang" $flags -c "$source_root/$source" -o "$object"
    objects="$objects $object"
done
entry_object=$output/objects/sr_entry.o
"$clang" -D_GNU_SOURCE -march=armv8-a -fPIC -fvisibility=hidden -Wall -Wextra -Werror \
    -I"$source_root" -c "$source_root/sr_entry.S" -o "$entry_object"
objects="$objects $entry_object"

archive=$output/libsr_runtime.a
# llvm-ar's D modifier makes timestamps/uids deterministic.
"$archiver" rcsD "$archive" $objects
stub_object=$output/objects/sr_stubs.o
ctor_object=$output/objects/sr_library_ctor.o
forwarder_object=$output/objects/sr_lookup_forwarders.o
"$clang" -D_GNU_SOURCE -march=armv8-a -fPIC -fvisibility=hidden -Wall -Wextra -Werror \
    -I"$source_root" -c "$source_root/sr_stubs.S" -o "$stub_object"
"$clang" $flags -c "$source_root/sr_library_ctor.c" -o "$ctor_object"
"$archiver" rcsD "$output/libsr_stubs.a" "$stub_object" "$ctor_object"
"$clang" -D_GNU_SOURCE -march=armv8-a -fPIC -fvisibility=hidden -Wall -Wextra -Werror \
    -I"$source_root" -c "$source_root/sr_lookup_forwarders.S" -o "$forwarder_object"
"$archiver" rcsD "$output/libsr_lookup_forwarders.a" "$forwarder_object"
cp "$source_root/sr_runtime.map" "$output/sr_runtime.map"

clang_version=$("$clang" --version | sed -n '1p')
archive_identity=$(sha256sum "$archive" | cut -d' ' -f1)
stubs_identity=$(sha256sum "$output/libsr_stubs.a" | cut -d' ' -f1)
forwarders_identity=$(sha256sum "$output/libsr_lookup_forwarders.a" | cut -d' ' -f1)
{
    printf 'schema\tarmport_sr_runtime_android_build_v2\n'
    printf 'runtime_abi\t%s\n' 2
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'clang_version\t%s\n' "$clang_version"
    printf 'target\taarch64-linux-android24\n'
    printf 'march\tarmv8-a\n'
    printf 'archive\tlibsr_runtime.a\n'
    printf 'archive_sha256\t%s\n' "$archive_identity"
    printf 'stubs\tlibsr_stubs.a\n'
    printf 'stubs_sha256\t%s\n' "$stubs_identity"
    printf 'lookup_forwarders\tlibsr_lookup_forwarders.a\n'
    printf 'lookup_forwarders_sha256\t%s\n' "$forwarders_identity"
    printf 'version_script\tsr_runtime.map\n'
} > "$output/build-record.tsv"

printf 'SR runtime Android build complete: runtime_objects=%s stub_objects=%s forwarder_objects=%s target=aarch64-linux-android24\n' 11 2 1
