#!/bin/sh
set -eu

[ "$#" -eq 2 ] || { echo "usage: audit-android.sh LIBRARY_DIR NDK_ROOT" >&2; exit 64; }
libraries=$1
ndk=$2
readelf=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/llvm-readelf
[ -x "$readelf" ] || { echo SR_D4_ANDROID_READELF_MISSING >&2; exit 2; }

providers=0
bridge_relocations=0
helper_exports=0
alignment_violations=0
for name in libfmodex.so libMBExpMobile.so; do
    library=$libraries/$name
    [ -f "$library" ] || { echo "SR_D4_ANDROID_LIBRARY_MISSING: $name" >&2; exit 2; }
    "$readelf" -h "$library" | grep -q 'Type:.*DYN' || {
        echo "SR_D4_ANDROID_ELF_TYPE: $name" >&2; exit 2;
    }
    "$readelf" -h "$library" | grep -q 'Machine:.*AArch64' || {
        echo "SR_D4_ANDROID_ELF_MACHINE: $name" >&2; exit 2;
    }
    for alignment in $("$readelf" -lW "$library" | awk '$1 == "LOAD" {print $NF}'); do
        [ $((alignment)) -ge 16384 ] || alignment_violations=$((alignment_violations + 1))
    done
    owned=$("$readelf" --dyn-syms --wide "$library" | awk \
        '$8 == "sr_rt_marshal_wide_in" && $7 != "UND" {count++} END {print count + 0}')
    providers=$((providers + owned))
    leaked=$("$readelf" --dyn-syms --wide "$library" | awk \
        '$8 ~ /^sr_marshal_/ || $8 ~ /^sr_marshal_hostcall_/ {count++} END {print count + 0}')
    helper_exports=$((helper_exports + leaked))
    if [ "$name" = libMBExpMobile.so ]; then
        bridge_relocations=$("$readelf" -rW "$library" | awk \
            '$0 ~ /sr_rt_marshal_/ {count++} END {print count + 0}')
    fi
done

[ "$providers" -eq 1 ] || { echo SR_D4_ANDROID_BRIDGE_OWNER >&2; exit 2; }
[ "$bridge_relocations" -gt 0 ] || { echo SR_D4_ANDROID_BRIDGE_RELOCATION >&2; exit 2; }
[ "$helper_exports" -eq 0 ] || { echo SR_D4_ANDROID_HELPER_EXPORT >&2; exit 2; }
[ "$alignment_violations" -eq 0 ] || { echo SR_D4_ANDROID_LOAD_ALIGNMENT >&2; exit 2; }
printf 'SR-D4 Android linkage PASS: libraries=2 providers=%s importer_bridge_relocations=%s helper_exports=%s alignment_violations=%s\n' \
    "$providers" "$bridge_relocations" "$helper_exports" "$alignment_violations"
