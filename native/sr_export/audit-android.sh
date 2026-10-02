#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: audit-android.sh NDK_ROOT BUILD_DIR" >&2
    exit 64
fi

ndk=$1
build=$2
tools=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin
readelf=$tools/llvm-readelf
for input in "$build/libMBExpMobile.so" "$build/libfmodex.so"; do
    [ -f "$input" ] || { echo "SR_D5_ANDROID_AUDIT_MISSING" >&2; exit 2; }
done

mb_symbols=$($readelf --dyn-syms --wide "$build/libMBExpMobile.so")
fmod_symbols=$($readelf --dyn-syms --wide "$build/libfmodex.so")
printf '%s\n' "$mb_symbols" | grep -q ' ANativeActivity_onCreate$' || {
    echo "SR_D5_ANDROID_AUDIT_ACTIVITY" >&2; exit 2;
}
printf '%s\n' "$fmod_symbols" | grep -q ' Java_org_fmod_FMODAudioDevice_fmodGetInfo$' || {
    echo "SR_D5_ANDROID_AUDIT_INFO" >&2; exit 2;
}
printf '%s\n' "$fmod_symbols" | grep -q ' Java_org_fmod_FMODAudioDevice_fmodProcess$' || {
    echo "SR_D5_ANDROID_AUDIT_PROCESS" >&2; exit 2;
}
mb_relevant=$(printf '%s\n' "$mb_symbols" | awk \
    '$7 != "UND" && ($8 == "ANativeActivity_onCreate" || $8 ~ /^Java_/) {count++} END {print count+0}')
fmod_relevant=$(printf '%s\n' "$fmod_symbols" | awk \
    '$7 != "UND" && ($8 == "ANativeActivity_onCreate" || $8 ~ /^Java_/) {count++} END {print count+0}')
[ "$mb_relevant" -eq 1 ] && [ "$fmod_relevant" -eq 2 ] || {
    echo "SR_D5_ANDROID_AUDIT_EXPORT_SET" >&2; exit 2;
}
providers=$(printf '%s\n%s\n' "$mb_symbols" "$fmod_symbols" |
    awk '$7 != "UND" && $8 == "sr_rt_export_jni" { count++ } END { print count+0 }')
[ "$providers" -eq 1 ] || { echo "SR_D5_ANDROID_AUDIT_PROVIDER" >&2; exit 2; }
printf '%s\n' "$mb_symbols" |
    awk '$7 == "UND" && $8 == "sr_rt_export_activity" { found=1 } END { exit !found }' || {
        echo "SR_D5_ANDROID_AUDIT_EDGE" >&2; exit 2;
    }
align_bad=0
for input in "$build/libMBExpMobile.so" "$build/libfmodex.so"; do
    for alignment in $($readelf -l --wide "$input" | awk '$1 == "LOAD" {print $NF}'); do
        [ $((alignment)) -ge 16384 ] || align_bad=$((align_bad + 1))
    done
done
[ "$align_bad" -eq 0 ] || { echo "SR_D5_ANDROID_AUDIT_ALIGNMENT" >&2; exit 2; }

{
    printf 'schema\tarmport_sr_d5_android_audit_v1\n'
    printf 'decision\tPASS\n'
    printf 'libraries\t2\n'
    printf 'exports\t3\n'
    printf 'bridge_providers\t%s\n' "$providers"
    printf 'importer_bridge_edges\t1\n'
    printf 'alignment_violations\t0\n'
} > "$build/audit-record.tsv"
printf 'SR-D5 Android audit PASS: libraries=2 exports=3 providers=%s importer_edges=1 alignment_violations=0\n' "$providers"
