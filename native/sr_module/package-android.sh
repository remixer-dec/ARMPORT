#!/usr/bin/env bash
# Execute in the remote builder; publish only after signature and payload audits.
set -euo pipefail
[ "$#" -eq 4 ] || [ "$#" -eq 5 ] || { echo 'usage: package-android.sh ORIGINAL_APK LIBRARY_DIR NEW_WORK_DIR OUTPUT_APK [PRODUCT_LIBRARIES]' >&2; exit 2; }
root="$(cd "$(dirname "$0")" && pwd)"
original=$1
libraries=$2
work=$3
output=$4
# The product profile's library names, space separated. The legacy default is
# the Warband product, so existing four-argument recipes keep their contract.
expected=$(printf '%s\n' ${5:-${SR_PACKAGE_LIBRARIES:-libMBExpMobile.so libfmodex.so}} | sort | tr '\n' ' ')
sdk="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
zipalign="$sdk/build-tools/35.0.2/zipalign"
apksigner="$sdk/build-tools/35.0.0/apksigner"
keystore="${ANDROID_DEBUG_KEYSTORE:-/root/.android/debug.keystore}"
[ ! -e "$work" ] && [ ! -e "$output" ] || { echo 'SR_E3_OUTPUT_EXISTS' >&2; exit 2; }
mapfile -t names < <(find "$libraries" -maxdepth 1 -name '*.so' -printf '%f\n' | sort)
[ -n "${names[*]}" ] && [ "${names[*]} " = "$expected" ] || { echo 'SR_E3_LIBRARY_ALLOWLIST' >&2; exit 2; }
mkdir -p "$work"
work="$(cd "$work" && pwd)"
java -Djava.io.tmpdir="$work" "$root/SrApkPackage.java" pack \
  "$original" "$work/unsigned.apk" "$libraries" "${names[@]}"
"$zipalign" -f -P 16 4 "$work/unsigned.apk" "$work/aligned.apk"
"$apksigner" sign --ks "$keystore" --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android --v4-signing-enabled false \
  --out "$work/signed.apk" "$work/aligned.apk"
"$apksigner" verify --verbose "$work/signed.apk" > "$work/signature-verification.txt"
"$zipalign" -c -P 16 4 "$work/signed.apk" > "$work/alignment-verification.txt"
java -Djava.io.tmpdir="$work" "$root/SrApkPackage.java" audit \
  "$original" "$work/signed.apk" "$libraries" "${names[@]}"
mkdir -p "$(dirname "$output")"
# Both paths reside on the remote workspace filesystem. Publish without overwrite.
ln "$work/signed.apk" "$output"
echo "sr-e3-package=PASS signature=verified zip_alignment=16384 output=$output installation=NOT_RUN"
