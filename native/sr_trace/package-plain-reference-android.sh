#!/usr/bin/env bash
# Run in the remote builder. Preserve the X0 frontend and original game bytes.
set -euo pipefail
[ "$#" -eq 5 ] || { echo 'usage: package-plain-reference-android.sh PLAIN_APK X0_APK SHIM NEW_WORK_DIR OUTPUT_APK' >&2; exit 2; }
root="$(cd "$(dirname "$0")" && pwd)"
plain=$1
product=$2
shim=$3
work=$4
output=$5
sdk="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
aapt2="$sdk/build-tools/35.0.2/aapt2"
zipalign="$sdk/build-tools/35.0.2/zipalign"
apksigner="$sdk/build-tools/35.0.0/apksigner"
keystore="${ANDROID_DEBUG_KEYSTORE:-/root/.android/debug.keystore}"
[ ! -e "$work" ] && [ ! -e "$output" ] || { echo 'SR_V1_OUTPUT_EXISTS' >&2; exit 2; }
for input in "$plain" "$product" "$shim" "$root/AndroidManifest.plain-reference.xml" "$keystore"; do
  [ -r "$input" ] || { echo "SR_V1_INPUT_MISSING name=$(basename "$input")" >&2; exit 2; }
done
# Compare artifact boundaries; no intermediate identities or digest output.
payload=(classes.dex resources.arsc lib/armeabi-v7a/libMBExpMobile.so lib/armeabi-v7a/libfmodex.so)
for name in "${payload[@]}"; do
  cmp -s <(unzip -p "$plain" "$name") <(unzip -p "$product" "$name") || {
    echo "SR_V1_X0_PAYLOAD_MISMATCH name=$name" >&2; exit 2;
  }
done
mkdir -p "$work/payload/lib/armeabi-v7a"
for name in "${payload[@]}"; do
  unzip -p "$plain" "$name" > "$work/payload/$name"
done
cp "$shim" "$work/payload/lib/armeabi-v7a/libsr_e1_trace.so"
"$aapt2" link -o "$work/base.apk" --manifest "$root/AndroidManifest.plain-reference.xml" \
  -I "$sdk/platforms/android-35/android.jar" --min-sdk-version 24 --target-sdk-version 29
work="$(cd "$work" && pwd)"
(
  cd "$work/payload"
  jar uf "$work/base.apk" "${payload[@]}" lib/armeabi-v7a/libsr_e1_trace.so
)
"$zipalign" -f -P 16 4 "$work/base.apk" "$work/aligned.apk"
"$apksigner" sign --ks "$keystore" --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android --v4-signing-enabled false \
  --out "$work/signed.apk" "$work/aligned.apk"
"$apksigner" verify --verbose "$work/signed.apk" > "$work/signature-verification.txt"
"$zipalign" -c -P 16 4 "$work/signed.apk" > "$work/alignment-verification.txt"
for name in "${payload[@]}"; do
  cmp -s "$work/payload/$name" <(unzip -p "$work/signed.apk" "$name") || {
    echo "SR_V1_PACKAGED_PAYLOAD_MISMATCH name=$name" >&2; exit 2;
  }
done
cmp -s "$shim" <(unzip -p "$work/signed.apk" lib/armeabi-v7a/libsr_e1_trace.so)
"$aapt2" dump badging "$work/signed.apk" > "$work/badging.txt"
grep -q "^package: name='com.armport.reference.warband'" "$work/badging.txt"
"$aapt2" dump xmltree --file AndroidManifest.xml "$work/signed.apk" > "$work/manifest.txt"
grep -q 'com.taleworlds.mbwarband.MBNativeActivity' "$work/manifest.txt"
grep -q 'sr_e1_trace' "$work/manifest.txt"
if grep -q 'sharedUserId' "$work/manifest.txt"; then echo 'SR_V1_SHARED_UID_REJECTED' >&2; exit 2; fi
mkdir -p "$(dirname "$output")"
ln "$work/signed.apk" "$output"
echo 'sr-v1-plain-package=PASS frontend=X0 preserved=4 isolated_package=1 signature=verified zip_alignment=16384 installation=NOT_RUN'
