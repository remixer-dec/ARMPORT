#!/usr/bin/env bash
# Execute in the remote builder; publish only after signature and payload audits.
# SR_EGL_DEPTH_BITS=24 makes the app's own EGL config requests ask for that depth.
# SR_KEEP_ARM32=1 keeps the original 32-bit libraries, which only 32-bit devices load.
# start-screen.json beside this script adds the start options (start/); SR_START_POPUP=1 lets
# the player choose them in a popup, which becomes the launcher.
set -euo pipefail
[ "$#" -eq 5 ] || { echo 'usage: package-android.sh ORIGINAL_APK LIBRARY_DIR NEW_WORK_DIR OUTPUT_APK PRODUCT_LIBRARIES' >&2; exit 2; }
root="$(cd "$(dirname "$0")" && pwd)"
original=$1
libraries=$2
work=$3
output=$4
# The product profile's library names, space separated.
expected=$(printf '%s\n' $5 | sort | tr '\n' ' ')
sdk="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
aapt="$sdk/build-tools/35.0.2/aapt2"
zipalign="$sdk/build-tools/35.0.2/zipalign"
apksigner="$sdk/build-tools/35.0.0/apksigner"
keystore="${ANDROID_DEBUG_KEYSTORE:-$HOME/.android/debug.keystore}"
[ ! -e "$work" ] && [ ! -e "$output" ] || { echo 'SR_E3_OUTPUT_EXISTS' >&2; exit 2; }
mapfile -t names < <(find "$libraries" -maxdepth 1 -name '*.so' -printf '%f\n' | sort)
[ -n "${names[*]}" ] && [ "${names[*]} " = "$expected" ] || { echo 'SR_E3_LIBRARY_ALLOWLIST' >&2; exit 2; }
mkdir -p "$work"
work="$(cd "$work" && pwd)"
# Android extracts libraries at install unless the manifest says otherwise, so
# compressing them saves space. Libraries mapped from the APK must be stored.
"$aapt" dump xmltree --file AndroidManifest.xml "$original" > "$work/manifest.txt"
method=compressed
if grep -q ':extractNativeLibs(' "$work/manifest.txt" &&
   ! grep -q ':extractNativeLibs(.*=true' "$work/manifest.txt"; then method=stored; fi
arm32=drop-arm32
[ "${SR_KEEP_ARM32:-0}" != 1 ] || arm32=keep-arm32
options=("-Dsr.egl.depth.bits=${SR_EGL_DEPTH_BITS:-0}")
if [ -f "$root/start-screen.json" ]; then
  mkdir -p "$work/start/classes"
  javac -Xlint:-options --release 17 -cp "$sdk/platforms/android-35/android.jar" -d "$work/start/classes" \
    "$root"/start/org/armport/start/*.java
  "$sdk/build-tools/35.0.0/d8" --release --min-api 21 --lib "$sdk/platforms/android-35/android.jar" \
    --output "$work/start" $(find "$work/start/classes" -name '*.class')
  cp "$root/start-screen.json" "$work/start/"
  options+=("-Dsr.start.dir=$work/start" "-Dsr.start.popup=${SR_START_POPUP:-0}")
fi
java "${options[@]}" -Djava.io.tmpdir="$work" "$root/SrApkPackage.java" pack \
  "$original" "$work/unsigned.apk" "$libraries" "$method" "$arm32" "${names[@]}"
"$zipalign" -f -P 16 4 "$work/unsigned.apk" "$work/aligned.apk"
"$apksigner" sign --ks "$keystore" --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android --v4-signing-enabled false \
  --out "$work/signed.apk" "$work/aligned.apk"
"$apksigner" verify --verbose "$work/signed.apk" > "$work/signature-verification.txt"
if [ -f "$root/start-screen.json" ] && [ "${SR_START_POPUP:-0}" = 1 ]; then
  "$aapt" dump badging "$work/signed.apk" | grep -q "launchable-activity: name='org.armport.start.StartScreen'" ||
    { echo 'SR_E3_START_SCREEN' >&2; exit 2; }
fi
"$zipalign" -c -P 16 4 "$work/signed.apk" > "$work/alignment-verification.txt"
java "${options[@]}" -Djava.io.tmpdir="$work" "$root/SrApkPackage.java" audit \
  "$original" "$work/signed.apk" "$libraries" "$method" "$arm32" "${names[@]}"
mkdir -p "$(dirname "$output")"
# Both paths reside on the remote workspace filesystem. Publish without overwrite.
ln "$work/signed.apk" "$output"
echo "sr-e3-package=PASS signature=verified zip_alignment=16384 libraries=$method arm32=$arm32 bytes=$(stat -c %s "$work/signed.apk") output=$output installation=NOT_RUN"
