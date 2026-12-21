#!/usr/bin/env bash
# Build in the remote container; base APK binds Java and original ARM32 owners.
set -euo pipefail
[ "$#" -eq 3 ] || { echo 'usage: build-input-android.sh ORIGINAL_APK NEW_WORK OUTPUT_APK' >&2; exit 2; }
root=$(cd "$(dirname "$0")" && pwd)
original=$1
work=$2
output=$3
[ ! -e "$work" ] && [ ! -e "$output" ] || { echo 'SR_PLAIN_OUTPUT_EXISTS' >&2; exit 2; }
sdk=${ANDROID_SDK_ROOT:-/opt/android-sdk}
tools="$sdk/build-tools/35.0.0"
android="$sdk/platforms/android-35/android.jar"
mkdir -p "$work/classes" "$work/dex" "$work/stage"
work=$(cd "$work" && pwd)
javac -source 8 -target 8 -Xlint:-options -bootclasspath "$android" \
    -d "$work/classes" "$root/MBNativeActivity.java"
java -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --lib "$android" --min-api 24 \
    --output "$work/dex" "$work/classes/com/taleworlds/mbwarband/MBNativeActivity.class"
"$sdk/build-tools/35.0.2/aapt2" link --manifest "$root/AndroidManifest.xml" \
    -I "$android" -o "$work/manifest.apk"
# Copy only the declared ARM32 owners; all Java bytes come from this shell.
unzip -q "$original" lib/armeabi-v7a/libMBExpMobile.so lib/armeabi-v7a/libfmodex.so -d "$work/stage"
cp "$work/dex/classes.dex" "$work/stage/classes.dex"
cp "$work/manifest.apk" "$work/base.apk"
jar uf "$work/base.apk" -C "$work/stage" .
"$sdk/build-tools/35.0.2/zipalign" -f -P 16 4 "$work/base.apk" "$work/aligned.apk"
"$tools/apksigner" sign --ks "${ANDROID_DEBUG_KEYSTORE:-$HOME/.android/debug.keystore}" \
    --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android \
    --v4-signing-enabled false --out "$work/signed.apk" "$work/aligned.apk"
"$tools/apksigner" verify "$work/signed.apk"
"$sdk/build-tools/35.0.2/zipalign" -c -P 16 4 "$work/signed.apk"
mkdir -p "$(dirname "$output")"
ln "$work/signed.apk" "$output"
echo "game_compatibility=PLAIN_JAVA_INPUT build=PASS output=$output installation=NOT_RUN"
