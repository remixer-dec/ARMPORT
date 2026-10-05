#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
INPUT_APK="${1:?usage: package-reference-android.sh INPUT_APK SHIM RES_DIR OUTPUT_APK}"
SHIM="${2:?usage: package-reference-android.sh INPUT_APK SHIM RES_DIR OUTPUT_APK}"
RES_SOURCE="${3:?usage: package-reference-android.sh INPUT_APK SHIM RES_DIR OUTPUT_APK}"
OUTPUT_APK="${4:?usage: package-reference-android.sh INPUT_APK SHIM RES_DIR OUTPUT_APK}"
SDK="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
BUILD_TOOLS="${ANDROID_BUILD_TOOLS:-$SDK/build-tools/35.0.2}"
AAPT2="$BUILD_TOOLS/aapt2"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="${ANDROID_APKSIGNER:-$SDK/build-tools/35.0.0/apksigner}"
ANDROID_JAR="${ANDROID_PLATFORM_JAR:-$SDK/platforms/android-35/android.jar}"
KEYSTORE="${ANDROID_DEBUG_KEYSTORE:-/root/.android/debug.keystore}"
MOD_SIGNED_APK="${ARMPORT_MOD_SIGNED_APK:-/workspace/android-mod-starter/src/app/build/outputs/apk/release/app-release.apk}"
D8="${ANDROID_D8:-$SDK/build-tools/35.0.0/d8}"

for input in "$INPUT_APK" "$SHIM" "$ROOT/AndroidManifest.reference.xml" "$ANDROID_JAR" "$KEYSTORE" "$MOD_SIGNED_APK"; do
  [ -r "$input" ] || { echo "missing SR-E1 package input: $input" >&2; exit 1; }
done
[ -d "$RES_SOURCE" ] || { echo "missing decoded resource source: $RES_SOURCE" >&2; exit 1; }
for tool in "$AAPT2" "$ZIPALIGN" "$APKSIGNER" "$D8"; do
  [ -x "$tool" ] || { echo "missing Android package tool: $tool" >&2; exit 1; }
done

# Pair SR with the user's game, never impose the legacy input APK's version floor.
# An explicit code can bind a declared release while its existing build is stale.
game_badging="$("$AAPT2" dump badging "$MOD_SIGNED_APK")"
game_version_code="$(sed -n "s/^package: .*versionCode='\([0-9]*\)'.*/\1/p" <<<"$game_badging")"
game_version_name="$(sed -n "s/^package: .*versionName='\([^']*\)'.*/\1/p" <<<"$game_badging")"
reference_version_code="${ARMPORT_REFERENCE_VERSION_CODE:-$game_version_code}"
reference_version_name="${ARMPORT_REFERENCE_VERSION_NAME:-$game_version_name}"
[[ "$reference_version_code" =~ ^[1-9][0-9]{0,9}$ ]] && [ "$reference_version_code" -le 2100000000 ] || {
  echo "invalid paired SR version code" >&2; exit 1;
}
[ -n "$reference_version_name" ] || { echo "missing paired SR version name" >&2; exit 1; }

WORK="$(mktemp -d /tmp/armport-sr-e1-package.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
FINAL_OUTPUT_APK="$OUTPUT_APK"
OUTPUT_APK="$WORK/signed.apk"
mkdir -p "$WORK/res" "$WORK/assets" "$WORK/payload/lib/armeabi-v7a"
cp "$ROOT/AndroidManifest.reference.xml" "$WORK/AndroidManifest.xml"
tar -C "$RES_SOURCE" --exclude=.DS_Store -cf - . | tar -xf - -C "$WORK/res"
mkdir -p "$WORK/res/raw"
unzip -p "$INPUT_APK" res/raw/mf_tegra.mp4 > "$WORK/res/raw/mf_tegra.mp4"
unzip -p "$INPUT_APK" assets/CERT.RSA > "$WORK/assets/CERT.RSA"
unzip -p "$INPUT_APK" classes.dex > "$WORK/payload/classes.dex"
unzip -p "$INPUT_APK" lib/armeabi-v7a/libMBExpMobile.so > "$WORK/payload/lib/armeabi-v7a/libMBExpMobile.so"
unzip -p "$INPUT_APK" lib/armeabi-v7a/libfmodex.so > "$WORK/payload/lib/armeabi-v7a/libfmodex.so"
cp "$SHIM" "$WORK/payload/lib/armeabi-v7a/libsr_e1_trace.so"
mkdir -p "$WORK/backup-classes" "$WORK/backup-dex"
javac -source 8 -target 8 -classpath "$ANDROID_JAR" -d "$WORK/backup-classes" \
  "$ROOT/backup/java/com/armport/reference/GameDataArchive.java" \
  "$ROOT/backup/java/com/armport/reference/BackupStreamCursor.java" \
  "$ROOT/backup/java/com/armport/reference/DataBackupActivity.java"
jar cf "$WORK/backup.jar" -C "$WORK/backup-classes" .
"$D8" --min-api 24 --lib "$ANDROID_JAR" --output "$WORK/backup-dex" "$WORK/backup.jar"
cp "$WORK/backup-dex/classes.dex" "$WORK/payload/classes2.dex"

"$AAPT2" compile --dir "$WORK/res" -o "$WORK/compiled-res.zip"
"$AAPT2" link \
  -o "$WORK/base.apk" \
  --manifest "$WORK/AndroidManifest.xml" \
  -I "$ANDROID_JAR" -A "$WORK/assets" \
  --min-sdk-version 24 --target-sdk-version 29 \
  --version-code "$reference_version_code" \
  --version-name "$reference_version_name" \
  -0 arsc -0 mp4 -0 png \
  "$WORK/compiled-res.zip"
(
  cd "$WORK/payload"
  jar uf "$WORK/base.apk" \
    classes.dex \
    classes2.dex \
    lib/armeabi-v7a/libMBExpMobile.so \
    lib/armeabi-v7a/libsr_e1_trace.so \
    lib/armeabi-v7a/libfmodex.so
)
"$ZIPALIGN" -p -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
rm -f "$OUTPUT_APK.idsig"
"$APKSIGNER" sign \
  --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
  --ks-key-alias androiddebugkey --min-sdk-version 24 \
  --v1-signing-enabled false --v2-signing-enabled true \
  --v3-signing-enabled false --v4-signing-enabled false \
  --out "$OUTPUT_APK" "$WORK/aligned.apk"
verify_output="$("$APKSIGNER" verify --verbose --min-sdk-version 24 "$OUTPUT_APK")"
grep -q '^Verified using v1 scheme (JAR signing): false$' <<<"$verify_output"
grep -q '^Verified using v2 scheme (APK Signature Scheme v2): true$' <<<"$verify_output"
grep -q '^Verified using v3 scheme (APK Signature Scheme v3): false$' <<<"$verify_output"
reference_certificate="$("$APKSIGNER" verify --min-sdk-version 24 --print-certs "$OUTPUT_APK" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p')"
mod_certificate="$("$APKSIGNER" verify --min-sdk-version 24 --print-certs "$MOD_SIGNED_APK" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p')"
[ -n "$reference_certificate" ] && [ "$reference_certificate" = "$mod_certificate" ] || {
  echo "SR-E1 signer does not match the mod build" >&2
  exit 1
}
"$ZIPALIGN" -c -p 4 "$OUTPUT_APK"
cmp -s <(unzip -p "$INPUT_APK" classes.dex) <(unzip -p "$OUTPUT_APK" classes.dex)
cmp -s <(unzip -p "$INPUT_APK" lib/armeabi-v7a/libMBExpMobile.so) \
  <(unzip -p "$OUTPUT_APK" lib/armeabi-v7a/libMBExpMobile.so)
cmp -s <(unzip -p "$INPUT_APK" lib/armeabi-v7a/libfmodex.so) \
  <(unzip -p "$OUTPUT_APK" lib/armeabi-v7a/libfmodex.so)
cmp -s "$SHIM" <(unzip -p "$OUTPUT_APK" lib/armeabi-v7a/libsr_e1_trace.so)
cmp -s "$WORK/backup-dex/classes.dex" <(unzip -p "$OUTPUT_APK" classes2.dex)
"$AAPT2" dump resources "$OUTPUT_APK" >/dev/null
packaged_version_code="$("$AAPT2" dump badging "$OUTPUT_APK" | sed -n "s/^package: .*versionCode='\([0-9]*\)'.*/\1/p")"
[ "$packaged_version_code" = "$reference_version_code" ] || { echo "SR version pairing audit failed" >&2; exit 1; }
publish_apk="$(mktemp "${FINAL_OUTPUT_APK}.staged.XXXXXX")"
cp "$OUTPUT_APK" "$publish_apk"
mv -f "$publish_apk" "$FINAL_OUTPUT_APK"
echo "sr-e1-android-package=PASS preserved=4 resources=valid signer=mod schemes=v2 version_code=$reference_version_code"
