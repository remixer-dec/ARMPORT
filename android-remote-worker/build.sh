#!/usr/bin/env bash
# Build the ARMport remote worker APK. Default: release, offline build.
#   ./build.sh                     # release
#   ./build.sh --debug             # debug build
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_SRC="$SCRIPT_DIR/src"
ANDROID_SDK="${ANDROID_HOME:-/opt/android-sdk}"

BUILD_TYPE="release"

for arg in "$@"; do
  case "$arg" in
    --debug)     BUILD_TYPE="debug" ;;
    --release)   BUILD_TYPE="release" ;;
    -h|--help)
      sed -n '2,5p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 1 ;;
  esac
done

# ── Native worker build ───────────────────────────────────────────────────────
ANDROID_NDK_ROOT="${ANDROID_NDK_ROOT:-/workspace/android-ndk-r23}" \
  bash "$SCRIPT_DIR/build-native.sh"

# ── Android build ─────────────────────────────────────────────────────────────
export ANDROID_HOME="$ANDROID_SDK"
export ANDROID_SDK_ROOT="$ANDROID_SDK"

cd "$ANDROID_SRC"

# Point AGP at the provisioned native aapt2 on ARM hosts.
ARCH="$(uname -m)"
if [ "$ARCH" = "aarch64" ] && [ -f "$ANDROID_SDK/build-tools/35.0.2/aapt2" ]; then
  export GRADLE_OPTS="${GRADLE_OPTS:-} -Dandroid.aapt2FromMavenOverride=$ANDROID_SDK/build-tools/35.0.2/aapt2"
fi

GRADLE_USER_HOME="${GRADLE_USER_HOME:-$HOME/.gradle}"
WRAPPER_VERSION="$(sed -n 's|.*gradle-\([0-9][0-9.]*\)-bin.zip|\1|p' "$ANDROID_SRC/gradle/wrapper/gradle-wrapper.properties")"
[ -n "$WRAPPER_VERSION" ] && [ -d "$GRADLE_USER_HOME/wrapper/dists/gradle-$WRAPPER_VERSION-bin" ] || {
  echo "the Gradle wrapper distribution is not cached; refusing a download" >&2; exit 1;
}

if [ "$BUILD_TYPE" = "debug" ]; then
  bash ./gradlew :app:fixtureContractTest :app:assembleDebug --offline --no-daemon
  APK="$ANDROID_SRC/app/build/outputs/apk/debug/app-debug.apk"
else
  bash ./gradlew :app:fixtureContractTest :app:assembleRelease --offline --no-daemon
  APK="$ANDROID_SRC/app/build/outputs/apk/release/app-release.apk"
fi

for native_name in libarmport_fixture.so libarmport_worker_child.so \
  libarmport_sr_env_child.so libarmport_instance_oracle.so \
  libarmport_worker_native.so; do
  unzip -p "$APK" "lib/armeabi-v7a/$native_name" | \
    cmp -s - "$ANDROID_SRC/app/src/main/jniLibs/armeabi-v7a/$native_name" || {
      echo "packaged native bytes changed: $native_name" >&2
      exit 1
    }
done

# Gradle has already aligned and signed the APK. Rewriting its ZIP entries
# invalidates v2+ signatures and can compress resources.arsc, blocking installs.

echo ""
echo "════════════════════════════════════════════════"
echo "Build OK ($BUILD_TYPE)"
echo "  APK:  $APK"
echo "  Size: $(wc -c < "$APK") bytes"
echo "════════════════════════════════════════════════"
