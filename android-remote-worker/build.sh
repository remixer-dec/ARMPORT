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

# APK handoffs have one stable location on the remote builder.
if [ "$(cd "$SCRIPT_DIR" && pwd -P)" != /workspace/armport-android-remote-worker ]; then
  echo "worker-build=REJECTED reason=NON_CANONICAL_BUILD_ROOT" >&2
  echo "Use android-remote-worker/deploy-build.sh; APKs are built in /workspace/armport-android-remote-worker." >&2
  exit 1
fi

# ── Native worker build ───────────────────────────────────────────────────────
ANDROID_NDK_ROOT="${ANDROID_NDK_ROOT:-/workspace/android-ndk-r23}" \
  bash "$SCRIPT_DIR/build-native.sh"

# ── Android build ─────────────────────────────────────────────────────────────
# AGP owns the debug output directory and may remove extra APKs there. Preserve
# the manually installed reference handoff across worker rebuilds, byte-for-byte.
REFERENCE_HANDOFF="$ANDROID_SRC/app/build/outputs/apk/debug/sr-e2-reference.apk"
if [ "$BUILD_TYPE" = "debug" ] && [ -f "$REFERENCE_HANDOFF" ]; then
  REFERENCE_BACKUP="$(mktemp /tmp/armport-worker-reference.XXXXXX.apk)"
  if ! cp "$REFERENCE_HANDOFF" "$REFERENCE_BACKUP"; then
    rm -f "$REFERENCE_BACKUP"
    exit 1
  fi
  restore_reference_handoff() {
    build_status=$?
    if [ ! -e "$REFERENCE_HANDOFF" ]; then
      if ! cp "$REFERENCE_BACKUP" "$REFERENCE_HANDOFF" || ! cmp -s "$REFERENCE_BACKUP" "$REFERENCE_HANDOFF"; then
        echo "reference-handoff=RESTORE_FAILED backup=$REFERENCE_BACKUP" >&2
        return 1
      fi
    elif ! cmp -s "$REFERENCE_BACKUP" "$REFERENCE_HANDOFF"; then
      # A concurrent reference build owns its new bytes; never overwrite it.
      echo "reference-handoff=EXISTING_ARTIFACT_PRESERVED"
    fi
    rm -f "$REFERENCE_BACKUP"
    return "$build_status"
  }
  trap restore_reference_handoff EXIT
fi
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
  bash ./gradlew :app:fixtureContractTest :app:assembleDebug --offline --no-daemon --rerun-tasks
  APK="$ANDROID_SRC/app/build/outputs/apk/debug/app-debug.apk"
else
  bash ./gradlew :app:fixtureContractTest :app:assembleRelease --offline --no-daemon --rerun-tasks
  APK="$ANDROID_SRC/app/build/outputs/apk/release/app-release.apk"
fi

for native_name in libarmport_fixture.so libarmport_worker_child.so \
  libarmport_sr_env_child.so libarmport_instance_oracle.so \
  libarmport_function_oracle.so libarmport_support_oracle.so \
  libarmport_loader_oracle.so libarmport_eh_reference.so libarmport_worker_native.so \
  libfmodex.so libMBExpMobile.so libsr_c4_eh_fixture.so; do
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
