#!/usr/bin/env bash
# Build the ARMport remote worker APK. Default: release, offline build.
#   ./build.sh                     # release
#   ./build.sh --debug             # debug build
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_SRC="$SCRIPT_DIR/src"
ANDROID_SDK="${ANDROID_HOME:-/opt/android-sdk}"

BUILD_TYPE="release"
SKIP_TESTS="${ARMPORT_WORKER_SKIP_TESTS:-0}"
case "$SKIP_TESTS" in
  0|1) ;;
  *) echo "ARMPORT_WORKER_SKIP_TESTS must be 0 or 1" >&2; exit 1 ;;
esac

for arg in "$@"; do
  case "$arg" in
    --debug)     BUILD_TYPE="debug" ;;
    --release)   BUILD_TYPE="release" ;;
    -h|--help)
      sed -n '2,5p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 1 ;;
  esac
done

# APK handoffs have one stable location on the remote builder, the
# ARMPORT_WORKER_APP_DIR that deploy-build.sh passes.
canonical="${ARMPORT_WORKER_APP_DIR:-}"
if [ -z "$canonical" ] || [ "$(cd "$SCRIPT_DIR" && pwd -P)" != "$(cd "$canonical" 2>/dev/null && pwd -P)" ]; then
  echo "worker-build=REJECTED reason=NON_CANONICAL_BUILD_ROOT" >&2
  echo "Use android-remote-worker/deploy-build.sh; APKs are built in the builder's ARMPORT_WORKER_APP_DIR." >&2
  exit 1
fi

# ── Native worker build ───────────────────────────────────────────────────────
bash "$SCRIPT_DIR/build-native.sh"

# ── Android build ─────────────────────────────────────────────────────────────
# AGP owns the debug output directory and may remove extra APKs there. Preserve
# the manually installed reference handoff across worker rebuilds, byte-for-byte.
HANDOFF_DIR="$ANDROID_SRC/app/build/outputs/apk/debug"
if [ "$BUILD_TYPE" = "debug" ] && [ -d "$HANDOFF_DIR" ]; then
  # Preserve all immutable non-worker APK handoffs without duplicating bytes.
  REFERENCE_BACKUP="$(mktemp -d "$SCRIPT_DIR/.handoff-backup.XXXXXX")"
  for handoff in "$HANDOFF_DIR"/*.apk; do
    [ -f "$handoff" ] || continue
    case "$(basename "$handoff")" in app-*.apk) continue ;; esac
    ln "$handoff" "$REFERENCE_BACKUP/$(basename "$handoff")"
  done
  restore_reference_handoff() {
    build_status=$?
    mkdir -p "$HANDOFF_DIR"
    for saved in "$REFERENCE_BACKUP"/*.apk; do
      [ -f "$saved" ] || continue
      target="$HANDOFF_DIR/$(basename "$saved")"
      if [ ! -e "$target" ]; then
        if ! ln "$saved" "$target" || ! cmp -s "$saved" "$target"; then
          echo "reference-handoff=RESTORE_FAILED backup=$REFERENCE_BACKUP" >&2
          return 1
        fi
      elif ! cmp -s "$saved" "$target"; then
        echo "reference-handoff=EXISTING_ARTIFACT_PRESERVED backup=$REFERENCE_BACKUP" >&2
        continue
      fi
      rm "$saved"
    done
    rmdir "$REFERENCE_BACKUP" 2>/dev/null || true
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

verification_tasks=(:app:fixtureContractTest)
if [ "$SKIP_TESTS" = 1 ]; then
  verification_tasks=()
  echo "worker-build: tests skipped by explicit request"
fi
if [ "$BUILD_TYPE" = "debug" ]; then
  bash ./gradlew "${verification_tasks[@]}" :app:assembleDebug --offline --no-daemon --rerun-tasks
  APK="$ANDROID_SRC/app/build/outputs/apk/debug/app-debug.apk"
else
  bash ./gradlew "${verification_tasks[@]}" :app:assembleRelease --offline --no-daemon --rerun-tasks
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
