#!/usr/bin/env bash
# Prepares a fresh Ubuntu/Debian VM to build the android-starter app.
# Run as root or with sudo. Supports x86_64 and aarch64.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_SDK="${ANDROID_HOME:-/opt/android-sdk}"
JAVA_VER=21
GRADLE_VER=8.10.2
ARCH="$(uname -m)"

CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"

need_root() { [ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }; }
need_root

apt-get update -qq
apt-get install -y --no-install-recommends \
  openjdk-${JAVA_VER}-jdk-headless unzip curl ca-certificates

case "$ARCH" in
  aarch64) export JAVA_HOME=/usr/lib/jvm/java-${JAVA_VER}-openjdk-arm64 ;;
  x86_64)  export JAVA_HOME=/usr/lib/jvm/java-${JAVA_VER}-openjdk-amd64 ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

# ── Android SDK ───────────────────────────────────────────────────────────────
install_cmdline_tools() {
  [ -f "$ANDROID_SDK/cmdline-tools/latest/bin/sdkmanager" ] && return
  mkdir -p "$ANDROID_SDK/cmdline-tools"
  local tmp; tmp="$(mktemp --suffix=.zip)"
  curl -sL "$CMDLINE_TOOLS_URL" -o "$tmp"
  rm -rf /tmp/cmdline-unpack
  unzip -q "$tmp" -d /tmp/cmdline-unpack
  mv /tmp/cmdline-unpack/cmdline-tools "$ANDROID_SDK/cmdline-tools/latest"
  rm -f "$tmp"; rm -rf /tmp/cmdline-unpack
}

install_from_zip() {
  local url="$1" dest="$2"
  [ -d "$dest" ] && return
  local tmp; tmp="$(mktemp --suffix=.zip)"
  curl -sL "$url" -o "$tmp"
  mkdir -p "$(dirname "$dest")"
  unzip -q "$tmp" -d "$(dirname "$dest")"
  rm -f "$tmp"
}

install_arm64_sdk() {
  # lzhiyong ships native aarch64 build-tools (35.0.2) and platform-tools
  local url="https://github.com/lzhiyong/android-sdk-tools/releases/download/35.0.2/android-sdk-tools-static-aarch64.zip"
  local tmp; tmp="$(mktemp --suffix=.zip)"
  curl -sL "$url" -o "$tmp"
  rm -rf /tmp/sdk-unpack
  unzip -q "$tmp" -d /tmp/sdk-unpack
  mkdir -p "$ANDROID_SDK/build-tools/35.0.2" "$ANDROID_SDK/platform-tools"
  cp /tmp/sdk-unpack/build-tools/* "$ANDROID_SDK/build-tools/35.0.2/"
  cp /tmp/sdk-unpack/platform-tools/* "$ANDROID_SDK/platform-tools/"
  rm -f "$tmp"; rm -rf /tmp/sdk-unpack
}

install_cmdline_tools
export PATH="$PATH:$ANDROID_SDK/cmdline-tools/latest/bin"
export ANDROID_HOME="$ANDROID_SDK"
export ANDROID_SDK_ROOT="$ANDROID_SDK"

if [ "$ARCH" = "aarch64" ]; then
  [ -f "$ANDROID_SDK/build-tools/35.0.2/aapt2" ] || install_arm64_sdk
  install_from_zip "https://dl.google.com/android/repository/platform-35_r02.zip" \
    "$ANDROID_SDK/platforms/android-35"
else
  install_from_zip "https://dl.google.com/android/repository/platform-tools-latest-linux.zip" \
    "$ANDROID_SDK/platform-tools"
  install_from_zip "https://dl.google.com/android/repository/build-tools_r35_linux.zip" \
    "$ANDROID_SDK/build-tools/35.0.0"
  # some archives unpack to "android-15"; normalize
  [ -d "$ANDROID_SDK/build-tools/android-15" ] && [ ! -d "$ANDROID_SDK/build-tools/35.0.0" ] \
    && mv "$ANDROID_SDK/build-tools/android-15" "$ANDROID_SDK/build-tools/35.0.0" || true
  install_from_zip "https://dl.google.com/android/repository/platform-35_r02.zip" \
    "$ANDROID_SDK/platforms/android-35"
fi

yes | "$ANDROID_SDK/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null 2>&1 || true

# ── Gradle (standalone, used once to generate the wrapper) ────────────────────
if [ ! -x "/opt/gradle-${GRADLE_VER}/bin/gradle" ]; then
  tmp="$(mktemp --suffix=.zip)"
  curl -sL "https://services.gradle.org/distributions/gradle-${GRADLE_VER}-bin.zip" -o "$tmp"
  unzip -q "$tmp" -d /opt
  rm -f "$tmp"
fi
ln -sf "/opt/gradle-${GRADLE_VER}/bin/gradle" /usr/local/bin/gradle

# ── Debug keystore (used to sign release APKs of this template) ───────────────
KEYSTORE="${HOME:-/root}/.android/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  mkdir -p "$(dirname "$KEYSTORE")"
  keytool -genkey -v -keystore "$KEYSTORE" \
    -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi

# ── Gradle wrapper (one-time bootstrap) ───────────────────────────────────────
if [ ! -f "$SCRIPT_DIR/src/gradle/wrapper/gradle-wrapper.jar" ]; then
  (cd "$SCRIPT_DIR/src" && gradle wrapper --gradle-version "$GRADLE_VER" --distribution-type bin >/dev/null)
fi

cat <<EOF

════════════════════════════════════════════════
Environment ready.
  Arch:         $ARCH
  JDK:          $(java -version 2>&1 | head -1)
  ANDROID_HOME: $ANDROID_SDK
  Gradle:       $GRADLE_VER
Next: ./build.sh [--debug]
════════════════════════════════════════════════
EOF
