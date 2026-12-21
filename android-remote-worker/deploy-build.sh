#!/usr/bin/env bash
# Copy this worker into its dedicated remote workspace and build there offline.
# Usage: bash ./deploy-build.sh [--debug|--release]
# Reads the ARMPORT_* settings below from the environment (set -a; . ./.env).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REMOTE_HOST="${ARMPORT_WORKER_HOST:?set ARMPORT_WORKER_HOST}"
REMOTE_PORT="${ARMPORT_WORKER_PORT:-2222}"
SSH_KEY="${ARMPORT_WORKER_SSH_KEY:-}"
REMOTE_DIR="${ARMPORT_WORKER_APP_DIR:?set ARMPORT_WORKER_APP_DIR}"
NDK_ROOT="${ARMPORT_WORKER_NDK_ROOT:?set ARMPORT_WORKER_NDK_ROOT}"
SDK_ROOT="${ARMPORT_WORKER_SDK_ROOT:-}"
BUILD_TYPE="${1:---debug}"
SKIP_TESTS="${ARMPORT_WORKER_SKIP_TESTS:-0}"
# The builder's root overlay can be full; Gradle state and temporaries may live elsewhere.
REMOTE_GRADLE_HOME="${ARMPORT_WORKER_GRADLE_HOME:-}"
case "$SKIP_TESTS" in
  0|1) ;;
  *) echo "ARMPORT_WORKER_SKIP_TESTS must be 0 or 1" >&2; exit 1 ;;
esac
C2_INPUT_ROOT="${ARMPORT_GAME_LIB_DIR:?set ARMPORT_GAME_LIB_DIR}"
C4_FIXTURE="${ARMPORT_C4_FIXTURE:?set ARMPORT_C4_FIXTURE to the audited libsr_c4_eh_fixture.so}"

case "$BUILD_TYPE" in
  --debug|--release) ;;
  *) echo "usage: bash ./deploy-build.sh [--debug|--release]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: bash ./deploy-build.sh [--debug|--release]" >&2; exit 2; }
[ -z "$SSH_KEY" ] || [ -r "$SSH_KEY" ] || { echo "SSH key is unavailable: $SSH_KEY" >&2; exit 1; }
for product_image in libfmodex.so libMBExpMobile.so; do
  [ -r "$C2_INPUT_ROOT/$product_image" ] || {
    echo "missing SR-C2 product image: $C2_INPUT_ROOT/$product_image" >&2
    exit 1
  }
done

[ -r "$C4_FIXTURE" ] || { echo "missing SR-C4 fixture image: $C4_FIXTURE" >&2; exit 1; }

ssh_options=(-p "$REMOTE_PORT" -o BatchMode=yes)
[ -z "$SSH_KEY" ] || ssh_options+=(-i "$SSH_KEY")
ssh "${ssh_options[@]}" "$REMOTE_HOST" "test -d '$REMOTE_DIR'" || {
  echo "dedicated remote workspace is unavailable: $REMOTE_DIR" >&2
  exit 1
}

echo "Copying worker sources to $REMOTE_HOST:$REMOTE_DIR"
tar -C "$SCRIPT_DIR" \
  --exclude=src/app/build \
  --exclude=src/.gradle \
  --exclude=src/app/src/main/jniLibs \
  -cf - . | ssh "${ssh_options[@]}" "$REMOTE_HOST" \
    "cd '$REMOTE_DIR' && tar -xf -"

echo "Copying byte-identical shared SR native sources"
tar -C "$SCRIPT_DIR/.." -cf - \
  native/sr_form_exec/sr_exec_abi.h \
  native/sr_vectors/sr_vectors.h \
  native/sr_vectors/sr_vectors.c \
  native/sr_function/function_batch_abi.h \
  native/sr_function/function_svc_intercept.h \
  native/sr_guest_support/support_oracle_abi.h \
  native/sr_guest_support/sr_guest_support_abi.h \
  native/sr_image/loader_oracle_abi.h \
  native/sr_oracle/instance_oracle_abi.h \
  native/sr_oracle/instance_oracle_trampoline_bytes.h \
  native/sr_oracle/instance_oracle_trampoline.S | \
  ssh "${ssh_options[@]}" "$REMOTE_HOST" \
    "mkdir -p '$REMOTE_DIR/shared-native' && cd '$REMOTE_DIR/shared-native' && tar -xf - --strip-components=1"

echo "Copying the ledger-matching SR-C2 product images"
tar -C "$C2_INPUT_ROOT" -cf - libfmodex.so libMBExpMobile.so | \
  ssh "${ssh_options[@]}" "$REMOTE_HOST" \
    "mkdir -p '$REMOTE_DIR/c2-input' && cd '$REMOTE_DIR/c2-input' && tar -xf -"

echo "Copying the audited SR-C4 fixture image"
tar -C "$(dirname "$C4_FIXTURE")" -cf - "$(basename "$C4_FIXTURE")" | \
  ssh "${ssh_options[@]}" "$REMOTE_HOST" \
    "mkdir -p '$REMOTE_DIR/c2-input' && cd '$REMOTE_DIR/c2-input' && tar -xf -"

echo "Building $BUILD_TYPE in $REMOTE_DIR (offline)"
ssh "${ssh_options[@]}" "$REMOTE_HOST" \
  "cd '$REMOTE_DIR' && mkdir -p .tmp && \
   if [ -n '$REMOTE_GRADLE_HOME' ]; then export GRADLE_USER_HOME='$REMOTE_GRADLE_HOME'; fi && \
   if [ -n '$SDK_ROOT' ]; then export ANDROID_HOME='$SDK_ROOT'; fi && \
   TMPDIR='$REMOTE_DIR/.tmp' JAVA_TOOL_OPTIONS='-Djava.io.tmpdir=$REMOTE_DIR/.tmp' \
   ARMPORT_WORKER_APP_DIR='$REMOTE_DIR' ANDROID_NDK_ROOT='$NDK_ROOT' \
   ARMPORT_WORKER_SKIP_TESTS='$SKIP_TESTS' bash ./build.sh '$BUILD_TYPE'"
