#!/usr/bin/env bash
# Copy this worker into its dedicated remote workspace and build there offline.
# Usage: bash ./deploy-build.sh [--debug|--release]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REMOTE_HOST="${ARMPORT_WORKER_HOST:-root@172.17.0.4}"
REMOTE_PORT="${ARMPORT_WORKER_PORT:-2222}"
SSH_KEY="${ARMPORT_WORKER_SSH_KEY:-$HOME/.ssh/id_dropbear}"
REMOTE_DIR=/workspace/armport-android-remote-worker
BUILD_TYPE="${1:---debug}"

case "$BUILD_TYPE" in
  --debug|--release) ;;
  *) echo "usage: bash ./deploy-build.sh [--debug|--release]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: bash ./deploy-build.sh [--debug|--release]" >&2; exit 2; }
[ -r "$SSH_KEY" ] || { echo "SSH key is unavailable: $SSH_KEY" >&2; exit 1; }

ssh_options=(-i "$SSH_KEY" -p "$REMOTE_PORT" -o BatchMode=yes)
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
  native/sr_oracle/instance_oracle_abi.h \
  native/sr_oracle/instance_oracle_trampoline_bytes.h \
  native/sr_oracle/instance_oracle_trampoline.S | \
  ssh "${ssh_options[@]}" "$REMOTE_HOST" \
    "mkdir -p '$REMOTE_DIR/shared-native' && cd '$REMOTE_DIR/shared-native' && tar -xf - --strip-components=1"

echo "Building $BUILD_TYPE in $REMOTE_DIR (offline)"
ssh "${ssh_options[@]}" "$REMOTE_HOST" \
  "cd '$REMOTE_DIR' && bash ./build.sh '$BUILD_TYPE'"
