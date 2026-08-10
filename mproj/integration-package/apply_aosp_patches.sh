#!/bin/bash
set -e

if [ "$#" != "2" ]; then
	echo "Usage: $0 PATCH_DIR AOSP_DIR"
	exit 1
fi

PATCH_DIR=$(realpath $1)
AOSP_DIR=$(realpath $2)

cd ${PATCH_DIR}
for PATCH in $(find . -name '*.patch' -type f); do
    cd ${AOSP_DIR}/$(dirname ${PATCH})
    echo "Applying ${PATCH}"
    patch --no-backup-if-mismatch -p1 < ${PATCH_DIR}/${PATCH} || true
done
