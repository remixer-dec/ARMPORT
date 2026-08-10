#!/bin/bash

set -e
set -o pipefail
set -u

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
FILES_DIR="$(readlink -f "$SCRIPT_DIR/files")"

# check user to be non-root
if [ $(id -u) -eq 0 ]; then
  echo "This script must not run as root"
  exit 1
fi

# build/install kernel module
make -C ${SCRIPT_DIR}/../kernel-module modules
sudo make -C ${SCRIPT_DIR}/../kernel-module modules_install
sudo sh -c 'echo "mproj32" >> /etc/modules'
sudo depmod

# install mproj files
echo "install mproj files ..."
sudo install -m 755 -o root -g root "${FILES_DIR}/mproj" "/usr/local/bin/mproj"
sudo install -m 755 -o root -g root "${FILES_DIR}/mproj_translator" "/usr/local/bin/mproj_translator"
sudo install -m 755 -o root -g root "${FILES_DIR}/mproj_pretranslator" "/usr/local/bin/mproj_pretranslator"
sudo install -m 755 -o root -g root "${FILES_DIR}/mproj-coredump" "/usr/local/bin/mproj-coredump"
sudo install -m 755 -o root -g root "${FILES_DIR}/mproj-coredump-pipe" "/usr/local/bin/mproj-coredump-pipe"

sudo install -m 755 -o root -g root -d "/usr/local/lib/binfmt.d"
sudo install -m 644 -o root -g root "${FILES_DIR}/binfmt.conf" "/usr/local/lib/binfmt.d/mproj.conf"

sudo install -m 755 -o root -g root -d "/usr/local/share/doc/mproj"
sudo install -m 644 -o root -g root "${FILES_DIR}/NOTICE.txt" "/usr/local/share/doc/mproj/NOTICE.txt"
sudo install -m 644 -o root -g root "${FILES_DIR}/THIRD_PARTY.html" "/usr/local/share/doc/mproj/THIRD_PARTY.html"

sudo systemctl restart systemd-binfmt

echo "All done!"
