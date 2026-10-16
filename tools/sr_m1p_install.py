#!/usr/bin/env python3
"""Install the separate M1P package via MCP and preserve the product boundary."""
import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
if __package__:
    from .sr_adb_mcp_pull import AdbMcp
else:
    from sr_adb_mcp_pull import AdbMcp

PRODUCT = 'com.taleworlds.mbwarband'
VARIANT = PRODUCT + '.m1p'


def verify(client, package, boundary):
    q = shlex.quote
    guards = '\n'.join('test "$(sha256sum "$libs/%s" | cut -d " " -f 1)" = %s'
                       % (name, q(identity)) for name,identity in boundary['library_sha256'].items())
    result = client.shell(f'''set -eu
apk=$(pm path {package} | head -1 | cut -d : -f 2)
test -n "$apk"
test "$(stat -c %s "$apk")" -eq {boundary['apk_bytes']}
test "$(sha256sum "$apk" | cut -d ' ' -f 1)" = {q(boundary['apk_sha256'])}
libs=${{apk%/*}}/lib/arm64
{guards}
echo M1P_BYTES_PASS
''').strip()
    if result != 'M1P_BYTES_PASS': raise ValueError('M1P_INSTALLED_BYTES_MISMATCH')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--baseline',type=Path,required=True)
    args=parser.parse_args()
    candidate=json.loads((args.run/'variant-candidate-boundary.json').read_text())
    product=json.loads((args.baseline/'product-installed-boundary.json').read_text())
    if candidate['package']!=VARIANT or candidate['product_replacement']:
        raise ValueError('M1P_SEPARATE_VARIANT_REQUIRED')
    expected={'libMBExpMobile.so','libfmodex.so','libsr_m1p.so','libshadowhook.so',
              'libshadowhook_nothing.so','libbytehook.so'}
    if set(candidate['library_sha256'])!=expected: raise ValueError('M1P_EXACT_LIBRARY_SET_REQUIRED')
    client=AdbMcp(Path('/root/.codex_2/config.toml'))
    verify(client,PRODUCT,product)
    destination='/data/local/tmp/sr-m1p-x18-install/variant.apk'
    subprocess.run([sys.executable,'tools/sr_adb_mcp_push_remote_apk.py',
                    '--remote-apk',candidate['apk_path'],'--device-apk',destination],check=True)
    client=AdbMcp(Path('/root/.codex_2/config.toml'))
    output=client.shell('pm install -r '+shlex.quote(destination)).strip()
    if output!='Success': raise ValueError('M1P_VARIANT_INSTALL_FAILED '+output[:150])
    verify(client,VARIANT,candidate)
    verify(client,PRODUCT,product)
    # This fixed MCP transport scratch is owned by this installer. Once both
    # installed boundaries pass, its duplicate APK is no longer needed.
    client.shell('rm -f ' + shlex.quote(destination))
    client.shell(f'pm grant {VARIANT} android.permission.READ_EXTERNAL_STORAGE; '
                 f'pm grant {VARIANT} android.permission.WRITE_EXTERNAL_STORAGE')
    installed=dict(candidate,decision='INSTALLED_BYTES_VERIFIED',product_unchanged=True)
    (args.run/'variant-installed-boundary.json').write_text(json.dumps(installed,indent=2)+'\n')
    print('M1P installed=PASS package='+VARIANT+' libraries=6 product_unchanged=PASS')


if __name__=='__main__':main()
