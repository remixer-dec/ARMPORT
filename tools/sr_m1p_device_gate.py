#!/usr/bin/env python3
"""Run first-map/policy admission for the installed separate M1P variant."""
import argparse
import json
import re
from pathlib import Path
from sr_adb_mcp_pull import AdbMcp
from sr_m1p_install import PRODUCT, VARIANT, verify


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    args=parser.parse_args()
    boundary=json.loads((args.run/'variant-installed-boundary.json').read_text())
    plan=json.loads((args.run/'plan.json').read_text())
    client=AdbMcp(Path('/root/.codex_2/config.toml'))
    verify(client,VARIANT,boundary)
    response=client.shell(f'''set -eu
am force-stop {PRODUCT}
am force-stop {VARIANT}
stamp=$(date '+%m-%d %H:%M:%S.000')
am start -W -n {VARIANT}/.MBNativeActivity
sleep 12
echo M1P_FIRST_PID
pidof {VARIANT} || true
echo M1P_STARTUP_LOG
logcat -d -b main,system,crash -v threadtime -T "$stamp" SR-M1P:I ModFramework:I ModHooks:I AndroidRuntime:E DEBUG:E '*:S'
''')
    (args.run/'device-first-admission.log').write_text(response)
    match=re.search(r'gate=hook_map matched=(\d+) total=(\d+)',response)
    pid=re.search(r'M1P_FIRST_PID\s*\n(\d+)\s*\nM1P_STARTUP_LOG',response)
    count=plan['hook_map_entries']
    reasons=[]
    if not pid:reasons.append('PROCESS_NOT_RUNNING')
    if 'gate=jni helper=owned version=1.6' not in response:
        reasons.append('HELPER_JNI_NOT_PROVED')
    if 'gate=jni ByteDance=initialized ShadowHook=UNIQUE ByteHook=MANUAL' not in response:
        reasons.append('OFFICIAL_JNI_INIT_NOT_PROVED')
    if not match or tuple(map(int,match.groups()))!=(count,count):reasons.append('EXACT_MAP_GATE_NOT_PROVED')
    if 'gate=policy CHAIN_plus_CHAIN=accepted REPLACE_plus_CHAIN=rejected' not in response:
        reasons.append('FRAMEWORK_POLICY_NOT_PROVED')
    if 'gate=installed functions=2 import=eglSwapBuffers framework=existing' not in response:
        reasons.append('ALL_HOOKS_NOT_INSTALLED')
    if 'gate=FAIL' in response or 'Fatal signal' in response or 'FATAL EXCEPTION' in response:
        reasons.append('RUNTIME_FAILURE')
    result=dict(decision='STOP' if reasons else 'PASS',gate='M1P_MAP_AND_POLICY',
                matched=int(match[1]) if match else 0,total=count,
                first_pid=int(pid[1]) if pid else None,reasons=reasons,promotion=0)
    (args.run/'device-first-admission.json').write_text(json.dumps(result,indent=2)+'\n')
    print('M1P device_gate=%s hook_map=%d/%d reasons=%s' % (result['decision'],result['matched'],count,','.join(reasons) or 'none'))
    if reasons:raise SystemExit(2)


if __name__=='__main__':main()
