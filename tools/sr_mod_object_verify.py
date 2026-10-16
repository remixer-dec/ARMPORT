#!/usr/bin/env python3
"""Execute frozen native source-control and compatible GPU object; no device."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tarfile

from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build = args.build.resolve(); out = args.output.resolve(); out.mkdir(exist_ok=False)
    admitted = json.loads((build/'object-build-report.json').read_text())
    if admitted['decision'] != 'PASS' or admitted['source'] != 'mods/builtin/gpu_resource_leak_fixes.cpp':
        raise ValueError('GPU_COMPATIBLE_OBJECT_ADMISSION_REQUIRED')
    artifact=build/admitted['artifact']
    if hashlib.sha256(artifact.read_bytes()).hexdigest() != admitted['artifact_sha256']:
        raise ValueError('ADMITTED_OBJECT_ARTIFACT_CHANGED')
    workflow = WorkflowProgress(out/'progress-context.json', campaign='M1P / SR-M1 GPU source-control replay',
        stages=('Native source-control execution', 'Compatible object execution and comparison'),
        reporter=ProgressReporter(script_name='M1P / SR-M1 object replay'))
    report = dict(decision='STOP', artifact_sha256=admitted['artifact_sha256'],
                  physical_arm32='NOT_RUN', device='NOT_RUN', game_verified=False, promotion=0)
    try:
        with tempfile.TemporaryDirectory(prefix='sr-mod-replay-', dir=REPO/'armport-workspace/tmp/live-m1p') as temp:
            temp = Path(temp)
            flags = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                     '-I'+str(STARTER/'src/app/src/main/cpp'), '-I'+str(REPO/'native/sr_hook'),
                     '-I'+str(REPO/'native/sr_runtime')]
            harness = REPO/'native/sr_hook/tests/mod_object_gpu_tests.cpp'
            with tarfile.open(artifact) as archive:
                for name in ('native.o','compatible.o'):
                    (temp/name).write_bytes(archive.extractfile(name).read())
            outputs = []
            for index, (object_name, mode) in enumerate((('native.o','control'), ('compatible.o','candidate'))):
                with workflow.stage(workflow.stages[index]):
                    binary = temp/mode
                    result = subprocess.run([*flags, str(harness), str(temp/object_name), str(STARTER/'src/app/src/main/cpp/modding/callbacks.cpp'), '-o', str(binary)],
                                            capture_output=True, text=True)
                    (out/(mode+'-link.log')).write_text(result.stdout+result.stderr)
                    if result.returncode: raise RuntimeError('SOURCE_CONTROL_LINK_FAILED '+result.stderr[-1200:])
                    result = subprocess.run([str(binary), mode], capture_output=True, text=True)
                    (out/(mode+'-execution.log')).write_text(result.stdout+result.stderr)
                    if result.returncode: raise RuntimeError('SOURCE_CONTROL_EXECUTION_FAILED '+mode)
                    outputs.append(result.stdout)
                    if index and outputs[0] != outputs[1]: raise RuntimeError('SOURCE_CONTROL_MISMATCH')
                    disabled=subprocess.run([str(binary),mode,'disabled'],capture_output=True,text=True)
                    (out/(mode+'-disabled.log')).write_text(disabled.stdout+disabled.stderr)
                    if disabled.returncode or disabled.stdout != 'source-control: disabled hooks=0\n':
                        raise RuntimeError('DISABLED_HOOK_SOURCE_CONTROL_MISMATCH '+mode)
            report.update(decision='PASS', hooks=2, cases=7, disabled_cases=1, adjacent_field_checks=2)
    except Exception as error:
        report['reason'] = str(error)[:1500]
        print('GPU object source-control gate=STOP '+str(error)[:500], flush=True)
        raise
    finally:
        (out/'source-control-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print('GPU object source-control=PASS hooks=2 cases=7 adjacent-field checks=2; device=NOT_RUN',flush=True)


if __name__ == '__main__': main()
