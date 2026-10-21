#!/usr/bin/env python3
"""Assemble bounded native helper forms; no source substitution or execution.

Construct every small byte count, both memset argument orders and declared
entry-stack saves. These are unbound compiler fragments, not source replay
certificates, executable helper replacements or a full game retranslation.
"""
import argparse
from collections import Counter
from pathlib import Path
import subprocess
import threading

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_engine_intrinsics import IntrinsicContract, StackWrite, native_body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--assembler', default='aarch64-linux-gnu-as')
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_ENGINE_INTRINSIC_CONSTRUCT: fresh output required')
    args.output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='Engine intrinsic construction')
    snapshot = dict(stage='Native helper construction', phase='Generating bounded forms', progress=0)
    reporter.report(snapshot)
    stopped = threading.Event()
    def heartbeat():
        while not stopped.wait(10):
            reporter.report(dict(snapshot))
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    report = dict(decision='CONSTRUCTING', source_qualification='NOT_RUN', source_bound=False)
    counts = Counter()
    try:
        forms = [('memcpy', 2, 1), ('memmove', 2, 1), ('memset', 2, 1),
                 ('memset', 1, 2), ('memclr', 1, 2)]
        arithmetic = ['sdiv32', 'udiv32', 'srem32', 'urem32', 'sdivmod32',
                      'udivmod32', 's64-to-f32', 'u64-to-f32']
        saves = ((), (StackWrite(-12, 'r0'), StackWrite(-8, 'r1'), StackWrite(-4, 'lr')))
        assembly = args.output/'intrinsics.s'
        with assembly.open('w') as handle:
            handle.write('.arch armv8-a\n.text\n.p2align 2\n')
            for stack in saves:
                variants = [(operation, size, value, count) for operation, size, value in forms
                            for count in range(257)]
                variants.extend((operation, 2, 1, None) for operation in arithmetic)
                for operation, size, value, count in variants:
                    index = counts['forms']
                    contract = IntrinsicContract(operation, 'sr_f_10000000',
                        frozenset({'r0', 'r1', 'r2', 'r3', 'r12', 'nzcv'}), size, value, False, stack)
                    slow = f'.Lintrinsic_slow_{index}'
                    body = native_body(contract, count=count, slow=slow)
                    if body is None:
                        raise InputError('SR_ENGINE_INTRINSIC_CONSTRUCT: declared form is unsupported')
                    handle.write(f'.Lintrinsic_{index}:\n'+'\n'.join(body)+'\nret\n'+slow+':\nret\n')
                    counts['forms'] += 1
                    counts['stack_forms' if stack else 'leaf_forms'] += 1
                    counts['operation_'+operation] += 1
        snapshot.update(phase='Assembling bounded forms', progress=80)
        reporter.report(snapshot)
        with (args.output/'assembly.log').open('w') as log:
            result = subprocess.run([args.assembler, '-o', str(args.output/'intrinsics.o'), str(assembly)],
                stdout=log, stderr=subprocess.STDOUT, check=False)
        if result.returncode:
            raise InputError('SR_ENGINE_INTRINSIC_CONSTRUCT: assembly failed; log retained')
        report.update(decision='CONSTRUCTED_NOT_SOURCE_BOUND', counts=dict(counts))
        print('construction=PASS forms=%d leaf=%d stack=%d sizes=0..256 source_qualification=NOT_RUN' % (
            counts['forms'], counts['leaf_forms'], counts['stack_forms']), flush=True)
    except Exception as error:
        report.update(decision='STOP', failure=str(error), counts=dict(counts))
        raise
    finally:
        write_json(args.output/'construction.json', report)
        snapshot.update(phase=report['decision'], progress=100 if report['decision'] != 'STOP' else snapshot['progress'])
        reporter.report(snapshot)
        stopped.set()
        thread.join()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
