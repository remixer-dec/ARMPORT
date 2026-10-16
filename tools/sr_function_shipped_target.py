#!/usr/bin/env python3
"""Prepare B3 boundary metadata using a final Android DSO, without relinking it."""
from __future__ import annotations

import argparse
from pathlib import Path

from armport.errors import InputError
from armport.io import sha256_file, write_json
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage, build_native_function_target
from armport.sr_shipped_elf import intercept_assembly, product_intercept_symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emit-library', type=Path, required=True)
    parser.add_argument('--shipped-dso', type=Path, required=True)
    parser.add_argument('--runner', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_SHIPPED_TARGET: output already exists')
    object_count, stubs = product_intercept_symbols(args.emit_library)
    if not args.runner.exists():
        build_native_function_target(args.runner)
    runner = NativeFunctionTargetRunner(args.runner)
    image = SrProductFunctionImage(args.shipped_dso, args.emit_library/'entries.jsonl', runner,
                                   shipped_intercepts=stubs)
    image.configure(sorted(image.function_ids)[0]); image.restore()
    args.output.mkdir()
    (args.output/'intercepts.S').write_text(intercept_assembly(stubs))
    write_json(args.output/'link-summary.json', {
        'schema': 'sr_shipped_function_target_v1', 'decision': 'PASS',
        'library': args.emit_library.name, 'objects': object_count,
        'function_owners': len(image.function_ids), 'intercept_stubs': len(stubs),
        'product': str(args.shipped_dso.resolve()), 'product_sha256': sha256_file(args.shipped_dso),
        'translated_instruction_bytes': 'verbatim-final-ELF-relative-layout',
        'translated_bytes': sum(b-a for a,b in image._shipped.plan.translated_ranges),
        'constructors_run': False, 'promotion': 'BLOCKED_ON_SAME_APK_BYTES_AND_B3',
    })
    print(f'shipped-target=PASS library={args.emit_library.name} owners={len(image.function_ids)} stubs={len(stubs)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
