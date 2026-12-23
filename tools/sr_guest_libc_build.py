#!/usr/bin/env python3
"""Build and audit the 32-bit system functions that a game's libraries lack."""
from __future__ import annotations

import argparse
import io
import shlex
import tarfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.guest_libc import GUEST_LIBC, required_functions
from armport.io import write_json
from armport.remote_builder import RemoteBuilder, android_tool_env, builder_work_dir
from armport.sr_boundary import BoundaryImage, survey_boundary_imports
from armport.sr_image import SrGuestImageSpec, _relocations
from armport.workflow_progress import WorkflowProgress

SOURCE = Path(__file__).resolve().parents[1] / "native/sr_guest_libc"


def audit(path: Path, exports: list[str]) -> dict:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = list(elf.get_section_by_name(".dynsym").iter_symbols())
        exported = {s.name for s in symbols if s.name and s['st_shndx'] != 'SHN_UNDEF'}
        loads = [p for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
        tags = list(elf.get_section_by_name('.dynamic').iter_tags())
        forbidden = {'DT_INIT', 'DT_FINI', 'DT_INIT_ARRAY', 'DT_FINI_ARRAY',
                     'DT_PREINIT_ARRAY', 'DT_TEXTREL', 'DT_RELA'}
        checks = dict(
            arm32=elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM'
                  and elf['e_type'] == 'ET_DYN' and not int(elf['e_flags']) & 0x400,
            exports=exported == set(exports),
            loads=bool(loads) and min(int(p['p_vaddr']) for p in loads) == 0
                  and max(int(p['p_vaddr']) + int(p['p_memsz']) for p in loads) <= 0x100000
                  and all(int(p['p_flags']) & 3 != 3 for p in loads),
            no_tls=all(p['p_type'] not in {'PT_TLS', 'PT_INTERP'} for p in elf.iter_segments()),
            no_initializers_or_textrel=not any(t.entry.d_tag in forbidden for t in tags),
            no_versions=not any(s.name.startswith('.gnu.version') for s in elf.iter_sections()),
            soname=any(t.entry.d_tag == 'DT_SONAME' and t.soname == GUEST_LIBC for t in tags),
        )
    records = survey_boundary_imports([BoundaryImage(GUEST_LIBC, path)])['records']
    unknown = [row['symbol'] for row in records if row['category'] == 'UNDECLARED']
    checks['imports'] = not unknown
    relocations = _relocations(SrGuestImageSpec(GUEST_LIBC, path, 0x15000000))
    return dict(decision='PASS' if all(checks.values()) else 'FAIL', checks=checks,
                exports=sorted(exports), imports=[row['symbol'] for row in records], unknown_imports=unknown,
                relocations=len(relocations), bytes=path.stat().st_size, execution='NOT_RUN')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', action='append', required=True, metavar='NAME:PATH')
    parser.add_argument('-o', '--output-dir', type=Path, required=True)
    parser.add_argument('--remote-host')
    parser.add_argument('--remote-port', type=int)
    parser.add_argument('--ssh-key', type=Path)
    args = parser.parse_args()
    images = [BoundaryImage(name, Path(path)) for name, _, path in (item.partition(':') for item in args.image)]
    exports, missing = required_functions(images)
    if missing:
        raise InputError(f"SR_GUEST_LIBC: ARMport does not provide {', '.join(missing)}")
    if not exports:
        raise InputError('SR_GUEST_LIBC: these libraries need no 32-bit system functions')
    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        parser.error('output namespace must be empty')
    output.mkdir(parents=True, exist_ok=True)
    listing = output / 'exports.txt'
    listing.write_text(''.join(name + '\n' for name in exports))
    remote = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                    key=args.ssh_key, error_code="SR_GUEST_LIBC_REMOTE")
    workflow = WorkflowProgress(output / 'progress.json', campaign='sr-guest-libc-build',
                                stages=('remote-build', 'audit'))
    with workflow.stage('remote-build'):
        workflow.reporter.report(phase='two independent NDK builds', progress=0)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for path in sorted([*(p for p in SOURCE.glob("*.[ch]") if p.name != "tests.c"), SOURCE / 'build.sh']):
                archive.add(path, arcname=path.name)
            archive.add(listing, arcname='exports.txt')
        for index in (1, 2):
            directory = shlex.quote(builder_work_dir('armport-sr-guest-libc/') + output.parent.name
                                    + '-' + output.name + '-' + str(index))
            remote.run(f'test ! -e {directory} && mkdir -p {directory} && tar -C {directory} -xf -',
                       stdin=buffer.getvalue())
            try:
                # Compiler temporaries stay on the build volume; the root overlay can be full.
                remote.run(f'cd {directory} && mkdir -p .tmp && TMPDIR=$PWD/.tmp '
                           f'{android_tool_env()}bash build.sh . exports.txt out > build.log 2>&1')
            finally:
                log = remote.run(f'cat {directory}/build.log')
                (output / ('remote-build-' + str(index) + '.log')).write_bytes(log)
            payload = remote.run(f'tar -C {directory}/out -cf - .')
            destination = output / ('build-' + str(index))
            destination.mkdir()
            with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
                archive.extractall(destination, filter='data')
            workflow.reporter.report(phase='remote build complete', progress=index * 50)
    with workflow.stage('audit'):
        first = output / 'build-1' / GUEST_LIBC
        report = audit(first, exports)
        report['deterministic'] = first.read_bytes() == (output / 'build-2' / GUEST_LIBC).read_bytes()
        if not report['deterministic']:
            report['decision'] = 'FAIL'
        write_json(output / 'build-report.json', report)
        if report['decision'] != 'PASS':
            raise InputError('SR_GUEST_LIBC: construction audit failed; see build-report.json')
    print(f'guest-libc=PASS functions={len(exports)} determinism=PASS execution=NOT_RUN')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
