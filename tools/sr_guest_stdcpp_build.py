#!/usr/bin/env python3
"""Build and audit the retained Bionic ARM32 C++ ABI guest dependency."""
from __future__ import annotations

import argparse
import io
import shlex
import tarfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import write_json
from armport.remote_builder import RemoteBuilder, android_tool_env, builder_work_dir
from armport.sr_image import SrGuestImageSpec, _relocations
from armport.workflow_progress import WorkflowProgress

SOURCE = Path(__file__).resolve().parents[1] / "native/sr_guest_stdcpp"
FILES = ("__cxa_guard.cpp", "__cxa_pure_virtual.cpp", "private/bionic_futex.h",
         "private/libc_logging.h", "build.sh", "README.md")
EXPORTS = {"__cxa_guard_acquire", "__cxa_guard_release", "__cxa_guard_abort",
           "__cxa_pure_virtual"}
IMPORTS = {"__errno", "syscall", "__android_log_write", "abort"}


def audit(path: Path) -> dict:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = list(elf.get_section_by_name(".dynsym").iter_symbols())
        exported = {s.name for s in symbols if s.name and s['st_shndx'] != 'SHN_UNDEF'}
        imported = {s.name for s in symbols if s.name and s['st_shndx'] == 'SHN_UNDEF'}
        loads = [p for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
        tags = list(elf.get_section_by_name('.dynamic').iter_tags())
        forbidden = {'DT_INIT', 'DT_FINI', 'DT_INIT_ARRAY', 'DT_FINI_ARRAY',
                     'DT_PREINIT_ARRAY', 'DT_TEXTREL', 'DT_RELA'}
        checks = dict(
            arm32=elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM'
                  and elf['e_type'] == 'ET_DYN' and not int(elf['e_flags']) & 0x400,
            exports=exported == EXPORTS,
            imports=imported == IMPORTS,
            loads=bool(loads) and min(int(p['p_vaddr']) for p in loads) == 0
                  and max(int(p['p_vaddr']) + int(p['p_memsz']) for p in loads) <= 0x10000
                  and all(int(p['p_flags']) & 3 != 3 for p in loads),
            no_tls=all(p['p_type'] not in {'PT_TLS', 'PT_INTERP'} for p in elf.iter_segments()),
            no_initializers_or_textrel=not any(t.entry.d_tag in forbidden for t in tags),
            no_versions=not any(s.name.startswith('.gnu.version') for s in elf.iter_sections()),
            soname=any(t.entry.d_tag == 'DT_SONAME' and t.soname == 'libstdc++.so' for t in tags),
            arm_state=all(not int(s['st_value']) & 1 for s in symbols if s.name in EXPORTS),
        )
    relocations = _relocations(SrGuestImageSpec('libstdc++.so', path, 0x15000000))
    return dict(decision='PASS' if all(checks.values()) else 'FAIL', checks=checks,
                exports=len(exported), imports=len(imported), relocations=len(relocations),
                bytes=path.stat().st_size, execution='NOT_RUN')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-o', '--output-dir', type=Path, required=True)
    parser.add_argument('--remote-host')
    parser.add_argument('--remote-port', type=int)
    parser.add_argument('--ssh-key', type=Path)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        parser.error('output namespace must be empty')
    output.mkdir(parents=True, exist_ok=True)
    remote = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                    key=args.ssh_key, error_code="SR_GUEST_STDCPP_REMOTE")
    workflow = WorkflowProgress(output / 'progress.json', campaign='sr-guest-stdcpp-build',
                                stages=('remote-build', 'audit'))
    with workflow.stage('remote-build'):
        workflow.reporter.report(phase='two independent NDK guest C++ ABI builds', progress=0)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for name in FILES:
                archive.add(SOURCE / name, arcname=name)
        for index in (1, 2):
            directory = shlex.quote(builder_work_dir('armport-sr-guest-stdcpp/') + output.parent.name
                                    + '-' + output.name + '-' + str(index))
            remote.run(f'test ! -e {directory} && mkdir -p {directory} && tar -C {directory} -xf -',
                       stdin=buffer.getvalue())
            try:
                # Compiler temporaries stay on the build volume; the root overlay can be full.
                remote.run(f'cd {directory} && mkdir -p .tmp && TMPDIR=$PWD/.tmp '
                           f'{android_tool_env()}bash build.sh . out > build.log 2>&1')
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
        first = output / 'build-1/libstdc++.so'
        report = audit(first)
        report['deterministic'] = first.read_bytes() == (output / 'build-2/libstdc++.so').read_bytes()
        if not report['deterministic']:
            report['decision'] = 'FAIL'
        write_json(output / 'build-report.json', report)
        if report['decision'] != 'PASS':
            raise InputError('SR_GUEST_STDCXX: construction audit failed')
    print('guest-stdcpp=PASS exports=4 imports=4 determinism=PASS execution=NOT_RUN')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
