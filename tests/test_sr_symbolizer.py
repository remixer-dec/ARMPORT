from __future__ import annotations

import gzip
import json
import io
from contextlib import redirect_stdout, redirect_stderr
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.cli import main as cli_main
from armport.sr_function import _strip_instruction_map_sections
from armport.sr_symbolizer import (
    audit_product_instruction_map,
    load_symbolizer_artifact,
    symbolize_pc,
    write_symbolizer_artifact,
)


class SrSymbolizerTests(unittest.TestCase):
    def test_native_thunk_elf_extent_and_exact_arm_or_thumb_return_site(self):
        assembler=shutil.which('aarch64-linux-gnu-as')
        linker=shutil.which('aarch64-linux-gnu-gcc')
        if not assembler or not linker: self.skipTest('AArch64 toolchain unavailable')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); library=self._library(root/'input')
            with gzip.open(library/'sr-map.jsonl.gz','rt') as stream: records=[json.loads(line) for line in stream]
            records[0]['instruction']='bl'
            records[-1]['instruction']='blx'
            with gzip.GzipFile(library/'sr-map.jsonl.gz','wb',mtime=0) as stream:
                for row in records: stream.write((json.dumps(row)+'\n').encode())
            source=root/'native.s';obj=root/'native.o';image=root/'libfixture.so'
            source.write_text('.text\n.globl sr_f_1000\n.type sr_f_1000,%function\n'
                              'sr_f_1000: .rept 3\nnop\n.endr\n.size sr_f_1000,.-sr_f_1000\n'
                              '.globl sr_f_2000\n.type sr_f_2000,%function\n'
                              'sr_f_2000: .rept 5\nnop\n.endr\n.size sr_f_2000,.-sr_f_2000\n'
                              '.globl sr_thunk_test\n.type sr_thunk_test,%function\n'
                              'sr_thunk_test: brk #8\nret\n.size sr_thunk_test,.-sr_thunk_test\n'
                              '.data\n.globl sr_library_tables_anchor\nsr_library_tables_anchor: .xword 0\n'
                              '.section .note.GNU-stack,"",%progbits\n')
            subprocess.run([assembler,'-o',obj,source],check=True,capture_output=True)
            subprocess.run([linker,'-shared','-nostdlib',obj,'-o',image],check=True,capture_output=True)
            report=write_symbolizer_artifact({'libfixture.so':library},root/'kit',build_id='native-thunk',linked_images={'libfixture.so':image})
            artifact=load_symbolizer_artifact(Path(report['artifact']));lm=artifact['libraries'][0]
            thunk=next(r for r in lm['native_symbols'] if r['symbol']=='sr_thunk_test')
            for lr,pc in ((0x1004,0x1000),(0x2003,0x2000)):
                found=symbolize_pc(artifact,library='libfixture.so',pc=thunk['host_start'],guest_lr=lr)
                self.assertEqual((found['source'],found['native_symbol'],found['guest_pc']),('linked_native_symbol','sr_thunk_test',pc))
                self.assertEqual(found['guest_call_site_status'],'MAPPED_RETURN_SITE')
            with self.assertRaises(InputError): symbolize_pc(artifact,library='libfixture.so',pc=thunk['host_start'],guest_lr=0x1008)
            with self.assertRaises(InputError): symbolize_pc(artifact,library='libfixture.so',pc=thunk['host_end'])
            log=root/'fatal.txt';offset=thunk['host_start']-lm['runtime_table_anchor']
            log.write_text(f'SR-REPORT pc library=libfixture.so host-offset={offset:x}\n')
            out=io.StringIO()
            with redirect_stdout(out): result=cli_main(['sr','symbolize','--map',report['artifact'],'--input',str(log),'--guest-lr','0x1004'])
            self.assertEqual(result,0)
            self.assertEqual(json.loads(out.getvalue())['guest_pc'],0x1000)

    def test_linked_trap_trailer_requires_owned_guest_pc_and_known_brk(self):
        assembler=shutil.which('aarch64-linux-gnu-as')
        linker=shutil.which('aarch64-linux-gnu-gcc')
        if not assembler or not linker:self.skipTest('AArch64 toolchain unavailable')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            source=root/'traps.s'
            source.write_text('.text\n.globl sr_f_1000\n.type sr_f_1000,%function\n'
                'sr_f_1000: nop\nnop\nnop\nbrk #2\n.word 0x1004\n'
                'brk #2\n.word 0x9998\nbrk #999\n.word 0x1000\n'
                '.size sr_f_1000,.-sr_f_1000\n.globl sr_f_2000\n.type sr_f_2000,%function\n'
                'sr_f_2000: .rept 5\nnop\n.endr\n.size sr_f_2000,.-sr_f_2000\n'
                '.data\n.globl sr_library_tables_anchor\n.hidden sr_library_tables_anchor\n'
                'sr_library_tables_anchor: .xword 0\n.section .note.GNU-stack,"",%progbits\n')
            obj=root/'traps.o';image=root/'libfixture.so'
            subprocess.run([assembler,'-o',obj,source],check=True,capture_output=True)
            subprocess.run([linker,'-shared','-nostdlib',obj,'-o',image],check=True,capture_output=True)
            report=write_symbolizer_artifact({'libfixture.so':self._library(root/'input')},root/'kit',
                build_id='traps',linked_images={'libfixture.so':image},include_trap_stubs=True)
            artifact=load_symbolizer_artifact(Path(report['artifact']))
            library=artifact['libraries'][0]
            self.assertEqual(len(library['instructions']),4)
            self.assertEqual(len(library['trap_stubs']),1)
            stub=library['trap_stubs'][0]
            found=symbolize_pc(artifact,library='libfixture.so',pc=stub['host_start'])
            self.assertEqual((found['guest_pc'],found['trap_code']),(0x1004,'SR_UNOWNED'))
            self.assertEqual(found['source'],'linked_out_of_line_brk')
            for pc in (stub['host_start']+4,stub['host_start']+8,stub['host_start']+16):
                with self.assertRaises(InputError):symbolize_pc(artifact,library='libfixture.so',pc=pc)

    def _library(self, root: Path) -> Path:
        library = root / "libfixture.so"
        library.mkdir(parents=True)
        records = [
            {
                "function": "fixture:first",
                "symbol": "sr_f_1000",
                "host_start": 0,
                "host_end": 4,
                "guest_pc": 0x1000,
                "isa": "A32",
                "size": 4,
                "encoding": "0000a0e1",
                "instruction": "nop",
                "shared_tail": True,
            },
            {
                "function": "fixture:first",
                "symbol": "sr_f_1000",
                "host_start": 4,
                "host_end": 8,
                "guest_pc": 0x1004,
                "isa": "A32",
                "size": 4,
                "encoding": "0000a0e1",
                "instruction": "nop",
            },
            {
                "function": "fixture:first",
                "symbol": "sr_f_1000",
                "host_start": 8,
                "host_end": 12,
                "guest_pc": 0x1008,
                "isa": "A32",
                "size": 4,
                "encoding": "1eff2fe1",
                "instruction": "bx",
            },
            {
                "function": "fixture:second",
                "symbol": "sr_f_2000",
                "host_start": 16,
                "host_end": 20,
                "guest_pc": 0x2000,
                "isa": "T16",
                "size": 2,
                "encoding": "00bf",
                "instruction": "nop",
            },
        ]
        with gzip.GzipFile(library / "sr-map.jsonl.gz", "wb", mtime=0) as handle:
            for record in records:
                handle.write((json.dumps(record, sort_keys=True) + "\n").encode())
        (library / "entries.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "function": "fixture:first", "guest": 0x1000,
                    "kind": "primary_function_entry",
                }, sort_keys=True),
                json.dumps({
                    "function": "fixture:first", "guest": 0x1004,
                    "kind": "call_target_entry",
                }, sort_keys=True),
                json.dumps({
                    "function": "fixture:second", "guest": 0x2000,
                    "kind": "primary_function_entry",
                }, sort_keys=True),
            ]) + "\n",
            encoding="utf-8",
        )
        return library

    def test_function_table_and_exact_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = self._library(root)
            first = write_symbolizer_artifact(
                {"libfixture.so": library}, root / "kit-a", build_id="c7-fixture"
            )
            second = write_symbolizer_artifact(
                {"libfixture.so": library}, root / "kit-b", build_id="c7-fixture"
            )
            self.assertEqual(first["functions"], 2)
            self.assertEqual(first["instructions"], 4)
            self.assertEqual(
                (root / "kit-a" / "sr-map-c7-fixture.json.gz").read_bytes(),
                (root / "kit-b" / "sr-map-c7-fixture.json.gz").read_bytes(),
            )
            artifact = load_symbolizer_artifact(
                root / "kit-a" / "sr-map-c7-fixture.json.gz"
            )
            for pc, guest in ((0, 0x1000), (4, 0x1004), (11, 0x1008), (16, 0x2000)):
                result = symbolize_pc(artifact, library="libfixture.so", pc=pc)
                self.assertEqual(result["guest_pc"], guest)
            self.assertEqual(
                symbolize_pc(artifact, library="libfixture.so", pc=0x1004, load_base=0x1000)[
                    "host_offset"
                ],
                4,
            )

    def test_gap_and_ambiguous_map_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = self._library(root)
            report = write_symbolizer_artifact(
                {"libfixture.so": library}, root / "kit", build_id="c7-fixture"
            )
            artifact = load_symbolizer_artifact(Path(report["artifact"]))
            with self.assertRaises(InputError):
                symbolize_pc(artifact, library="libfixture.so", pc=12)

    def test_runtime_offsets_require_a_bound_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = self._library(root)
            report = write_symbolizer_artifact({"libfixture.so": library}, root / "kit", build_id="unbound")
            artifact = load_symbolizer_artifact(Path(report["artifact"]))
            with self.assertRaisesRegex(InputError, "bound linked-image anchor"):
                symbolize_pc(artifact, library="libfixture.so", pc=-4, runtime_anchor_relative=True)

    def test_product_object_has_no_instruction_map_after_strip(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        objcopy = shutil.which("aarch64-linux-gnu-objcopy")
        if assembler is None or objcopy is None:
            self.skipTest("AArch64 binutils are unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fixture.S"
            source.write_text(
                ".arch armv8-a\n.text\n.globl fixture\nfixture:\nnop\n"
                ".section .sr_map,\"a\",%progbits\n.word 0x1000\n"
                ".section .note.GNU-stack,\"\",%progbits\n",
                encoding="utf-8",
            )
            obj = root / "fixture.o"
            subprocess.run([assembler, "-o", obj, source], check=True, capture_output=True)
            with obj.open("rb") as handle:
                self.assertIsNotNone(ELFFile(handle).get_section_by_name(".sr_map"))
            self.assertEqual(_strip_instruction_map_sections(root), 1)
            with obj.open("rb") as handle:
                self.assertIsNone(ELFFile(handle).get_section_by_name(".sr_map"))

    def test_linked_image_rebases_ranges_and_has_no_product_map(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        linker = shutil.which("aarch64-linux-gnu-gcc")
        if assembler is None or linker is None:
            self.skipTest("AArch64 toolchain is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "linked.S"
            source.write_text(
                ".arch armv8-a\n.text\n.globl sr_f_1000\n.type sr_f_1000,%function\n"
                "sr_f_1000:\nnop\nnop\nnop\n.size sr_f_1000,.-sr_f_1000\n"
                ".globl sr_f_2000\n.type sr_f_2000,%function\n"
                "sr_f_2000:\nnop\n.size sr_f_2000,.-sr_f_2000\n"
                ".data\n.p2align 3\n.globl sr_library_tables_anchor\n"
                ".hidden sr_library_tables_anchor\nsr_library_tables_anchor:\n.xword 0\n"
                ".section .note.GNU-stack,\"\",%progbits\n",
                encoding="utf-8",
            )
            obj = root / "linked.o"
            image = root / "libfixture.so"
            subprocess.run([assembler, "-o", obj, source], check=True, capture_output=True)
            extra_source = root / "mapping.S"
            extra_source.write_text(".text\nnop\n.section .note.GNU-stack,\"\",%progbits\n")
            extra_object = root / "mapping.o"
            subprocess.run([assembler, "-o", extra_object, extra_source], check=True, capture_output=True)
            subprocess.run(
                [linker, "-shared", "-nostdlib", "-Wl,--build-id=none", obj, extra_object, "-o", image],
                check=True,
                capture_output=True,
            )
            library = self._library(root / "map-input")
            report = write_symbolizer_artifact(
                {"libfixture.so": library}, root / "kit", build_id="c7-linked",
                linked_images={"libfixture.so": image},
            )
            artifact = load_symbolizer_artifact(Path(report["artifact"]))
            with image.open("rb") as handle:
                elf = ELFFile(handle)
                symbol = next(
                    symbol for section in elf.iter_sections()
                    if hasattr(section, "iter_symbols")
                    for symbol in section.iter_symbols()
                    if symbol.name == "sr_f_1000"
                )
                base = int(symbol["st_value"])
            self.assertEqual(
                symbolize_pc(artifact, library="libfixture.so", pc=base + 4)["guest_pc"],
                0x1004,
            )
            self.assertEqual(audit_product_instruction_map(image)["decision"], "PASS")
            anchor = artifact["libraries"][0]["runtime_table_anchor"]
            offset = base + 4 - anchor
            self.assertLess(offset, 0)
            self.assertEqual(symbolize_pc(artifact, library="libfixture.so", pc=offset,
                                         runtime_anchor_relative=True)["guest_pc"], 0x1004)
            with self.assertRaisesRegex(InputError, "bound linked-image anchor"):
                symbolize_pc(artifact, library="libfixture.so", pc=offset, load_base=1,
                             runtime_anchor_relative=True)
            log = root / "trap.log"
            log.write_text(f"F armport-sr: SR-REPORT pc library=libfixture.so host-offset=-{abs(offset):08x}\n")
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(io.StringIO()):
                status = cli_main(["sr", "symbolize", "--map", report["artifact"], "--input", str(log)])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue())["guest_pc"], 0x1004)


if __name__ == "__main__":
    unittest.main()
