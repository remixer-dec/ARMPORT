from __future__ import annotations

import gzip
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_module import (
    _address_taken_import_slots,
    _audit_translated_text_bounds,
    _boundary_ranges,
    ModuleBoundary,
    ModuleLibrary,
    ModuleTrampoline,
    _g2g_requires_dispatch,
    _is_weak_absent_binding,
    _module_progress,
    _render_m0_stubs,
    _render_direct_import_thunks,
    _resolve_direct_import_thunks,
    load_product_module_inputs,
    render_library_tables,
)
from armport.sr_product import load_product_profile


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def _emit(root: Path, name: str, guest: int) -> Path:
    directory = root / name
    directory.mkdir()
    symbol = f"sr_f_{guest:08x}"
    (directory / "entries.jsonl").write_text(
        json.dumps({
            "function": name,
            "guest": guest,
            "kind": "primary_function_entry",
            "mode": "arm",
            "rva": guest & 0x0fff_ffff,
            "symbol": symbol,
        }, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _write_json(directory / "function-table.json", {"functions": [{
        "symbol": symbol,
        "host_start": 0,
        "host_end": 12,
        "guest_entry": guest,
    }]})
    return directory


class SrModuleTableTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('gcc'), 'native compiler required')
    def test_linked_generated_text_excludes_native_thunk_and_preserves_guest_trap_literal(self):
        from elftools.elf.elffile import ELFFile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = {
                'begin': '.text\n.global sr_fixture_text_begin\nsr_fixture_text_begin:\n',
                'translated': '.text\n.global translated_guest\n.type translated_guest,%function\n'
                              'translated_guest: nop\nret\n.size translated_guest,.-translated_guest\n'
                              '.global translated_trap\ntranslated_trap: brk #9\n.word 0x10001000\n',
                'native': '.text\n.global native_thunk\n.type native_thunk,%function\n'
                          'native_thunk: brk #9\nret\n.size native_thunk,.-native_thunk\n',
                'end': '.text\n.global sr_fixture_text_end\nsr_fixture_text_end:\n',
            }
            for name, text in sources.items():
                (root/(name+'.S')).write_text(text)
                subprocess.run(['gcc','-c',root/(name+'.S'),'-o',root/(name+'.o')],check=True,capture_output=True)
            for label, order in [('broad',['begin','translated','native','end']),
                                 ('tight',['begin','translated','end','native'])]:
                binary=root/(label+'.so')
                subprocess.run(['gcc','-shared','-nostdlib',*(root/(n+'.o') for n in order),'-o',binary],check=True,capture_output=True)
                with binary.open('rb') as stream:
                    elf=ELFFile(stream)
                    if label=='broad':
                        with self.assertRaisesRegex(InputError,'native function inside'):
                            _audit_translated_text_bounds(elf,root/'translated.o','fixture')
                    else:
                        _audit_translated_text_bounds(elf,root/'translated.o','fixture')
                        symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
                        self.assertLess(symbols['translated_trap'],symbols['sr_fixture_text_end'])
                        self.assertGreaterEqual(symbols['native_thunk'],symbols['sr_fixture_text_end'])

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-as') and shutil.which('aarch64-linux-gnu-ld'),
                         'AArch64 linker required')
    def test_only_tail_cortex_a53_erratum_thunk_is_allowed_in_translated_extent(self):
        from elftools.elf.elffile import ELFFile
        for victim_delta in (0,4):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                sources = {
                    'begin': '.text\n.global sr_fixture_text_begin\nsr_fixture_text_begin:\n',
                    'translated': '.text\n.global translated_guest, translated_resume\n'
                                 '.hidden translated_guest, translated_resume\n.type translated_guest,%function\n'
                                 'translated_guest: '+('nop\n' if victim_delta else '')+'ldr x17,[x16,:lo12:.Lpool]\n'
                                 'translated_resume: ret\n.size translated_guest,.-translated_guest\n'
                                 '.p2align 3\n.Lpool: .xword 0\n',
                    'thunk': '.text\n.local __CortexA53843419_0\n.type __CortexA53843419_0,%function\n'
                             '__CortexA53843419_0: ldr x17,[x16]\nb translated_resume\n'
                             '.size __CortexA53843419_0,.-__CortexA53843419_0\n',
                    'bad-thunk': '.text\n.local __CortexA53843419_0\n.type __CortexA53843419_0,%function\n'
                                 '__CortexA53843419_0: ldr x15,[x16]\nb translated_resume\n'
                                 '.size __CortexA53843419_0,.-__CortexA53843419_0\n',
                    'end': '.text\n.global sr_fixture_text_end\nsr_fixture_text_end:\n',
                }
                label=f'__CortexA53843419_{0x1000+victim_delta:X}'
                for key in ('thunk','bad-thunk'):
                    sources[key]=sources[key].replace('__CortexA53843419_0',label)
                wrong_label=f'__CortexA53843419_{0x1000+(0 if victim_delta else 4):X}'
                sources['bad-name']=sources['thunk'].replace(label,wrong_label)
                objects = {}
                for name, source in sources.items():
                    assembly = root/(name+'.S'); assembly.write_text(source)
                    objects[name] = root/(name+'.o')
                    subprocess.run(['aarch64-linux-gnu-as','-o',objects[name],assembly],
                                   check=True,capture_output=True)
                for name, thunk in [('valid', 'thunk'), ('invalid', 'bad-thunk'), ('forged', 'thunk'), ('wrong-name', 'bad-name')]:
                    binary = root/(name+'.so')
                    subprocess.run(['aarch64-linux-gnu-ld','-shared','-Ttext=0x1000','-o',binary,
                        objects['begin'],objects['translated'],objects[thunk],objects['end']],
                        check=True,capture_output=True)
                    with binary.open('rb') as stream:
                        elf = ELFFile(stream)
                        symbols = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
                        section = elf.get_section(symbols['translated_guest']['st_shndx'])
                        guest = symbols['translated_resume']['st_value']-4
                        repair = symbols[wrong_label if name=='wrong-name' else label]['st_value']
                        position = lambda address: section['sh_offset']+address-section['sh_addr']
                        guest_offset, repair_offset = position(guest), position(repair)
                    data = bytearray(binary.read_bytes())
                    # Model LLD's repair: move the relocated LDR to the thunk and
                    # replace its original position with a branch to that thunk.
                    data[repair_offset:repair_offset+4] = data[guest_offset:guest_offset+4]
                    if name == 'invalid':
                        data[repair_offset] ^= 2  # wrong destination register
                    if name != 'forged':
                        branch = 0x14000000 | (((repair-guest)//4) & 0x3ffffff)
                        data[guest_offset:guest_offset+4] = branch.to_bytes(4, 'little')
                    binary.write_bytes(data)
                    with binary.open('rb') as stream:
                        elf = ELFFile(stream)
                        if name == 'valid':
                            _audit_translated_text_bounds(elf,objects['translated'],'fixture')
                        else:
                            with self.assertRaisesRegex(InputError,'invalid Cortex-A53 linker thunk'):
                                _audit_translated_text_bounds(elf,objects['translated'],'fixture')
    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-as'), 'AArch64 assembler required')
    def test_runtime_map_uses_actual_host_order_across_guest_images(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            first=_emit(root,'first',0x14001000)
            second=_emit(root,'second',0x16001000)
            source=root/'translated.s'
            source.write_text('.text\n.globl sr_f_16001000\n.type sr_f_16001000,%function\n'
                'sr_f_16001000: nop\nnop\nret\n.size sr_f_16001000,.-sr_f_16001000\n'
                '.globl sr_f_14001000\n.type sr_f_14001000,%function\n'
                'sr_f_14001000: nop\nnop\nret\n.size sr_f_14001000,.-sr_f_14001000\n')
            translated=root/'translated.o'
            subprocess.run(['aarch64-linux-gnu-as','-o',translated,source],check=True,capture_output=True)
            library=ModuleLibrary('libfixture.so',first,(),emit_dirs=(second,))
            assembly,_=render_library_tables(library,build_id='test',expected_libraries=('libfixture.so',),
                text_begin='begin',text_end='end',translated=translated)
            rows=assembly.split('sr_library_tables_functions:\n')[1].split('sr_library_tables_ranges:')[0]
            self.assertLess(rows.index('sr_f_16001000'),rows.index('sr_f_14001000'))
            # An object missing a declared owner cannot supply a partial map.
            source.write_text('.text\n.globl unrelated\n.type unrelated,%function\nunrelated: ret\n')
            subprocess.run(['aarch64-linux-gnu-as','-o',translated,source],check=True,capture_output=True)
            with self.assertRaisesRegex(InputError,'mapped function absent'):
                render_library_tables(library,build_id='test',expected_libraries=('libfixture.so',),
                    text_begin='begin',text_end='end',translated=translated)

    def test_module_progress_reports_later_stage_phase(self) -> None:
        events: list[dict[str, object]] = []
        _module_progress(
            events.append,
            started=0.0,
            phase="linux-m0",
            progress=75.0,
            completed=1,
            total=2,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["stage"], "sr-c5-module")
        self.assertEqual(events[0]["phase"], "linux-m0")
        self.assertEqual(events[0]["items_completed"], 1)
        self.assertEqual(events[0]["items_total"], 2)

        events.clear()
        _module_progress(
            events.append,
            started=0.0,
            stage="sr-c5-android-audit",
            phase="libraries",
            progress=50.0,
        )
        self.assertEqual(events[0]["stage"], "sr-c5-android-audit")

    def test_m0_stubs_record_imports_and_model_heap_contracts(self) -> None:
        assembly, names = _render_m0_stubs("libMBExpMobile.so", {"trampolines": [
            {"image": "libMBExpMobile.so", "symbol": "malloc",
             "thunk_symbol": "sr_thunk_malloc"},
            {"image": "libMBExpMobile.so", "symbol": "calloc",
             "thunk_symbol": "sr_thunk_calloc"},
            {"image": "libMBExpMobile.so", "symbol": "memalign",
             "thunk_symbol": "sr_thunk_memalign"},
            {"image": "libMBExpMobile.so", "symbol": "mallocx",
             "thunk_symbol": "sr_thunk_mallocx"},
            {"image": "libMBExpMobile.so", "symbol": "abort",
             "thunk_symbol": "sr_thunk_abort"},
            {"image": "libfmodex.so", "symbol": "free",
             "thunk_symbol": "sr_thunk_free"},
        ]})
        self.assertEqual(names, ("malloc", "calloc", "memalign", "mallocx", "abort"))
        self.assertIn("sr_c5_m0_stub_hits_libMBExpMobile_so", assembly)
        self.assertIn("strb w16, [x17, #0]", assembly)
        self.assertIn("bl sr_rt_heap_malloc", assembly)
        self.assertIn("bl sr_rt_heap_calloc", assembly)
        self.assertIn("bl sr_rt_heap_memalign", assembly)
        self.assertIn("stp q4, q5, [sp, #32]", assembly)
        self.assertIn("sr_thunk_mallocx:\n", assembly)
        self.assertIn("sr_thunk_mallocx:\n    adrp", assembly)
        self.assertIn("mov w0, wzr", assembly)
        self.assertIn("sr_thunk_abort:\n", assembly)
        self.assertIn("brk #2", assembly)
        self.assertNotIn("sr_thunk_free:", assembly)

    def test_m0_stubs_run_pure_libc_functions_on_guest_addresses(self) -> None:
        assembly, _ = _render_m0_stubs("libgame.so", {"trampolines": [
            {"image": "libgame.so", "symbol": "memcmp", "thunk_symbol": "sr_thunk_memcmp"},
            {"image": "libgame.so", "symbol": "strchr", "thunk_symbol": "sr_thunk_strchr"},
        ]})
        compare, search = assembly.split("sr_thunk_strchr:\n")
        self.assertIn("add x0, x28, w0, uxtw\n    add x1, x28, w1, uxtw\n    bl memcmp\n    ldp", compare)
        self.assertIn("add x0, x28, w0, uxtw\n    bl strchr\n    sub x16, x0, x28", search)

    def test_m0_stub_with_invalid_symbol_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "invalid thunk symbol"):
            _render_m0_stubs("libfmodex.so", {"trampolines": [{
                "image": "libfmodex.so", "symbol": "bad",
                "thunk_symbol": "not valid",
            }]})

    def test_m0_hit_bitmap_handles_offsets_beyond_store_immediate(self) -> None:
        assembly, names = _render_m0_stubs("libanother.so", {"trampolines": [
            {"image": "libanother.so", "symbol": f"unused_{index}",
             "thunk_symbol": f"sr_thunk_unused_{index}"}
            for index in range(4097)
        ]})
        self.assertEqual(len(names), 4097)
        self.assertIn("strb w16, [x17, #4095]", assembly)
        self.assertNotIn("strb w16, [x17, #4096]", assembly)
        self.assertIn("movz x16, #4096\n    movk x16, #0, lsl #16\n    add x17, x17, x16", assembly)

    def test_m0_empty_import_owner_needs_no_hit_bitmap(self) -> None:
        assembly, names = _render_m0_stubs("libempty.so", {"trampolines": []})
        self.assertEqual(names, ())
        self.assertNotIn(".zero 0", assembly)
        self.assertNotIn("sr_c5_m0_stub_hits", assembly)

    def test_build_config_resolves_paths_from_its_own_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-config-") as temporary:
            root = Path(temporary)
            config = root / "config.json"
            _write_json(config, {
                "schema": "armport_sr_c5_build_config_v1",
                "emit_root": "inputs/emit",
                "support_emit_dir": "inputs/support-emit",
                "prelink_dir": "inputs/prelink",
                "mb_source": "inputs/mb.so",
                "fmod_source": "inputs/fmod.so",
                "support_source": "inputs/support.so",
                "boundary_ledger": "inputs/ledger.json",
                "thunk_kit": "inputs/thunks",
                "build_id": "test-build",
            })
            loaded = load_product_module_inputs(config)
        self.assertEqual(loaded.images["libMBExpMobile.so"]["emit_dir"], root / "inputs/emit/libMBExpMobile.so")
        self.assertEqual(loaded.build_id, "test-build")

    def test_build_config_schema_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-config-") as temporary:
            config = Path(temporary) / "config.json"
            _write_json(config, {"schema": "unexpected"})
            with self.assertRaisesRegex(InputError, "schema differs"):
                load_product_module_inputs(config)

    def test_reverse_g2g_uses_dispatch_without_adding_a_dependency(self) -> None:
        self.assertFalse(_g2g_requires_dispatch(
            "libMBExpMobile.so", "libfmodex.so", load_product_profile(),
        ))
        self.assertFalse(_g2g_requires_dispatch(
            "libfmodex.so", "libfmodex.so", load_product_profile(),
        ))
        self.assertFalse(_g2g_requires_dispatch(
            "libMBExpMobile.so", "sr_guest_support", load_product_profile(),
        ))
        self.assertTrue(_g2g_requires_dispatch(
            "libfmodex.so", "libMBExpMobile.so", load_product_profile(),
        ))

    def test_unknown_g2g_product_edge_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "unsupported product edge"):
            _g2g_requires_dispatch("libfmodex.so", "libunexpected.so", load_product_profile())

    def test_explicit_null_weak_import_is_a_supported_trap_stub(self) -> None:
        self.assertTrue(_is_weak_absent_binding(
            {"class": "WEAK_ABSENT", "guest_address": 0}, label="lib:weak",
        ))
        self.assertFalse(_is_weak_absent_binding(
            {"class": "HLE_DIRECT", "guest_address": 0x800000}, label="lib:ordinary",
        ))

    def test_non_null_weak_absent_binding_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "not null-bound"):
            _is_weak_absent_binding(
                {"class": "WEAK_ABSENT", "guest_address": 4}, label="lib:bad",
            )

    def test_product_owner_combines_emissions_boundary_and_trampolines(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            root = Path(temporary)
            fmod = _emit(root, "fmod", 0x14001000)
            support = _emit(root, "support", 0x16001000)
            boundary = root / "boundary.bin"
            boundary.write_bytes(b"boundary")
            library = ModuleLibrary(
                "libfmodex.so",
                fmod,
                (),
                emit_dirs=(support,),
                boundary=ModuleBoundary(boundary, 0x00010000),
                trampolines=(
                    ModuleTrampoline(0x00800008, "sr_thunk_malloc"),
                    ModuleTrampoline(0x00800018, "sr_thunk_memcpy"),
                ),
            )
            assembly, summary = render_library_tables(
                library,
                build_id="test-build",
                expected_libraries=("libMBExpMobile.so", "libfmodex.so"),
                text_begin="sr_text_begin",
                text_end="sr_text_end",
            )

        self.assertEqual(summary["dispatch_functions"], 2)
        self.assertEqual(summary["dispatch_trampolines"], 2)
        self.assertEqual(summary["function_map"], 2)
        self.assertEqual(summary["boundary_bytes"], 8)
        self.assertIn(".protected sr_f_14001000", assembly)
        self.assertIn(".protected sr_f_16001000", assembly)
        self.assertIn(".word 0x00800008", assembly)
        self.assertIn(".word sr_thunk_malloc - sr_library_tables_anchor", assembly)
        self.assertIn(".word 0x16001000", assembly)
        self.assertIn("sr_library_tables_boundary_bytes:", assembly)

    def test_trampoline_collision_with_function_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            emit = _emit(Path(temporary), "image", 0x10001000)
            library = ModuleLibrary(
                "libMBExpMobile.so",
                emit,
                (),
                trampolines=(ModuleTrampoline(0x10001000, "sr_thunk_bad"),),
            )
            with self.assertRaisesRegex(InputError, "duplicate entry"):
                render_library_tables(
                    library,
                    build_id="test-build",
                    expected_libraries=("libMBExpMobile.so",),
                    text_begin="sr_text_begin",
                    text_end="sr_text_end",
                )

    def test_overlapping_importer_slots_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            emit = _emit(Path(temporary), "image", 0x10001000)
            library = ModuleLibrary(
                "libMBExpMobile.so",
                emit,
                (),
                trampolines=(
                    ModuleTrampoline(0x00800000, "sr_thunk_a", size=16),
                    ModuleTrampoline(0x00800008, "sr_thunk_b"),
                ),
            )
            with self.assertRaisesRegex(InputError, "guest ranges overlap"):
                render_library_tables(
                    library,
                    build_id="test-build",
                    expected_libraries=("libMBExpMobile.so",),
                    text_begin="sr_text_begin",
                    text_end="sr_text_end",
                )


def _audit(directory: Path, image: str, rows: list[tuple[str, str, int]]) -> None:
    with gzip.open(directory / f"{image}.relocations.jsonl.gz", "wt", encoding="utf-8") as handle:
        for kind, symbol, result in rows:
            handle.write(json.dumps({"class": "IMPORT", "type": kind, "symbol": symbol,
                                     "result": result, "library": image}) + "\n")


class SrAddressTakenImportTests(unittest.TestCase):
    """Import addresses stored as guest data dispatch through their importer."""

    BINDINGS = [{"symbol": "calloc", "class": "IMPORT", "guest_address": 0x10200},
                {"symbol": "free", "class": "IMPORT", "guest_address": 0x10360},
                {"symbol": "__sF", "class": "DATA", "guest_address": 0x10a80}]
    TRAMPOLINES = [{"image": "libMBExpMobile.so", "symbol": "calloc", "thunk_symbol": "sr_thunk_calloc"},
                   {"image": "libfmodex.so", "symbol": "calloc", "thunk_symbol": "sr_thunk_calloc"},
                   {"image": "libMBExpMobile.so", "symbol": "free", "thunk_symbol": "sr_thunk_free"}]
    OWNERS = {"libMBExpMobile.so": "libMBExpMobile.so", "libfmodex.so": "libfmodex.so"}

    def _slots(self, mb, fmod=(), dependencies={}):
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            root = Path(temporary)
            _audit(root, "libMBExpMobile.so", list(mb))
            _audit(root, "libfmodex.so", list(fmod))
            return _address_taken_import_slots(root, self.OWNERS, self.BINDINGS, self.TRAMPOLINES,
                                               dependencies)

    def test_data_words_route_the_shared_slot_to_the_importer_thunk(self) -> None:
        lent = self._slots([("R_ARM_GLOB_DAT", "calloc", 0x10200), ("R_ARM_ABS32", "calloc", 0x10200),
                            ("R_ARM_JUMP_SLOT", "free", 0x10360)],
                           [("R_ARM_JUMP_SLOT", "calloc", 0x10200)])
        self.assertEqual(lent, {"libMBExpMobile.so": (ModuleTrampoline(0x10200, "sr_thunk_calloc"),)})

    def test_addend_or_unbound_symbol_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "is not its slot"):
            self._slots([("R_ARM_ABS32", "calloc", 0x10201)])
        with self.assertRaisesRegex(InputError, "is not its slot"):
            self._slots([("R_ARM_GLOB_DAT", "fputc", 0x10300)])

    def test_missing_importer_thunk_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "has no free thunk"):
            self._slots([], [("R_ARM_GLOB_DAT", "free", 0x10360)])

    def test_slot_escaping_from_two_libraries_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "escapes from two libraries"):
            self._slots([("R_ARM_GLOB_DAT", "calloc", 0x10200)], [("R_ARM_ABS32", "calloc", 0x10200)])

    def test_slot_of_two_libraries_goes_to_the_one_the_other_needs(self) -> None:
        lent = self._slots([("R_ARM_GLOB_DAT", "calloc", 0x10200)], [("R_ARM_ABS32", "calloc", 0x10200)],
                           {"libMBExpMobile.so": ("libfmodex.so",)})
        self.assertEqual(lent, {"libfmodex.so": (ModuleTrampoline(0x10200, "sr_thunk_calloc"),)})

    def test_boundary_owner_skips_lent_slots_and_importer_dispatches_them(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            root = Path(temporary)
            boundary_path = root / "boundary.bin"
            boundary_path.write_bytes(bytes(0x1000))
            boundary = ModuleBoundary(boundary_path, 0x10000, (0x10200, 0x10208))
            self.assertEqual(_boundary_ranges(boundary, 0x1000), [(0x10000, 0x10200), (0x10210, 0x11000)])
            owner = ModuleLibrary("libfmodex.so", _emit(root, "fmod", 0x14001000), (),
                                  boundary=boundary)
            importer = ModuleLibrary("libMBExpMobile.so", _emit(root, "mb", 0x10001000), (),
                                     trampolines=(ModuleTrampoline(0x10200, "sr_thunk_calloc"),))
            expected = ("libMBExpMobile.so", "libfmodex.so")
            _, owned = render_library_tables(owner, build_id="b", expected_libraries=expected,
                                             text_begin="sr_text_begin", text_end="sr_text_end")
            assembly, imported = render_library_tables(
                importer, build_id="b", expected_libraries=expected,
                text_begin="sr_text_begin", text_end="sr_text_end")
        self.assertIn([0x10000, 0x10200], owned["guest_ranges"])
        self.assertIn([0x10200, 0x10208], imported["guest_ranges"])
        self.assertEqual(imported["dispatch_trampolines"], 1)
        self.assertIn(".word sr_thunk_calloc - sr_library_tables_anchor", assembly)

    def test_lent_boundary_endpoint_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-module-") as temporary:
            path = Path(temporary) / "boundary.bin"
            path.write_bytes(bytes(0x100))
            for slot in (0x10000, 0x100f8, 0x10204):
                with self.assertRaisesRegex(InputError, "not interior"):
                    _boundary_ranges(ModuleBoundary(path, 0x10000, (slot,)), 0x100)


class DirectImportClosureTests(unittest.TestCase):
    def inputs(self):
        return dict(image='libmain.so', entries={'sr_f_10000004'},
            all_entries={'sr_f_10000004', 'sr_f_14000100'},
            exports={'libdep.so': {'present': 0x101, 'absent': 0x200}},
            internal={'local': {0x10000004}},
            plan={'trampolines': [dict(image='libmain.so', thunk_symbol='sr_thunk_external')]},
            ledger={'bindings': [dict(symbol='present', **{'class': 'G2G'},
                                      target_image='libdep.so', target_symbol='present'),
                                 dict(symbol='absent', **{'class': 'G2G'},
                                      target_image='libdep.so', target_symbol='absent'),
                                 dict(symbol='weak', **{'class': 'WEAK_ABSENT'}, guest_address=0)]},
            image_bases={'libdep.so': 0x14000000},
            product={'images': [dict(name='libdep.so', owner='libdep.so')],
                     'libraries': [dict(name='libmain.so', dependencies=['libdep.so']),
                                   dict(name='libdep.so', dependencies=[])]})

    def test_closure_collects_all_missing_targets_and_retains_valid_resolutions(self):
        required = {'sr_thunk_present', 'sr_thunk_absent', 'sr_thunk_unknown',
                    'sr_thunk_weak', 'sr_thunk_local', 'sr_thunk_external'}
        resolved, reasons, failures = _resolve_direct_import_thunks(required=required, **self.inputs())
        self.assertEqual(set(resolved), {'sr_thunk_present', 'sr_thunk_weak', 'sr_thunk_local'})
        self.assertEqual(reasons, dict(g2g=1, g2g_dispatch=0, internal=1, weak_absent=1))
        self.assertEqual(len(failures), 2)
        self.assertIn('libmain.so:absent', failures[0])
        self.assertIn('libmain.so:unknown', failures[1])
        from unittest.mock import patch
        with patch('armport.sr_module._undefined_thunks', return_value=required):
            with self.assertRaisesRegex(InputError, 'absent.*unknown.*unresolved=2'):
                _render_direct_import_thunks(objects=[], nm='unused', **self.inputs())

    def test_present_target_renders_real_branches_and_internal_ownership_is_required(self):
        from unittest.mock import patch
        args = self.inputs()
        required = {'sr_thunk_present', 'sr_thunk_local'}
        with patch('armport.sr_module._undefined_thunks', return_value=required):
            assembly, _ = _render_direct_import_thunks(objects=[], nm='unused', **args)
        self.assertIn('sr_thunk_present:\n    b sr_f_14000100', assembly)
        self.assertIn('sr_thunk_local:\n    b sr_f_10000004', assembly)
        args['entries'] = set()
        resolved, _, failures = _resolve_direct_import_thunks(required=required, **args)
        self.assertEqual(set(resolved), {'sr_thunk_present'})
        self.assertEqual(failures, ['SR_MODULE_INTERNAL: libmain.so:local is not owner-local'])


if __name__ == "__main__":
    unittest.main()
