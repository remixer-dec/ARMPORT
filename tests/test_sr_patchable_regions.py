"""Exercise the actual on-device patch resolver against SRCM cold entries."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from tests.configured_paths import MOD_CPP_DIR, available

ROOT = Path(__file__).resolve().parents[1]
CPP = MOD_CPP_DIR


@unittest.skipUnless(shutil.which('g++') and available(CPP), 'requires ARMPORT_MOD_CPP_DIR and native compiler')
class PatchableRegions(unittest.TestCase):
    def run_resolver_fixture(self, output, fixture, *args):
        (output/'android').mkdir()
        (output/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\n'
            'extern "C" int __android_log_print(int,const char*,const char*,...);\n')
        binary = output/'patch-test'
        command = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
            '-Wno-missing-field-initializers', '-I'+str(output), '-I'+str(CPP),
            '-I'+str(ROOT/'native/sr_hook'), '-I'+str(ROOT/'native/sr_runtime'),
            str(ROOT/'native/sr_hook/sr_mod_patch.cpp'),
            str(ROOT/'native/sr_hook/tests'/fixture), '-pthread', '-o', str(binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-4000:])
        result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_real_resolver_preserves_legacy_policy_and_scopes_new_region_patches(self):
        with tempfile.TemporaryDirectory() as directory:
            self.run_resolver_fixture(Path(directory), 'mod_patch_region_tests.cpp')

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-as'), 'requires A64 assembler')
    def test_reentry_binding_and_both_island_exits_match_reference_bytes(self):
        from elftools.elf.elffile import ELFFile
        from armport.sr_engine_lowering import lowering_contract
        from armport.sr_engine_remat import reentry_assembly
        from tools.sr_mod_code_map import build_rows
        from tools.sr_mod_patch_binding_audit import decode_map

        recipes = (
            (4, ('address', 0, 12)), (5, ('address32', 19, 0xfffffff8)),
            (6, ('word', 27, 0)), (7, ('const', 0x1234000056780000, 64)),
            (8, ('const', 0xcafe, 32)), (11, ('word', 10, 1)),
            (13, ('address', 3, -128)), (14, ('address32', 9, 0)),
            (48, ('lane', 7, 's', 3)), (49, ('lane', 15, 'd', 1)),
            (50, ('gpr', 19, 's')), (51, ('gpr', 27, 'd')),
        )
        rows = [dict(rva=4*i, guest_pc=0x1000+4*i, function='fixture', isa='A32',
                     size=4, host_start=16+4*i, host_end=20+4*i) for i in range(5)]
        for row, recipe_row in zip(rows[1:4], ((), recipes, recipes)):
            row['engine_lowering'] = dict(version='region-v2', rules=['reentrant-guest-values'])
            row['engine_reentry'] = dict(entry_rva=4, last_rva=12, recipes=recipe_row)
        contract = dict(version='region-v2', contract=lowering_contract('region-v2'),
                        changed_pc_copies=3)
        blob, counts = build_rows(rows, engine_lowering=contract)
        decoded = decode_map(blob, include_reentry=True)
        self.assertEqual(decoded[0], 7)
        self.assertEqual(decoded[-1], ((0x1008, 0, len(recipes)), (0x100c, 0, len(recipes))))
        self.assertEqual(counts['reentry_pcs'], 3)
        self.assertEqual(counts['reentry_recipe_pcs'], 2)
        self.assertEqual(counts['reentry_recipes'], len(recipes))
        for offset, invalid in [(36, 5), (80, 0x1000), (80, 0x2000), (84, 1),
                                (88, len(recipes) - 1), (92, 0xff), (92, 0x1001)]:
            changed = bytearray(blob)
            struct.pack_into('<I', changed, offset, invalid)
            with self.subTest(offset=offset, invalid=invalid), self.assertRaises(ValueError):
                decode_map(changed)
        rows[2].pop('engine_lowering')
        with self.assertRaises(ValueError):
            build_rows(rows, engine_lowering={**contract, 'changed_pc_copies': 2})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'map.bin').write_bytes(blob)
            source = root/'recipes.s'
            source.write_text('.text\n' + '\n'.join(reentry_assembly(recipes)) + '\n')
            subprocess.run(['aarch64-linux-gnu-as', '-o', root/'recipes.o', source],
                           capture_output=True, check=True, timeout=15)
            with (root/'recipes.o').open('rb') as stream:
                (root/'recipes.bin').write_bytes(ELFFile(stream).get_section_by_name('.text').data())
            self.run_resolver_fixture(root, 'mod_patch_reentry_tests.cpp',
                                      root/'map.bin', root/'recipes.bin')
