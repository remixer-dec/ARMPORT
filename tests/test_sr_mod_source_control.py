"""Release switch facts must preserve the extractor's complete source proof."""
import copy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from armport.extract import scan_elf

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from sr_mod_source_control import source_controls


class SourceControlTests(unittest.TestCase):
    def fixture(self, root, count, taken):
        source = root / 'switch.s'
        guard = 'bls dispatch\nb default' if taken else 'bhi default'
        source.write_text('.syntax unified\n.arm\n.text\n.global switch\n'
            '.type switch,%function\nswitch:\n'
            f'cmp r0, #{count-1}\n{guard}\ndispatch:\n'
            'mov r3,r0\nlsl r0,r3,#2\nadr r2,table\n'
            'ldr r0,[r0,r2]\nadd pc,r0,r2\ndefault: bx lr\n'
            'table:\n' + '\n'.join(f'.word case{i}-table' for i in range(count)) +
            '\n' + '\n'.join(f'case{i}: mov r0,#{i}\nbx lr' for i in range(count)) +
            '\n.size switch,.-switch\n')
        subprocess.run(['arm-linux-gnueabihf-as', '-o', str(root/'switch.o'), str(source)],
                       check=True, capture_output=True)
        library = root / 'switch.so'
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-o', str(library), str(root/'switch.o')],
                       check=True, capture_output=True)
        packets, rejected = scan_elf(library)
        self.assertEqual(rejected, [])
        return library, packets

    def test_freezes_guard_definitions_and_table_for_both_guard_shapes(self):
        for count, taken, base in ((2, False, 0x10000000), (3, True, 0x20000000)):
            with self.subTest(count=count, taken=taken), tempfile.TemporaryDirectory() as temp:
                library, packets = self.fixture(Path(temp), count, taken)
                table = packets[0]['extraction_evidence']['jump_tables'][0]
                controls = source_controls(packets, library, base)
                self.assertEqual(len(controls), 1)
                control = controls[0]
                frozen = dict(control['words'])
                # The compare and guard are part of the proof, even where the
                # extractor's protected entry ranges begin after the guard.
                self.assertIn(base + table['protected_start'] - 4, frozen)
                if taken:
                    self.assertIn(base + table['protected_start'], frozen)
                self.assertEqual(control['targets'], sorted(base+t for t in table['targets']))
                self.assertEqual(len(control['targets']), count)
                for address in range(table['table_address'], table['table_address']+4*count, 4):
                    self.assertIn(base + address, frozen)
                self.assertEqual(source_controls(packets+packets, library, base), controls)

    def test_missing_protection_stays_conservative_and_invalid_targets_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            library, packets = self.fixture(Path(temp), 2, False)
            legacy = copy.deepcopy(packets)
            del legacy[0]['extraction_evidence']['jump_tables'][0]['protected_ranges']
            self.assertEqual(source_controls(legacy, library, 0x10000000), [])
            wrong = copy.deepcopy(packets)
            wrong[0]['extraction_evidence']['jump_tables'][0]['targets'][0] += 4
            with self.assertRaisesRegex(ValueError, 'SOURCE_SWITCH_TARGETS_DIFFER'):
                source_controls(wrong, library, 0x10000000)
            wrong = copy.deepcopy(packets)
            wrong[0]['extraction_evidence']['jump_tables'][0]['bounds_proof'] = 'unknown'
            with self.assertRaisesRegex(ValueError, 'ACCEPTED_SWITCH_PROOF_REQUIRED'):
                source_controls(wrong, library, 0x10000000)
