import pickle
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from armport.extract import scan_elf
from armport.extract_execution import compact_decode
from armport.extract_models import _DecodedFunction, _Entry
from tests.helpers import write_arm_elf, write_arm_legacy_call_elf, write_arm_exidx_elf


class ExtractExecutionTests(unittest.TestCase):
    def test_compact_transport_preserves_instruction_and_operand_metadata(self):
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        # Integer, signed indexed load, postindex, register shift, VFP and
        # coprocessor operands exercise both typed fields and operand unions.
        raw = bytes.fromhex('010080e203f014e708f09de4110210e00b0b30ee9a0f07ee')
        instructions = list(decoder.disasm(raw, 0x1000))
        self.assertEqual(len(instructions), 6)
        decoded = _DecodedFunction(
            entries=[_Entry(i.address, i.size, 'instruction', 'arm', i) for i in instructions],
            targets=set(), evidence={}, error=None)
        restored = pickle.loads(pickle.dumps(compact_decode(decoded)))
        for source, entry in zip(instructions, restored.entries):
            compact = entry.instruction
            for field in ('address', 'size', 'id', 'mnemonic', 'op_str', 'cc',
                          'writeback', 'update_flags', 'usermode', 'vector_size',
                          'vector_data', 'cps_mode', 'cps_flag', 'mem_barrier'):
                self.assertEqual(getattr(compact, field), getattr(source, field), field)
            self.assertEqual(compact.bytes, bytes(source.bytes))
            self.assertEqual([bytes(o) for o in compact.operands],
                             [bytes(o) for o in source.operands])
            self.assertEqual(compact.regs_access(), tuple(tuple(x) for x in source.regs_access()))
            for register in set(source.regs_read + source.regs_write):
                self.assertEqual(compact.reg_name(register), source.reg_name(register))
            for group in source.groups:
                self.assertTrue(compact.group(group))

    def test_compact_transport_keeps_missing_register_access_fail_closed(self):
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex('010080e2'), 0x1000))
        class MissingAccess:
            def __getattr__(self, name):
                return getattr(instruction, name)
            def regs_access(self):
                raise RuntimeError('missing')
        decoded = _DecodedFunction([_Entry(0x1000, 4, 'instruction', 'arm', MissingAccess())],
                                   set(), {}, None)
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            compact_decode(decoded).entries[0].instruction.regs_access()

    def test_compact_and_original_decodes_produce_identical_source_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.o'
            for fixture in (write_arm_legacy_call_elf, write_arm_exidx_elf,
                            lambda p: write_arm_elf(p, text=bytes.fromhex(
                                '00402de90fe0a0e103f094e70080bde8')),
                            lambda p: write_arm_elf(p, valid=False)):
                fixture(source)
                with patch('armport.extract_execution.compact_decode', side_effect=lambda d: d):
                    original = scan_elf(source)
                self.assertEqual(scan_elf(source), original)

    def test_parallel_full_scan_matches_original_and_is_deterministic(self):
        assembler = shutil.which('arm-linux-gnueabihf-as')
        linker = shutil.which('arm-linux-gnueabihf-ld')
        if not assembler or not linker:
            self.skipTest('ARM binutils required')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assembly = ['.syntax unified', '.arch armv7-a', '.fpu neon', '.text', '.arm']
            bodies = [f'add r0,r0,#{i}\nbx lr' for i in range(140)] + [
                'push {lr}\nmov lr,pc\nldr pc,[r4,r3]\npop {pc}',
                'push {lr}\nmov lr,pc\nldr pc,[r4,-r3]\npop {pc}',
                'push {lr}\nmov lr,pc\nldr pc,[r4,r3,lsr #1]\npop {pc}',
                'vadd.f64 d0,d1,d2\nbx lr',
                'mcr p15,0,r0,c7,c10,5\nbx lr',
                'b f145',  # independently established no-return leaf
                'push {lr}\nbl f145\npop {pc}',
                'push {lr}\nbl f146\npop {pc}',
            ]
            for i, body in enumerate(bodies):
                assembly += [f'.global f{i}', f'.type f{i},%function', f'f{i}:',
                             body, f'.size f{i},.-f{i}']
            assembly += ['.global discoverer', '.type discoverer,%function',
                         'discoverer:', 'push {lr}', 'bl .Lanonymous', 'pop {pc}',
                         '.size discoverer,.-discoverer',
                         '.Lanonymous:', 'add r0,r0,#1', 'bx lr',
                         '.global after_anon', '.type after_anon,%function',
                         'after_anon:', 'bx lr', '.size after_anon,.-after_anon']
            assembly += ['.thumb', '.thumb_func', '.global thumb_entry',
                         '.type thumb_entry,%function', 'thumb_entry:',
                         'adds r0,#7', 'bx lr', '.size thumb_entry,.-thumb_entry']
            assembly += ['.arm', '.global nested, interior', '.type nested,%function',
                '.type interior,%function', 'nested: mov r0,#1', 'b .Lnested_end',
                'interior: mov r0,#2', '.Lnested_end: bx lr',
                '.size interior,.-interior', '.size nested,.-nested']
            (root/'source.s').write_text('\n'.join(assembly)+'\n')
            subprocess.run([assembler, str(root/'source.s'), '-o', str(root/'source.o')],
                           check=True, capture_output=True)
            source = root/'source.elf'
            subprocess.run([linker, '-e', 'f0', '-Ttext', '0x10000',
                            str(root/'source.o'), '-o', str(source)], check=True, capture_output=True)
            with patch('armport.extract_execution.compact_decode', side_effect=lambda d: d):
                expected = scan_elf(source)
            events = []
            for workers in (2, 3):
                with self.subTest(workers=workers):
                    actual = scan_elf(source, workers=workers,
                        progress=lambda _, event: events.append(event))
                    self.assertEqual(actual, expected)
            rounds = [e for e in events if e['phase']=='candidate_discovery' and 'round' in e]
            self.assertTrue(any(e['workers'] > 1 for e in rounds))
            self.assertTrue(any(e['decode_worklist'] < e['candidates'] for e in rounds))
            self.assertTrue(expected[0])
            self.assertTrue(expected[1])  # unsupported LSR indexed call remains rejected


if __name__ == '__main__':
    unittest.main()
