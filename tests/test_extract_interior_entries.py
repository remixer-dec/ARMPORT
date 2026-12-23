import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR

from armport.extract import scan_elf, _initial_candidates
from armport.extract_idioms import proved_noreturn_function
from armport.extract_elf import sized_interior_entry_index
from armport.extract_models import _Symbol, _EntryPoint, _Mapping


class InteriorEntryTests(unittest.TestCase):
    def test_index_requires_fully_contained_same_state_independent_symbols(self):
        owner = _Symbol('owner', 1, 0x1000, 32, False, False)
        good = _Symbol('inside', 1, 0x1008, 24, False, True)
        for child in (_Symbol('crosses', 1, 0x1008, 28, False, False),
                _Symbol('other_section', 2, 0x1008, 8, False, False),
                _Symbol('thumb', 1, 0x1009, 8, True, False),
                _Symbol('unknown', 1, 0x1008, 8, None, False),
                _Symbol('boundary_only', 1, 0x1008, 0, False, False),
                _Symbol('conflict', 1, 0x1008, 8, False, False, state_conflicts=('bad',))):
            self.assertEqual(sized_interior_entry_index([child], [owner]), {})
        index = sized_interior_entry_index([owner, good], [owner, good])
        conflicting = _Symbol('conflicting_mode', 1, good.address, good.size, True, False)
        self.assertEqual(sized_interior_entry_index([good, conflicting], [owner]), {})
        self.assertEqual(len(index), 1)
        entry, = index[(1, 0x1000)]
        self.assertEqual((entry.address, entry.thumb, entry.exported), (0x1008, False, True))
        self.assertEqual(entry.seed_sources, ('sized_symbol_entry',))
        owner.alternate_entries = (_EntryPoint(good.address, True, 'other_mode', False, ('symbol',), 'alias'),)
        self.assertEqual(sized_interior_entry_index([good], [owner]), {})

    def test_initial_index_waits_for_mapping_conflicts(self):
        owner = _Symbol('owner', 1, 0x1000, 32, False, False)
        child = _Symbol('child', 1, 0x1008, 24, False, False)
        candidates, issues = _initial_candidates(elf=object(), symbols=[owner, child],
            zero_sized=[], entry_seeds=[], mappings={1: [_Mapping(0x1008, 't')]})
        self.assertTrue(issues)
        self.assertTrue(candidates[(1, 0x1008)].state_conflicts)
        self.assertEqual(candidates[(1, 0x1000)].interior_entries, ())

    def test_source_pc_link_recovers_shared_dispatch_entry_in_existing_owner(self):
        assembly = """.syntax unified
.text
.arm
.global owner, caller
.type owner,%function
owner: push {r4,lr}
b done
helper: ldr pc,[r0,r1]
done: pop {r4,pc}
.size owner,.-owner
.type caller,%function
caller: push {r4,lr}
add lr,pc,#0
b helper
pop {r4,pc}
.size caller,.-caller
"""
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            (root/'source.s').write_text(assembly)
            subprocess.run(['arm-linux-gnueabihf-as','-o',str(root/'source.o'),str(root/'source.s')],
                           check=True,capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-ld','-Ttext','0x1000','-e','caller','-o',str(root/'source.elf'),str(root/'source.o')],
                           check=True,capture_output=True)
            functions,rejected=scan_elf(root/'source.elf')
            self.assertEqual([(p.get('symbol'),p.get('reason')) for p in rejected],[])
            self.assertEqual({p['symbol'] for p in functions},{'caller','owner'})
            owner=next(p for p in functions if p['symbol']=='owner')
            entries=owner['extraction_evidence']['ownership']['entries']
            self.assertEqual([e['offset'] for e in entries],[0,8])
            self.assertIn('a32_pc_to_lr_direct_call',entries[1]['seed_sources'])
            tail,=owner['extraction_evidence']['terminal_indirect_branches']
            self.assertEqual(tail['proof'],'terminal_a32_source_call_entry_load')
            # The independent return edge is visited after the call path.
            delayed = assembly.replace("caller: push {r4,lr}\nadd lr,pc,#0\nb helper\npop {r4,pc}",
                "caller: push {r4,lr}\ncmp r0,#0\nbeq later\nadd lr,pc,#0\nb helper\nresume: cmp r0,#1\npop {r4,pc}\nlater: b resume")
            (root/'delayed.s').write_text(delayed)
            subprocess.run(['arm-linux-gnueabihf-as','-o',str(root/'delayed.o'),str(root/'delayed.s')],check=True,capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-ld','-Ttext','0x1000','-e','caller','-o',str(root/'delayed.elf'),str(root/'delayed.o')],check=True,capture_output=True)
            delayed_packets,rejected=scan_elf(root/'delayed.elf')
            self.assertEqual([(p.get('symbol'),p.get('reason')) for p in rejected],[])
            caller=next(p for p in delayed_packets if p['symbol']=='caller')
            self.assertEqual(caller['extraction_evidence']['direct_call_idioms'][0]['kind'],
                             'a32_pc_to_lr_branch_call')
            # Without a source-proved call link the dispatch load is unsupported.
            (root/'source.s').write_text(assembly.replace('add lr,pc,#0','addeq lr,pc,#0'))
            subprocess.run(['arm-linux-gnueabihf-as','-o',str(root/'near.o'),str(root/'source.s')],check=True,capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-ld','-Ttext','0x1000','-e','caller','-o',str(root/'near.elf'),str(root/'near.o')],check=True,capture_output=True)
            _,rejected=scan_elf(root/'near.elf')
            self.assertTrue(any(p.get('symbol')=='owner' and
                p.get('reason')=='unresolved indirect control flow is not supported' for p in rejected))

    def test_deliberate_crash_never_returns_to_its_caller(self):
        assembly = """.syntax unified
.text
.arm
.global crash, caller
.type caller,%function
caller: cmp r0,#0
bxne lr
bl crash
.word 0x0034fe6c
.size caller,.-caller
.type crash,%function
crash: mov r3,#0
mov r2,#3
str r2,[r3]
bx lr
.size crash,.-crash
"""
        def scan(root, text):
            (root/'source.s').write_text(text)
            for command in (['arm-linux-gnueabihf-as','-o',root/'source.o',root/'source.s'],
                            ['arm-linux-gnueabihf-ld','-Ttext','0x1000','-e','caller','-o',root/'source.elf',root/'source.o'],
                            ['arm-linux-gnueabihf-strip','--keep-symbol=caller','--keep-symbol=crash',root/'source.elf']):
                subprocess.run([str(v) for v in command],check=True,capture_output=True)
            return scan_elf(root/'source.elf')
        with tempfile.TemporaryDirectory() as temporary:
            packets, rejected = scan(Path(temporary), assembly)
            self.assertEqual(rejected, [])
            exits = {p['symbol']: p['extraction_evidence']['control_exit_summary'] for p in packets}
            self.assertTrue(proved_noreturn_function(exits['crash']))
            self.assertEqual(exits['crash']['noreturn_instruction_offsets'], [8])
            self.assertEqual(exits['caller']['noreturn_instruction_offsets'], [8])
            # A base that may be a real address keeps the ordinary return.
            packets, _ = scan(Path(temporary), assembly.replace("mov r3,#0", "mov r3,r0"))
            exits = {p['symbol']: p['extraction_evidence']['control_exit_summary'] for p in packets}
            self.assertFalse(exits['crash']['proved_noreturn'])

    def test_real_overlapping_symbols_recover_both_entries_without_changing_accepted_child(self):
        assembler, linker = shutil.which('arm-linux-gnueabihf-as'), shutil.which('arm-linux-gnueabihf-ld')
        if not assembler or not linker:
            self.skipTest('ARM binutils required')
        assembly = '''.syntax unified
.text
.arm
.global parent, child
.type parent,%function
.type child,%function
parent: mov r0,#1
b common
child: mov r0,#2
common: bx lr
.size child,.-child
.size parent,.-parent
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'source.s').write_text(assembly)
            subprocess.run([assembler, '-o', str(root/'source.o'), str(root/'source.s')],
                check=True, capture_output=True)
            subprocess.run([linker, '-Ttext', '0x1000', '-e', 'parent', '-o', str(root/'source.elf'),
                str(root/'source.o')], check=True, capture_output=True)
            with patch('armport.extract.sized_interior_entry_index', return_value={}):
                baseline, rejected = scan_elf(root/'source.elf')
            self.assertEqual(rejected, [])
            packets, rejected = scan_elf(root/'source.elf')
            self.assertEqual(rejected, [])
            by_name = {p['symbol']: p for p in packets}
            before = {p['symbol']: p for p in baseline}
            self.assertEqual(by_name['child'], before['child'])
            # Without the second entry the parent keeps child's code unexplained.
            self.assertIn('aligned_a32_residual_lookup',
                [r['evidence'] for r in before['parent']['extraction_evidence']['regions']])
            proof = by_name['parent']['extraction_evidence']['entry_mode_proof']
            self.assertEqual([(e['offset'], e['mode']) for e in proof['entries']], [(0, 'arm'), (8, 'arm')])
            self.assertIn('elf_stt_func_low_bit', proof['entries'][1]['sources'])
            self.assertFalse(proof['decoder_used_to_choose_mode'])
            for entry, expected in ((0x1000, 1), (0x1008, 2)):
                emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                emulator.mem_map(0x1000, 0x1000)
                emulator.mem_write(0x1000, bytes.fromhex('0100a0e3000000ea0200a0e31eff2fe1'))
                emulator.reg_write(UC_ARM_REG_LR, 0x1800)
                emulator.emu_start(entry, 0x1800, count=20)
                self.assertEqual(emulator.reg_read(UC_ARM_REG_R0), expected)


if __name__ == '__main__':
    unittest.main()
