import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R4,
                                UC_ARM_REG_R12, UC_ARM_REG_PC)

from armport.sr_address_taken_entries import CORE_REGISTERS, formed_pointers, names_a_function, pic_pointer_escapes
from armport.sr_callback_entries import bind_callback_entries


@unittest.skipUnless(shutil.which('arm-linux-gnueabihf-as'), 'ARM assembler required')
class AddressTakenEntryTests(unittest.TestCase):
    def fixture(self, *, base=0x1000, target=0x2000, clobber='', operation='add r7, pc, r7', spill=4):
        source = f'''.syntax unified
.arm
ldr r7, literal
str r7, [sp, #{spill}]
mov r7, #0
ldr r7, [sp, #{spill}]
{operation}
.Lafter:
str r7, [sp, #{spill}]
mov r7, #0
{clobber}
add r8, sp, #{spill}
ldm r8, {{r1}}
str r1, [r4, #20]
.Lreturn:
bx lr
literal: .word {target} - .Lafter - 4 - {base}
'''
        return self.assemble(source, base)

    def assemble(self, source, base):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'x.s').write_text(source)
            subprocess.run(['arm-linux-gnueabihf-as', '-o', str(root/'x.o'), str(root/'x.s')],
                           check=True, capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-objcopy', '-O', 'binary', str(root/'x.o'),
                            str(root/'x.bin')], check=True)
            body = (root/'x.bin').read_bytes()
        pcs = [SimpleNamespace(rva=base+i, isa='A32', encoding=body[i:i+4])
               for i in range(0, len(body)-4, 4)]
        return body, pcs

    def prove(self, body, pcs, base):
        def word(address):
            offset = address-base
            if 0 <= offset <= len(body)-4 and offset % 4 == 0:
                return int.from_bytes(body[offset:offset+4], 'little')
            return None
        return pic_pointer_escapes(pcs, word)

    def test_spilled_pic_store_matches_independent_arm_execution(self):
        for base, target, spill in ((0x1000, 0x2000, 4), (0x4000, 0x6001, 28)):
            body, pcs = self.fixture(base=base, target=target, spill=spill)
            rows = self.prove(body, pcs, base)
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(base, 0x1000)
            emulator.mem_map(0x8000, 0x2000)
            emulator.mem_write(base, body)
            emulator.reg_write(UC_ARM_REG_SP, 0x8800)
            emulator.reg_write(UC_ARM_REG_R4, 0x9000)
            # Stop before BX LR; execute the original store sequence.
            emulator.emu_start(base, base+len(body)-8, count=100)
            actual = int.from_bytes(emulator.mem_read(0x9014, 4), 'little')
            self.assertEqual(actual, target)
            self.assertEqual([r['pointer'] for r in rows], [actual])

    def test_unknown_alias_partial_write_and_call_invalidate_spills(self):
        for clobber in ('str r2, [r0]', 'strb r2, [sp, #4]', 'mov r8, r0\nstr r2, [r8]'):
            body, pcs = self.fixture(clobber=clobber)
            self.assertEqual(self.prove(body, pcs, 0x1000), [])
        # At a call the slot is in the AAPCS outgoing argument area, so the
        # value escapes there; the call still ends the spill for reloads.
        body, pcs = self.fixture(clobber='bl .Lreturn')
        self.assertEqual([r['escape_kind'] for r in self.prove(body, pcs, 0x1000)],
                         ['stack_call_argument'])

    def test_pic_store_escapes_before_writeback(self):
        for store, register, target_address in (
            ('str r6, [r4], #4', 'r6', 0x9000),
            ('str r6, [r4, #4]!', 'r6', 0x9004),
            ('str r6, [sp, #-4]!', 'r6', 0x87fc),
            ('strd r6, r7, [r4], #8', 'r7', 0x9004),
            ('push {r6, r7}', 'r7', 0x87fc),
        ):
            with self.subTest(store=store):
                body, pcs = self.assemble(f""".syntax unified
.arm
ldr {register}, literal
add {register}, pc, {register}
{store}
literal: .word 0x2001 - 0x100c
""", 0x1000)
                emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                emulator.mem_map(0x1000, 0x1000)
                emulator.mem_map(0x8000, 0x2000)
                emulator.mem_write(0x1000, body)
                emulator.reg_write(UC_ARM_REG_SP, 0x8800)
                emulator.reg_write(UC_ARM_REG_R4, 0x9000)
                emulator.emu_start(0x1000, 0x100c, count=3)
                actual = int.from_bytes(emulator.mem_read(target_address, 4), 'little')
                self.assertEqual(actual, 0x2001)
                self.assertEqual([r['pointer'] for r in self.prove(body, pcs, 0x1000)], [actual])

                # A numeric word at the same value is still not code provenance.
                self.assertEqual(pic_pointer_escapes(pcs[1:], lambda _: 0x2001), [])

    def test_unknown_conditional_and_shifted_pointer_not_admitted(self):
        for operation in ('mov r7, r2', 'addne r7, pc, r7', 'add r7, pc, r7, lsl #1'):
            body, pcs = self.fixture(operation=operation)
            self.assertEqual(self.prove(body, pcs, 0x1000), [])

    def test_conditional_pc_write_discards_escape_facts_against_arm(self):
        for base in (0x1000, 0x4000):
            for transfer in ('popeq {r4, r5, pc}', 'ldreq pc, [sp, #8]', 'moveq pc, r4'):
                with self.subTest(base=base, transfer=transfer):
                    body,pcs=self.fixture(base=base,
                        operation='cmp r7, r7\n'+transfer+'\nadd r7, pc, r7')
                    self.assertEqual(self.prove(body,pcs,base), [])
                    end=base+len(body)-8  # Existing BX LR sentinel.
                    emulator=Uc(UC_ARCH_ARM,UC_MODE_ARM)
                    emulator.mem_map(base,0x1000);emulator.mem_write(base,body)
                    emulator.mem_map(0x8000,0x2000)
                    emulator.mem_write(0x8808,end.to_bytes(4,'little'))
                    emulator.reg_write(UC_ARM_REG_SP,0x8800)
                    emulator.reg_write(UC_ARM_REG_R4,end)
                    emulator.emu_start(base,end,count=100)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_PC),end)
                    self.assertEqual(bytes(emulator.mem_read(0x9014,4)),b'\0'*4)

    def test_binding_adds_code_entry_and_ignores_pic_data(self):
        body, pcs = self.fixture()
        caller = SimpleNamespace(pcs=pcs, entries=[(0x1000, 'arm', 'primary_function_entry')])
        target = SimpleNamespace(pcs=[SimpleNamespace(rva=0x2000, isa='A32',
                                  encoding=bytes.fromhex('1eff2fe1'))], entries=[])
        bind_callback_entries([caller, target], {}, {1: (0x1000, body)})
        self.assertEqual(target.entries, [(0x2000, 'arm', 'address_taken_entry')])
        # No owned instruction at the same numeric address: treat it as data.
        caller.entries = [(0x1000, 'arm', 'primary_function_entry')]
        bind_callback_entries([caller], {}, {1: (0x1000, body)})
        self.assertEqual(len(caller.entries), 1)

    def test_literal_integer_store_does_not_prove_code_address(self):
        body, pcs = self.fixture(operation='mov r7, #0x2000')
        self.assertEqual(self.prove(body, pcs, 0x1000), [])

    def test_proven_indirect_load_call_admits_callback_argument(self):
        body, pcs = self.fixture()
        # Replace the final table store by an indirect LDR-PC call. Only the
        # extraction-proved call idiom may expose its PIC callback argument.
        pc = pcs[-2].rva
        pcs[-2].encoding = bytes.fromhex('0cf094e5')  # ldr pc,[r4,#12]
        def word(a):
            offset=a-0x1000
            return int.from_bytes(body[offset:offset+4],'little') if 0<=offset<=len(body)-4 else None
        self.assertEqual(pic_pointer_escapes(pcs,word), [])
        rows=pic_pointer_escapes(pcs,word,{pc})
        self.assertEqual([(r['pointer'],r['escape_kind']) for r in rows],
                         [(0x2000,'call_argument'),(0x2000,'stack_call_argument')])

    def test_link_and_jump_pair_is_a_call_without_a_recorded_idiom(self):
        body, pcs = self.fixture()
        pcs[-3].encoding = bytes.fromhex('0fe0a0e1')  # mov lr,pc
        pcs[-2].encoding = bytes.fromhex('0cf094e5')  # ldr pc,[r4,#12]
        self.assertEqual([row['escape_kind'] for row in self.prove(body, pcs, 0x1000)],
                         ['stack_call_argument'])

    def test_stack_call_argument_matches_independent_arm_execution(self):
        # libfmodex FLAC__bitreader_init: read_callback_ is the 14th argument
        # word, spilled before a by-value struct copy from unknown memory.
        for base, target in ((0x1000, 0x2000), (0x4000, 0x6001)):
            body, pcs = self.assemble(f'''.syntax unified
.arm
ldr r2, literal
add r2, pc, r2
.Lafter:
str r2, [sp, #48]
ldm ip!, {{r0, r1, r2, r3}}
mov lr, sp
stmia lr!, {{r0, r1, r2, r3}}
.Lcall:
bl .Lcallee
.Lcallee:
bx lr
literal: .word {target} - .Lafter - 4 - {base}
''', base)
            rows = self.prove(body, pcs, base)
            self.assertEqual([(r['pointer'], r['escape_kind']) for r in rows],
                             [(target, 'stack_call_argument')])
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(base, 0x1000); emulator.mem_write(base, body)
            emulator.mem_map(0x8000, 0x2000)
            emulator.reg_write(UC_ARM_REG_SP, 0x8800)
            emulator.reg_write(UC_ARM_REG_R12, 0x9000)
            emulator.emu_start(base, rows[0]['escape_pc'])
            self.assertEqual(int.from_bytes(emulator.mem_read(0x8800+48, 4), 'little'), target)

    def test_released_stack_slot_is_not_a_call_argument(self):
        # Near miss: the slot lies below SP when the call executes. Without
        # the release it is the second stack argument word.
        body, pcs = self.assemble('''.syntax unified
.arm
sub sp, sp, #8
ldr r2, literal
add r2, pc, r2
.Lafter:
str r2, [sp, #4]
mov r2, #0
add sp, sp, #8
bl .Lcallee
.Lcallee:
bx lr
literal: .word 0x2000 - .Lafter - 4 - 0x1000
''', 0x1000)
        self.assertEqual(self.prove(body, pcs, 0x1000), [])
        for pc in pcs:
            if pc.encoding == bytes.fromhex('08d08de2'):  # add sp, sp, #8 -> nop
                pc.encoding = bytes.fromhex('00f020e3')
        self.assertEqual([r['escape_kind'] for r in self.prove(body, pcs, 0x1000)],
                         ['stack_call_argument'])

    def test_store_multiple_increment_before_matches_independent_arm_execution(self):
        body, pcs = self.assemble('''.syntax unified
.arm
ldr r6, literal
add r6, pc, r6
.Lafter:
stmib sp, {r5, r6}
ldr r1, [sp, #8]
str r1, [r4]
stmib r0, {r5, r6}
bx lr
literal: .word 0x2000 - .Lafter - 4 - 0x1000
''', 0x1000)
        rows = self.prove(body, pcs, 0x1000)
        self.assertEqual([(r['pointer'], r['escape_kind']) for r in rows],
                         [(0x2000, 'store'), (0x2000, 'store_multiple')])
        emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        emulator.mem_map(0x1000, 0x1000); emulator.mem_write(0x1000, body)
        emulator.mem_map(0x8000, 0x2000)
        emulator.reg_write(UC_ARM_REG_SP, 0x8800)
        emulator.reg_write(UC_ARM_REG_R4, 0x9000)
        emulator.reg_write(UC_ARM_REG_R0, 0x9100)
        emulator.emu_start(0x1000, rows[-1]['escape_pc']+4)
        self.assertEqual(int.from_bytes(emulator.mem_read(0x9000, 4), 'little'), 0x2000)
        self.assertEqual(int.from_bytes(emulator.mem_read(0x9108, 4), 'little'), 0x2000)


class FormedPointerTests(unittest.TestCase):
    """The constant can go through a stack slot and across branches before PC is added."""

    def formed(self, *words, constant=0x100):
        rows = []
        for index, (word, *written) in enumerate(words):
            rows.append((0x1000 + 4 * index, word, [CORE_REGISTERS[name] for name in written]))
        return formed_pointers(rows, lambda address: constant)

    def test_constant_kept_in_a_stack_slot(self):
        found = self.formed((0xE59F3020, 'r3'),      # ldr r3, [pc, #32]
                            (0xE58D3008,),           # str r3, [sp, #8]
                            (0x0A000000,),           # beq
                            (0xE59D1008, 'r1'),      # ldr r1, [sp, #8]
                            (0xE08F1001, 'r1'))      # add r1, pc, r1
        self.assertEqual(found, {0x1010 + 8 + 0x100: 0x1010})

    def test_overwritten_or_called_over_constant_is_not_used(self):
        load, add = (0xE59F1020, 'r1'), (0xE08F1001, 'r1')
        self.assertEqual(self.formed(load, (0xE5931000, 'r1'), add), {})  # ldr r1, [r3]
        self.assertEqual(self.formed(load, (0xEB000000, 'lr'), add), {})  # bl
        self.assertEqual(self.formed((0xE1A0E00F, 'lr')), {})             # mov lr, pc

    def test_what_names_a_function(self):
        self.assertTrue(names_a_function(0xE92D4800, 0))             # push {fp, lr}
        self.assertTrue(names_a_function(0xE3500000, 0xE12FFF1E))    # after bx lr
        self.assertTrue(names_a_function(0xE3500000, 0xE8BD8010))    # after pop {r4, pc}
        self.assertFalse(names_a_function(0xE3500000, 0xE1A00000))

    def test_function_inside_the_extent_before_it_gets_an_entry(self):
        words = [0xE59F0008, 0xE08F0000, 0xE1A00000, 0xE12FFF1E, 8, 0xE92D4800, 0xE8BD8800]
        words[4] = 0x1014 - (0x1004 + 8)
        body = b''.join(word.to_bytes(4, 'little') for word in words)
        owner = SimpleNamespace(
            entries=[(0x1000, 'arm', 'primary_function_entry')],
            pcs=[SimpleNamespace(rva=0x1000 + 4 * i, isa='A32', encoding=body[4 * i:4 * i + 4])
                 for i in (0, 1, 2, 3, 5, 6)])
        bind_callback_entries([owner], {}, {1: (0x1000, body)})
        self.assertEqual(owner.entries[1:], [(0x1014, 'arm', 'address_taken_entry')])
