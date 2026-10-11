import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_R4, UC_ARM_REG_PC

from armport.sr_address_taken_entries import pic_pointer_escapes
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
        for clobber in ('str r2, [r0]', 'strb r2, [sp, #4]', 'bl .Lreturn',
                        'mov r8, r0\nstr r2, [r8]'):
            body, pcs = self.fixture(clobber=clobber)
            self.assertEqual(self.prove(body, pcs, 0x1000), [])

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
        self.assertEqual([(r['pointer'],r['escape_kind']) for r in rows],[(0x2000,'call_argument')])
