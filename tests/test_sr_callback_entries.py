import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_R4

from armport.errors import InputError
from armport.sr_callback_entries import callback_arguments, bind_callback_entries


@unittest.skipUnless(shutil.which('arm-linux-gnueabihf-as'), 'ARM assembler required')
class CallbackEntryTests(unittest.TestCase):
    def fixture(self, *, base=0x1000, target=0x2000, register='r1', operation='add r1, pc, r1', prefix=''):
        source = f'''.syntax unified
.arm
{prefix}
ldr {register}, literal
{operation}
.Lafter:
bl .Limport
b .
literal: .word {target} - .Lafter - 4 - {base}
.Limport: bx lr
'''
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'x.s').write_text(source)
            subprocess.run(['arm-linux-gnueabihf-as','-o',str(root/'x.o'),str(root/'x.s')],check=True,capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-objcopy','-O','binary',str(root/'x.o'),str(root/'x.bin')],check=True)
            body=(root/'x.bin').read_bytes()
        # Only source instruction PCs, excluding the literal pool.
        literal=base+len(body)-8
        pcs=[SimpleNamespace(rva=base+i,isa='A32',encoding=body[i:i+4])
             for i in range(0,len(body),4) if base+i!=literal]
        return body,pcs,{base+len(body)-4:'pthread_once'}

    def prove(self, body,pcs,imports,base):
        def read(address):
            offset=address-base
            return int.from_bytes(body[offset:offset+4],'little') if 0<=offset<=len(body)-4 else None
        return callback_arguments(pcs,imports,read)

    def test_pic_callback_matches_independent_arm_execution(self):
        for base,target in ((0x1000,0x2000),(0x4000,0x8001),(0x7000,0x7020)):
            body,pcs,imports=self.fixture(base=base,target=target)
            rows=self.prove(body,pcs,imports,base)
            emulator=Uc(UC_ARCH_ARM,UC_MODE_ARM);emulator.mem_map(base,0x1000)
            emulator.mem_write(base,body);emulator.reg_write(UC_ARM_REG_SP,base+0xff0)
            emulator.emu_start(base,base+8,count=2)
            self.assertEqual(emulator.reg_read(UC_ARM_REG_R1),target)
            self.assertEqual([r['pointer'] for r in rows],[target])

    def test_other_callback_position_and_register_copy(self):
        body,pcs,imports=self.fixture(register='r2',operation='add r2, pc, r2')
        imports={pc:'pthread_create' for pc in imports}
        self.assertEqual(self.prove(body,pcs,imports,0x1000)[0]['argument'],2)
        body,pcs,imports=self.fixture(register='r3',operation='mov r1, r3\nadd r1, pc, r1')
        self.assertEqual(self.prove(body,pcs,imports,0x1000)[0]['pointer'],0x2000)

    def test_shifted_conditional_and_unknown_values_not_guessed(self):
        for operation in ('add r1, pc, r1, lsl #1','addne r1, pc, r1','mov r1, r2'):
            body,pcs,imports=self.fixture(operation=operation)
            rows=self.prove(body,pcs,imports,0x1000)
            # Conditional ADD cannot preserve the earlier literal as a pointer.
            self.assertEqual(rows,[])

    def test_branch_join_discards_prior_constants(self):
        body,pcs,imports=self.fixture(prefix='b .Lafter')
        self.assertEqual(self.prove(body,pcs,imports,0x1000),[])

    def test_conditional_pc_write_discards_callback_facts_against_arm(self):
        for base in (0x1000, 0x5000):
            for transfer in ('popeq {r4, pc}', 'ldreq pc, [sp, #4]', 'moveq pc, r4'):
                with self.subTest(base=base, transfer=transfer):
                    body,pcs,imports=self.fixture(base=base, target=0x2001,
                        operation='cmp r1, r1\n'+transfer+'\nadd r1, pc, r1')
                    self.assertEqual(self.prove(body,pcs,imports,base), [])
                    # Original ARM returns before either the PIC ADD or BL.
                    # No callback executes; retain the ISA/alignment rejection
                    # for actual callback evidence in the separate binding test.
                    end=next(iter(imports))
                    emulator=Uc(UC_ARCH_ARM,UC_MODE_ARM)
                    emulator.mem_map(base,0x1000);emulator.mem_write(base,body)
                    stack=base+0x800
                    emulator.mem_write(stack,b'\0'*4+end.to_bytes(4,'little'))
                    emulator.reg_write(UC_ARM_REG_SP,stack)
                    emulator.reg_write(UC_ARM_REG_R4,end)
                    emulator.emu_start(base,end,count=100)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_PC),end)
                    self.assertNotEqual(emulator.reg_read(UC_ARM_REG_R1),0x2001)

    def test_binding_requires_owned_instruction_and_matching_isa(self):
        body,pcs,imports=self.fixture()
        caller=SimpleNamespace(pcs=pcs,entries=[(0x1000,'arm','primary_function_entry')])
        target=SimpleNamespace(pcs=[SimpleNamespace(rva=0x2000,isa='A32',encoding=bytes.fromhex('1eff2fe1'))],
                               entries=[])
        bind_callback_entries([caller,target],imports,{1:(0x1000,body)})
        self.assertEqual(target.entries,[(0x2000,'arm','abi_callback_entry')])
        for targets in ([caller],[caller,target,target]):
            with self.assertRaisesRegex(InputError,'unique instruction owner'):
                bind_callback_entries(targets,imports,{1:(0x1000,body)})
        target.pcs[0].isa='T16'
        with self.assertRaisesRegex(InputError,'ISA/alignment'):
            bind_callback_entries([caller,target],imports,{1:(0x1000,body)})
