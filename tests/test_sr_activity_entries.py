import shutil
import subprocess
import tempfile
import unittest
import copy
from pathlib import Path

from elftools.elf.elffile import ELFFile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP

from armport.errors import InputError
from armport.sr_activity_entries import activity_callback_stores, recover_activity_entries
from tests.helpers import write_arm_elf


@unittest.skipUnless(shutil.which('arm-linux-gnueabihf-as'), 'ARM assembler required')
class ActivityEntryTests(unittest.TestCase):
    def fixture(self, *, target=0x2000, slot=1, base='r5', clobber='', shifted='', load_address=0x1000):
        source = f'''.syntax unified
.arm
mov r4, r0
ldr {base}, delta
add {base}, pc, {base}
.Lpc:
ldr r0, [r4]
ldr r1, offset
{clobber}
add r1, r1, {base}{shifted}
str r1, [r0, #{slot*4}]
b .
delta: .word 0x3000 - .Lpc - 4 - {load_address}
offset: .word {target} - 0x3000
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'input.s').write_text(source)
            subprocess.run(['arm-linux-gnueabihf-as', '-o', str(root/'input.o'), str(root/'input.s')], check=True, capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-objcopy', '-O', 'binary', str(root/'input.o'), str(root/'input.bin')], check=True, capture_output=True)
            return (root/'input.bin').read_bytes()

    def test_shared_pic_base_matches_independent_arm_execution(self):
        for base, slot, target in (('r5',1,0x2000),('r8',14,0x2101),('r6',0,0)):
            body = self.fixture(base=base,slot=slot,target=target)
            rows = activity_callback_stores(body,0x1000)
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(0x1000,0x1000);emulator.mem_map(0x4000,0x2000)
            emulator.mem_write(0x1000,body)
            emulator.mem_write(0x4000,(0x5000).to_bytes(4,'little'))
            emulator.reg_write(UC_ARM_REG_R0,0x4000)
            emulator.reg_write(UC_ARM_REG_SP,0x6000)
            emulator.emu_start(0x1000,0x1000+len(body),count=7)
            actual=int.from_bytes(emulator.mem_read(0x5000+slot*4,4),'little')
            self.assertEqual(actual,target)
            self.assertEqual([(r['slot'],r['pointer']) for r in rows],[(slot,actual)])

    def test_unknown_and_shifted_pointer_are_rejected(self):
        for options in (dict(clobber='mov r1, r2'),dict(shifted=', lsl #1')):
            with self.assertRaisesRegex(InputError,'unknown callback pointer'):
                activity_callback_stores(self.fixture(**options),0x1000)

    def test_out_of_range_callback_slot_is_rejected(self):
        with self.assertRaisesRegex(InputError,'unsupported callback slot'):
            activity_callback_stores(self.fixture(slot=16),0x1000)

    def test_unknown_call_and_conditional_store_end_the_proof(self):
        body=self.fixture()
        for offset, word in ((20,0xeb000000),(24,0x05801004)):
            modified=bytearray(body);modified[offset:offset+4]=word.to_bytes(4,'little')
            with self.assertRaisesRegex(InputError,'no statically proved callback'):
                activity_callback_stores(bytes(modified),0x1000)

    def test_recovery_uses_deferred_extent_and_preserves_existing_packet(self):
        raw=self.fixture(target=128,load_address=0)
        text=raw+b'\x00'*(128-len(raw))+bytes.fromhex('010080e21eff2fe1')
        packet=dict(module_id='fixture',function_id='fixture:activity',symbol='ANativeActivity_onCreate',
            source_isa='arm',exported=True,extraction_evidence=dict(
                boundary=dict(section_index=1,section_offset=0,size=len(text)),
                ownership=dict(entries=[dict(offset=0,mode='arm')]),
                regions=[dict(offset=0,size=32,kind='code'),dict(offset=32,size=8,kind='data'),
                         dict(offset=40,size=len(text)-40,kind='deferred_unreachable')]))
        original=copy.deepcopy(packet)
        with tempfile.TemporaryDirectory() as temporary:
            source=Path(temporary)/'fixture.so';write_arm_elf(source,text=text)
            with source.open('rb') as handle:
                recovered,stores=recover_activity_entries(ELFFile(handle),module_id='fixture',packets=[packet])
            self.assertEqual(len(recovered),1)
            self.assertEqual(len(recovered[0]['instructions']),2)
            proof=recovered[0]['extraction_evidence']['activity_callback_recovery']
            self.assertEqual((proof['address'],proof['mode']),(128,'arm'))
            self.assertEqual(packet,original)
            # A stored number pointing into owned data is not a code entry.
            packet['extraction_evidence']['regions'][-1]['kind']='data'
            with source.open('rb') as handle:
                with self.assertRaisesRegex(InputError,'owned callback lacks'):
                    recover_activity_entries(ELFFile(handle),module_id='fixture',packets=[packet])
