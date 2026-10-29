import copy
import struct
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR

from armport.sr_dispatch_recovery import DispatchRecoveryIndex
from .helpers import write_arm_elf


class DispatchRecoveryTests(unittest.TestCase):
    def fixture(self, path, *, target=32, producer=0xe28fe000, load=0xe790f001, join=False):
        code = struct.pack('<III', producer, 0xea000000 | (((target-12)//4)&0xffffff), 0xe12fff1e)
        code += b'\0'*(target-len(code)) + struct.pack('<I', load)
        if join:
            code += struct.pack('<I', 0xea000000 | (((4-(target+4)-8)//4)&0xffffff))
        write_arm_elf(path, text=code)
        caller = dict(module_id='fixture', function_id='fixture:caller', symbol='caller',
            source_isa='arm', instructions=[dict(offset=o,size=4) for o in (0,4,8)],
            extraction_evidence=dict(boundary=dict(section_index=1,section_offset=0,size=12),
                regions=[dict(offset=0,size=12,kind='code')],
                ownership=dict(entries=[dict(offset=0,kind='primary_function_entry')])))
        packets = [caller]
        if join:
            other = copy.deepcopy(caller)
            other.update(function_id='fixture:other')
            other['instructions'] = [dict(offset=0,size=4)]
            other['extraction_evidence']['boundary'].update(section_offset=target+4,size=4)
            other['extraction_evidence']['regions'] = [dict(offset=0,size=4,kind='code')]
            packets.append(other)
        rejected = [dict(module_id='fixture', entry_evidence=dict(
            boundary=dict(section_index=1,section_offset=target-4,size=8),
            ownership=dict(entries=[dict(offset=4,mode='arm',kind='direct_control_entry',
                seed_sources=['direct_branch_state'])])))]
        return code, packets, rejected

    def recover(self, path, packets, rejected):
        with path.open('rb') as stream:
            index = DispatchRecoveryIndex(ELFFile(stream), 'fixture')
            for packet in packets:
                index.add_packet(packet)
            return index.recover(rejected)

    def test_exact_dispatch_recovery_preserves_evidence_and_source_link(self):
        for target, producer in ((32,0xe28fe000),(60,0xe1a0e00f),(96,0xe24fe000)):
            with self.subTest(target=target,producer=producer), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                code, packets, rejected = self.fixture(path,target=target,producer=producer)
                before = copy.deepcopy((packets,rejected))
                recovered, = self.recover(path,packets,rejected)
                self.assertEqual((packets,rejected),before)
                self.assertEqual(recovered['code_size'],4)
                self.assertEqual(len(recovered['instructions']),1)
                self.assertEqual(recovered['extraction_evidence']['boundary']['section_offset'],target)
                self.assertEqual(recovered['instructions'][0]['mnemonic'],'ldr')
                tail, = recovered['extraction_evidence']['terminal_indirect_branches']
                self.assertEqual(tail['proof'],'terminal_a32_source_call_entry_load')
                # Independent ARM execution: call link survives the shared
                # dispatch load, and the destination returns to that exact link.
                uc = Uc(UC_ARCH_ARM,UC_MODE_ARM)
                uc.mem_map(0,0x2000);uc.mem_write(0,code)
                uc.mem_write(0x1000,struct.pack('<I',0x1100))
                uc.mem_write(0x1100,bytes.fromhex('1eff2fe1'))
                uc.reg_write(UC_ARM_REG_R0,0x1000);uc.reg_write(UC_ARM_REG_R1,0)
                uc.emu_start(0,8,count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_LR),8)

    def test_recovery_rejects_unproved_links_load_effects_and_transfer_joins(self):
        shapes = [dict(producer=0x028fe000), dict(producer=0xe28fe004),
            dict(load=0x0790f001), dict(load=0xe7b0f001),
            dict(load=0xe79ff001), dict(join=True)]
        for shape in shapes:
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                _, packets, rejected = self.fixture(path,**shape)
                self.assertEqual(self.recover(path,packets,rejected),[])

    def test_recovery_requires_owned_return_and_frozen_entry_state(self):
        for mutation in ('return','state','entry'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                _, packets, rejected = self.fixture(path)
                if mutation == 'return':
                    packets[0]['instructions'].pop()
                elif mutation == 'state':
                    rejected[0]['entry_evidence']['ownership']['entries'][0]['mode'] = 'thumb'
                else:
                    rejected[0]['entry_evidence']['ownership']['entries'][0]['seed_sources'] = []
                self.assertEqual(self.recover(path,packets,rejected),[])


if __name__ == '__main__':
    unittest.main()
