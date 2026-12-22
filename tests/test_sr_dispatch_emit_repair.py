import struct
import unittest
import copy
import tempfile
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json, write_jsonl
from armport.sr_contract import get_sr_contract
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import EmitLibrary, _Resolver, _Function, _Pc
from armport.sr_template_core import TemplateInstance
from armport.sr_verify_struct import _instruction_map_contract
from tools.sr_dispatch_emit_repair import (replace_unowned_transfer, replace_unowned_call,
    canonical_call, extend_instruction_counts, validate_source_supplement,refreshed_fp_reader_proof)


class DispatchEmitRepairTests(unittest.TestCase):
    def test_source_addition_refreshes_reader_scope_and_rejects_new_status_observers(self):
        from tests.helpers import write_arm_elf
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);source=root/'source.so';write_arm_elf(source,text=bytes.fromhex('0000a0e1100af1ee'))
            library=EmitLibrary('fixture.so',source,Path('packets'),Path('census'),0x10000000)
            safe=_Function(0,'safe','safe',0,'arm',[
                _Pc(0,'A32',4,bytes.fromhex('0000a0e1'),None,'owned_packet')],[(0,'arm','primary_function_entry')])
            observer=_Function(1,'observer','observer',4,'arm',[
                _Pc(4,'A32',4,bytes.fromhex('100af1ee'),None,'owned_packet')],[(4,'arm','primary_function_entry')])
            previous=dict(fp_status_liveness=dict(decision='PROVED',instructions=0,contract='retained-contract'))
            proof=refreshed_fp_reader_proof(previous,[safe],library)
            self.assertEqual((proof['decision'],proof['instructions'],proof['contract']),('PROVED',1,'retained-contract'))
            with self.assertRaisesRegex(InputError,'invalidates retained'):
                refreshed_fp_reader_proof(previous,[safe,observer],library)

    def test_added_owner_remains_admissible_under_canonical_instruction_map_contract(self):
        original = dict(decision='PASS',library='fixture.so',functions=1,
            packet_pcs=4,mapped_pcs=4,unique_guest_pcs=4,
            assembly=dict(assembled=1,failures=0),
            instruction_map=dict(product='stripped',objects_stripped=1),
            coverage=dict(status='passed',mapped_unique_pcs=4,packet_pcs=4))
        before = copy.deepcopy(original)
        repaired = extend_instruction_counts(original,1)
        self.assertEqual(original,before)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            write_json(root/'emit-summary.json',repaired)
            contract = _instruction_map_contract(root,'fixture.so',2)
            self.assertEqual(contract.expected_mapped_pcs,5)
            repaired['instruction_map']['objects_stripped'] = 1
            write_json(root/'emit-summary.json',repaired)
            with self.assertRaisesRegex(InputError,'instruction-map contract is invalid'):
                _instruction_map_contract(root,'fixture.so',2)

    def fixture(self, rva, target, word=None):
        word = (0xea000000 | (((target-rva-8)//4)&0xffffff)) if word is None else word
        row = dict(transfer='trap:SR_UNOWNED',isa='A32',size=4,rva=rva,
                   guest_pc=0x10000000+rva,encoding=struct.pack('<I',word).hex())
        branch = f'.Lg_{rva:08x}:\nb .Lsr_trap_sr_unowned_{row["guest_pc"]:08x}\n.Lge_{rva:08x}:'
        return row, branch

    def test_retargets_only_the_owned_branch_for_forward_and_backward_dispatch(self):
        for rva,target in ((0x100,0x200),(0x400,0x100),(0x2000,0x5000)):
            with self.subTest(rva=rva,target=target):
                row,branch = self.fixture(rva,target)
                text = 'unchanged prefix\n'+branch+'\nunchanged suffix\n'
                expected = text.replace(f'b .Lsr_trap_sr_unowned_{row["guest_pc"]:08x}',
                                        f'b sr_fc_{0x10000000+target:08x}')
                self.assertEqual(replace_unowned_transfer(text,row,target),expected)

    def test_rejects_conditional_call_and_assembly_near_misses(self):
        row,branch = self.fixture(0x100,0x200)
        word = int.from_bytes(bytes.fromhex(row['encoding']),'little')
        cases = [({**row,'transfer':'call'},branch,0x200),
                 ({**row,'encoding':struct.pack('<I',word&0x0fffffff).hex()},branch,0x200),
                 ({**row,'encoding':struct.pack('<I',word|0x01000000).hex()},branch,0x200),
                 (row,branch,0x204),(row,branch+branch,0x200),
                 (row,branch.replace('\nb ','\nbl '),0x200)]
        for record,text,target in cases:
            with self.subTest(target=target,text=text),self.assertRaises(InputError):
                replace_unowned_transfer(text,record,target)

    def test_call_repair_uses_real_canonical_resolution_and_retains_condition_and_result(self):
        for rva, target, condition in ((0x100,0x200,14),(0x400,0x100,1),(0x1000,0x2800,0)):
            with self.subTest(rva=rva,target=target,condition=condition):
                word = condition << 28 | 0x0b000000 | (((target-rva-8)//4)&0xffffff)
                row, _ = self.fixture(rva,target,word)
                pc = _Pc(rva,'A32',4,bytes.fromhex(row['encoding']),None,'owned_packet')
                caller = _Function(0,'caller','caller',rva,'arm',[pc],[(rva,'arm','primary_function_entry')])
                callee = _Function(1,'callee','callee',target,'arm',
                    [_Pc(target,'A32',4,bytes.fromhex('1eff2fe1'),None,'owned_packet')],
                    [(target,'arm','primary_function_entry')])
                lib = EmitLibrary('fixture.so',Path('source'),Path('packets'),Path('census'),0x10000000)
                resolver = _Resolver(lib,[caller,callee],{},{}); resolver.build()
                census = {('A32',pc.encoding.hex(),None):TemplateInstance('A32',pc.encoding,None,{})}
                emitter = FunctionEmitter(resolver,caller,census,product_registry(),get_sr_contract())
                lines = canonical_call(emitter,pc,census)
                body = '\n'.join((f'.Lg_{rva:08x}:','mov w10, #123',
                    'b.eq .Lskip' if condition != 14 else '// unconditional',
                    f'bl .Lsr_trap_sr_unowned_{row["guest_pc"]:08x}',
                    'mov w1, w0','.Lskip:',f'.Lge_{rva:08x}:'))
                repaired = replace_unowned_call(body,row,target,lines)
                self.assertEqual(repaired,body.replace(
                    f'bl .Lsr_trap_sr_unowned_{row["guest_pc"]:08x}',f'bl sr_f_{0x10000000+target:08x}'))
                for bad in ((row,target+4,lines), (row,target,('bl foreign',)),
                            ({**row,'transfer':'call'},target,lines)):
                    with self.assertRaises(InputError): replace_unowned_call(body,bad[0],bad[1],bad[2])
                with self.assertRaises(InputError): replace_unowned_call(body+body,row,target,lines)

    def test_multi_instruction_owner_counts_are_distinct_from_pc_counts(self):
        original = dict(functions=10,packet_pcs=30,mapped_pcs=30,unique_guest_pcs=30,
                        coverage=dict(mapped_unique_pcs=30,packet_pcs=30))
        actual = extend_instruction_counts(original,2,15)
        self.assertEqual((actual['functions'],actual['mapped_pcs']),(12,45))

    def test_source_supplement_rejects_modified_original_and_undeclared_extra_owner(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw); old=root/'old'; new=root/'new'; old.mkdir(); new.mkdir()
            first=dict(function_id='old',instructions=[dict(offset=0,size=4)])
            addition=dict(function_id='new',instructions=[dict(offset=0,size=4),dict(offset=4,size=4)])
            write_jsonl(old/'functions.jsonl',[first]); write_jsonl(new/'functions.jsonl',[first,addition])
            validate_source_supplement(old,new,[addition])
            for rows in ([{**first,'symbol':'changed'},addition],[first,addition,addition],[first]):
                write_jsonl(new/'functions.jsonl',rows)
                with self.assertRaises(InputError): validate_source_supplement(old,new,[addition])
