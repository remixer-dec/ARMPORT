import copy
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4

from armport.errors import InputError
from armport.extract import scan_elf
from armport.sr_callback_entries import bind_callback_entries
from armport.sr_callback_recovery import CallbackRecoveryIndex, a32_branch_target, recover_callback_branches
from .helpers import write_arm_elf


class CallbackRecoveryTests(unittest.TestCase):
    def fixture(self, path, *, target=32, branch=0xea000000, register=2, operation=None,
                callback=False):
        veneer = target + 8
        anchor = veneer + 4
        words = [0xe59f0008 | register << 12,
                 0xe08f0000 | register << 12 | register,
                 0xe5840014 | register << 12, 0xe12fff1e, (target if callback else veneer) - 12]
        if operation is not None:
            words[1] = operation
        text = b''.join(word.to_bytes(4, 'little') for word in words)
        text += b'\x00' * (target - len(text)) + bytes.fromhex('010080e21eff2fe1')
        text += (branch | (((target - veneer - 8) // 4) & 0xffffff)).to_bytes(4, 'little')
        text += bytes.fromhex('1eff2fe1')
        write_arm_elf(path, text=text)
        def packet(start, size, rows, regions, name):
            return dict(module_id='fixture', function_id='fixture:' + name, symbol=name,
                        source_isa='arm', instructions=[dict(offset=o, size=4) for o in rows],
                        extraction_evidence=dict(boundary=dict(section_index=1, section_offset=start, size=size),
                            regions=regions, ownership=dict(entries=[dict(offset=0, mode='arm', kind='primary_function_entry')])))
        packets = [packet(0, 20, range(0,16,4), [dict(offset=0,size=16,kind='code'),
                   dict(offset=16,size=4,kind='data')], 'caller'),
                   packet(anchor,4,[0],[dict(offset=0,size=4,kind='code')],'anchor')]
        return text, packets, target, veneer, anchor

    def recover(self, path, packets):
        with path.open('rb') as handle:
            return recover_callback_branches(ELFFile(handle), module_id='fixture', packets=packets)

    def test_recovery_generalizes_offsets_registers_and_preserves_old_packets(self):
        for target, register in ((32,2),(60,7),(96,1)):
            with self.subTest(target=target, register=register), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                text, packets, target, veneer, anchor = self.fixture(path,target=target,register=register)
                before = copy.deepcopy(packets)
                recovered = self.recover(path,packets)
                self.assertEqual(packets,before)
                self.assertEqual([p['extraction_evidence']['callback_branch_recovery']['address'] for p in recovered],
                                 [target,veneer])
                self.assertEqual([len(p['instructions']) for p in recovered],[2,1])
                # Independent ARM source execution establishes the escaped
                # pointer and the veneer preserves LR while running its body.
                uc = Uc(UC_ARCH_ARM,UC_MODE_ARM); uc.mem_map(0,0x2000);uc.mem_write(0,text)
                uc.reg_write(UC_ARM_REG_R4,0x1000);uc.reg_write(UC_ARM_REG_LR,anchor)
                # Execute LDR and ADD, then stop before the callback store.
                uc.emu_start(0,8,count=2)
                self.assertEqual(uc.reg_read(getattr(arm_const,f'UC_ARM_REG_R{register}')),veneer)
                uc.reg_write(UC_ARM_REG_R0,9);uc.emu_start(veneer,anchor,count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0),10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_LR),anchor)

    def test_veneer_target_prefix_with_literals_leaves_unreferenced_suffix_unowned(self):
        for target, suffix_words in ((32, 3), (60, 7)):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                text, packets, _, _, _ = self.fixture(path, target=target)
                # LDR r0,[pc]; BX lr; literal, unrelated non-padding data,
                # then the escaped veneer and an already owned anchor.
                body = struct.pack('<III', 0xe59f0000, 0xe12fff1e, 123)
                veneer = target + len(body) + 4*suffix_words
                anchor = veneer + 4
                text = (text[:target] + body + struct.pack('<I', 0x12345678)*suffix_words
                        + struct.pack('<I', 0xea000000 | (((target-veneer-8)//4)&0xffffff))
                        + bytes.fromhex('1eff2fe1'))
                text = text[:16] + struct.pack('<I', veneer-12) + text[20:]
                write_arm_elf(path, text=text)
                packets[-1]['extraction_evidence']['boundary']['section_offset'] = anchor
                recovered = self.recover(path, packets)
                self.assertEqual([p['extraction_evidence']['boundary']['size'] for p in recovered], [12, 4])
                evidence = recovered[0]['extraction_evidence']['callback_branch_recovery']
                self.assertEqual(evidence['extent_refinement']['unowned_suffix_size'], 4*suffix_words)
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM); uc.mem_map(0,0x2000); uc.mem_write(0,text)
                uc.reg_write(UC_ARM_REG_LR, anchor); uc.emu_start(veneer, anchor, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 123)

    def test_veneer_target_with_internal_unexplained_gap_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'source.o'
            text, packets, target, _, _ = self.fixture(path)
            # Skip one non-padding word, then return: the hole is internal.
            veneer, anchor = target+12, target+16
            text = (text[:target] + struct.pack('<III', 0xea000000, 0x12345678, 0xe12fff1e)
                    + struct.pack('<I', 0xea000000 | (((target-veneer-8)//4)&0xffffff))
                    + bytes.fromhex('1eff2fe1'))
            text = text[:16] + struct.pack('<I', veneer-12) + text[20:]
            write_arm_elf(path, text=text)
            packets[-1]['extraction_evidence']['boundary']['section_offset'] = anchor
            with self.assertRaisesRegex(InputError, 'unexplained range'):
                self.recover(path, packets)

    def test_escaped_function_entry_in_hidden_gap_is_recovered(self):
        for target, register in ((32, 2), (60, 7)):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                text, packets, target, _, anchor = self.fixture(path, target=target, register=register,
                                                                callback=True)
                recovered = self.recover(path, packets)
                self.assertEqual([(p['extraction_evidence']['callback_branch_recovery']['address'],
                                   p['extraction_evidence']['callback_branch_recovery']['method'],
                                   len(p['instructions'])) for p in recovered],
                                 [(target, 'source_pic_escape_a32_function_entry_v1', 2)])
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM); uc.mem_map(0, 0x2000); uc.mem_write(0, text)
                uc.reg_write(UC_ARM_REG_R4, 0x1000); uc.reg_write(UC_ARM_REG_LR, anchor)
                uc.emu_start(0, 8, count=2)
                self.assertEqual(uc.reg_read(getattr(arm_const, f'UC_ARM_REG_R{register}')), target)
                uc.reg_write(UC_ARM_REG_R0, 9); uc.emu_start(target, anchor, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 10)

    def test_function_only_a_recovered_callback_calls_is_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'source.o'
            text, packets, target, _, _ = self.fixture(path, callback=True)
            # The callback tail-calls a function past the last owned word,
            # which in turn calls another one further on.
            callee, last = len(text), len(text) + 8
            branch = lambda pc, to, op=0xea000000: struct.pack('<I', op | ((to-pc-8)//4 & 0xffffff))
            text = (text[:target+4] + branch(target+4, callee) + text[target+8:]
                    + branch(callee, last, 0xeb000000) + bytes.fromhex('1eff2fe1')
                    + bytes.fromhex('020080e21eff2fe1'))
            write_arm_elf(path, text=text)
            found = {p['extraction_evidence']['callback_branch_recovery']['address']: p
                     for p in self.recover(path, packets)}
            self.assertEqual(sorted(found), [target, callee, last])
            proof = found[last]['extraction_evidence']['callback_branch_recovery']
            self.assertEqual(proof['method'], 'source_direct_branch_a32_function_entry_v1')
            self.assertEqual(proof['incoming'][0]['calls'][0]['pc'], callee)
            # An entry with its own rejected interpretation is left to that recovery.
            rejected = [dict(entry_evidence=dict(boundary=dict(section_index=1, section_offset=callee, size=8)))]
            with path.open('rb') as handle:
                index = CallbackRecoveryIndex(ELFFile(handle), 'fixture')
                for packet in packets:
                    index.add_packet(packet)
                self.assertEqual(len(index.recover(rejected)), 1)

    def test_only_a_tail_branch_after_the_matching_restore_names_a_function(self):
        body = bytes.fromhex('020080e21eff2fe1')
        # mov r1, r2; push {r4, lr}; pop; b to the function behind it. The last
        # one only rewrites a stack argument: ldr ip, [sp]; str ip, [sp].
        for save, restore, found in ((0xe92d4010, 0xe8bd4010, 1), (0xe92d4010, 0xe8bd4030, 0),
                                     (0xe59dc000, 0xe58dc000, 1)):
            with self.subTest(restore=hex(restore)), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                text = struct.pack('<IIII', 0xe1a01002, save, restore, 0xeaffffff) + body
                write_arm_elf(path, text=text)
                caller = dict(module_id='fixture', function_id='fixture:caller', symbol='caller', source_isa='arm',
                              instructions=[dict(offset=o, size=4) for o in range(0, 16, 4)],
                              extraction_evidence=dict(boundary=dict(section_index=1, section_offset=0, size=16),
                                                       regions=[dict(offset=0, size=16, kind='code')]))
                self.assertEqual(len(self.recover(path, [caller])), found)

    def test_escaped_data_in_hidden_gap_is_left_alone(self):
        # Undecodable bytes, and a body that runs into owned code.
        for body in ('ffffffff', '010080e2010080e2010080e2'):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                text, packets, target, _, _ = self.fixture(path, callback=True)
                raw = bytes.fromhex(body)
                write_arm_elf(path, text=text[:target] + raw + text[target+len(raw):])
                self.assertEqual(self.recover(path, packets), [])

    def test_conditional_link_interworking_and_literal_integer_are_not_recovered(self):
        for branch, operation in ((0x1a000000,None),(0xeb000000,None),
                                  (0xfa000000,None),(0xea000000,0xe3a02028)):
            with self.subTest(branch=branch,operation=operation), tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'source.o'; _,packets,_,_,_=self.fixture(path,branch=branch,operation=operation)
                self.assertEqual(self.recover(path,packets),[])

    def test_conflicting_isa_data_target_and_incomplete_source_fail_closed(self):
        for reason in ('thumb_target','data_target','bad_body','self_loop'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'source.o'; text,packets,target,veneer,_=self.fixture(path)
                if reason in ('thumb_target','data_target'):
                    row=copy.deepcopy(packets[-1]);row['function_id']='fixture:conflict'
                    row['extraction_evidence']['boundary']['section_offset']=target
                    if reason=='thumb_target': row['source_isa']='thumb2';row['instructions']=[dict(offset=0,size=2)]
                    else: row['instructions']=[];row['extraction_evidence']['regions'][0]['kind']='data'
                    packets.append(row)
                elif reason=='bad_body':
                    text=text[:target]+bytes.fromhex('010080e2010080e2')+text[target+8:]
                    write_arm_elf(path,text=text)
                else:
                    text=text[:veneer]+bytes.fromhex('feffffea')+text[veneer+4:]
                    write_arm_elf(path,text=text)
                with self.assertRaises(InputError): self.recover(path,packets)

    def test_owned_branch_shaped_data_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.o';_,packets,_,veneer,_=self.fixture(path)
            row=copy.deepcopy(packets[-1]);row['function_id']='fixture:data';row['instructions']=[]
            row['extraction_evidence']['boundary']['section_offset']=veneer
            row['extraction_evidence']['regions'][0]['kind']='data';packets.append(row)
            self.assertEqual(self.recover(path,packets),[])

    def test_veneer_to_owned_arm_target_needs_only_one_new_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.o';_,packets,target,veneer,_=self.fixture(path)
            row=copy.deepcopy(packets[-1]);row['function_id']='fixture:body';row['symbol']='body'
            row['extraction_evidence']['boundary'].update(section_offset=target,size=8)
            row['extraction_evidence']['regions'][0]['size']=8
            row['instructions']=[dict(offset=0,size=4),dict(offset=4,size=4)];packets.append(row)
            recovered=self.recover(path,packets)
            self.assertEqual([p['extraction_evidence']['callback_branch_recovery']['address'] for p in recovered],
                             [veneer])

    def test_independent_mapping_conflict_is_not_overridden(self):
        from armport.extract_models import _Mapping
        import armport.sr_callback_recovery as extraction
        original=extraction._collect_symbols
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.o';_,packets,_,veneer,_=self.fixture(path)
            def mappings(*args):
                symbols,zero,markers,names=original(*args)
                markers[1].append(_Mapping(veneer,'t'))
                return symbols,zero,markers,names
            with patch.object(extraction,'_collect_symbols',side_effect=mappings):
                with self.assertRaisesRegex(InputError,'mapping-symbol ISA'):
                    self.recover(path,packets)

    def test_streaming_index_and_fresh_scan_recover_without_retaining_packets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.o';_,packets,target,veneer,_=self.fixture(path)
            with path.open('rb') as handle:
                index=CallbackRecoveryIndex(ELFFile(handle),'fixture')
                for packet in packets:index.add_packet(packet)
                self.assertEqual(index.recover(),self.recover(path,packets))
            # Bound the original exported fixture to the caller, leaving a
            # truly hidden source gap for the ordinary extraction entry point.
            raw=bytearray(path.read_bytes())
            with path.open('rb') as handle: table=ELFFile(handle).get_section_by_name('.symtab')
            struct.pack_into('<I',raw,int(table['sh_offset'])+2*16+8,20);path.write_bytes(raw)
            emitted=[];functions,_=scan_elf(path,packet_sink=emitted.append)
            self.assertEqual(functions,[])
            recovered=[p for p in emitted if 'callback_branch_recovery' in p['extraction_evidence']]
            self.assertEqual([p['extraction_evidence']['callback_branch_recovery']['address'] for p in recovered],
                             [target,veneer])

    def test_legacy_binding_rejects_unowned_executable_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'source.o';_,packets,_,veneer,_=self.fixture(path)
            with path.open('rb') as handle:
                index=CallbackRecoveryIndex(ELFFile(handle),'fixture');index.add_packet(packets[0])
                sections={si:(base,data) for si,(base,data,_) in index.sections.items()}
                from types import SimpleNamespace
                base,data=sections[1]
                caller=SimpleNamespace(pcs=[SimpleNamespace(rva=o,isa='A32',encoding=data[o:o+4])
                                          for o in range(0,16,4)],entries=[])
                with self.assertRaisesRegex(InputError,'recover source callbacks'):
                    bind_callback_entries([caller],{},sections,executable_sections={1})
                bind_callback_entries([caller],{},sections,executable_sections={1},
                                      noncode_ranges=[(veneer,veneer+4)])

    def test_branch_decoding_sign_extension_and_alignment(self):
        self.assertEqual(a32_branch_target(bytes.fromhex('fcffffea'),32),24)
        self.assertIsNone(a32_branch_target(bytes.fromhex('fcffffea'),33))

    def test_census_delta_preserves_existing_cache_identities(self):
        from armport.io import write_jsonl
        from armport.sr_program import load_census_instances
        with tempfile.TemporaryDirectory() as tmp:
            old=Path(tmp)/'old.jsonl';new=Path(tmp)/'new.jsonl'
            key=dict(isa='A32',encoding='010080e2',it_cond=None)
            prior=dict(instance_key=key,form_id='historical-form',instance_id='historical-instance',pc_count=3)
            added=dict(instance_key=dict(key,encoding='fcffffea'),form_id='new-form',instance_id='new-instance')
            write_jsonl(old,[prior]);write_jsonl(new,[dict(prior,form_id='changed-form',pc_count=5),added])
            records=load_census_instances(old,new)
            self.assertEqual(records[('A32','010080e2',None)],prior)
            self.assertEqual(records[('A32','fcffffea',None)],added)


if __name__=='__main__': unittest.main()
