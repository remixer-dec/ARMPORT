from __future__ import annotations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json, write_jsonl
from armport.sr_qualify_int import build_integer_qualification_plan
from tools.sr_o2_source_extension import execute, freeze, restore, source_link_pc


class O2SourceExtensionTests(unittest.TestCase):
    def test_guest_to_source_coordinates_and_outside_window_rejection(self):
        self.assertEqual(source_link_pc('libfmodex.so',0x1405a3b8),0x5a3b8)
        self.assertEqual(source_link_pc('libMBExpMobile.so',0x10002000),0x2000)
        for library,pc in [('libfmodex.so',0x3000),('libfmodex.so',0x16000000),('unknown.so',0x14000000)]:
            with self.assertRaises(InputError): source_link_pc(library,pc)

    def inputs(self, root):
        def row(word, pc):
            return dict(library='libfmodex.so', instance_key=dict(isa='A32',
                encoding=word.to_bytes(4,'little').hex(),it_cond=None),
                form_key=dict(base_mnemonic='mov',condition_class='AL',s_bit=False),
                exemplar_pcs=[pc],pc_count=1,ownership_pc_counts=dict(owned_packet=1))
        old=row(0xe1a00001,0x2000);new=row(0xe1a00002,0x3000)
        write_jsonl(root/'old.jsonl',[old]);write_jsonl(root/'census.jsonl',[old,new])
        write_json(root/'config.json',dict(censuses=[str(root/'old.jsonl')],
            baseline_censuses=[str(root/'old.jsonl')],sources={'libfmodex.so':'source.so'},
            cache='armport-workspace/cache/sr-oracle-v2'))
        write_jsonl(root/'worklist.jsonl',[dict(library='libfmodex.so',isa='A32',
            encoding=new['instance_key']['encoding'],family='mov',guest_pc=0x14003000,
            pc_context=0,exact_pcs=3)])
        return new

    def test_frozen_extension_preserves_history_and_roundtrip_replay(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);new=self.inputs(root)
            with patch('tools.sr_o2_source_extension._GuestImage') as image:
                image.return_value.page.return_value=bytes.fromhex(new['instance_key']['encoding'])+bytes(4092)
                freeze(root/'config.json',root/'worklist.jsonl',root/'census.jsonl',root/'plan')
            before=build_integer_qualification_plan([root/'old.jsonl']).cases[0]
            preserved=restore(next(read_jsonl(root/'plan/preserved-cases.jsonl')))
            self.assertEqual(before,preserved)
            fresh=restore(next(read_jsonl(root/'plan/extension-cases.jsonl')))
            self.assertEqual((fresh.instance_id,fresh.vector_count,fresh.accepted_pc_count),(2,64,3))
            self.assertEqual(fresh.vector_seed,0xA500000000020002)
            self.assertEqual(fresh.oracle_instance().encoding,bytes.fromhex(new['instance_key']['encoding']))
            self.assertEqual(fresh.guest_pc,0x14003000)
            # Mutation rejects before any worker capability query or submission.
            rows=list(read_jsonl(root/'plan/extension-cases.jsonl'));rows[0]['vector_count']=65
            write_jsonl(root/'plan/extension-cases.jsonl',rows)
            with patch('tools.sr_o2_source_extension.RecordingClient') as client:
                with self.assertRaisesRegex(InputError,'frozen contract differs'):
                    execute(root/'plan','http://worker',root/'result')
                client.assert_not_called()

    def test_independent_source_mismatch_rejects_before_plan_publication(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);self.inputs(root)
            with patch('tools.sr_o2_source_extension._GuestImage') as image:
                image.return_value.page.return_value=bytes(4096)
                with self.assertRaisesRegex(InputError,'ELF bytes disagree'):
                    freeze(root/'config.json',root/'worklist.jsonl',root/'census.jsonl',root/'plan')
            self.assertFalse((root/'plan').exists())

    def test_existing_case_cannot_be_reassigned_to_extension(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);self.inputs(root)
            rows=list(read_jsonl(root/'worklist.jsonl'))
            rows[0]['encoding']='0100a0e1'
            write_jsonl(root/'worklist.jsonl',rows)
            with self.assertRaisesRegex(InputError,'existing replay contract'):
                freeze(root/'config.json',root/'worklist.jsonl',root/'census.jsonl',root/'plan')

    def test_shared_profile_pc_uses_the_declared_library_source_exemplar(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);new=self.inputs(root)
            rows=list(read_jsonl(root/'worklist.jsonl'));rows[0]['guest_pc']=0x10005000
            write_jsonl(root/'worklist.jsonl',rows)
            with patch('tools.sr_o2_source_extension._GuestImage') as image:
                image.return_value.page.return_value=bytes.fromhex(new['instance_key']['encoding'])+bytes(4092)
                freeze(root/'config.json',root/'worklist.jsonl',root/'census.jsonl',root/'plan')
            fresh=restore(next(read_jsonl(root/'plan/extension-cases.jsonl')))
            self.assertEqual(fresh.guest_pc,0x14003000)
