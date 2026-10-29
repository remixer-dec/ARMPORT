"""Compiler-owned buffers and native callback words used by the repair audit."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from sr_mod_patch_record_sources import extract_record_buffers
from sr_mod_patch_source_audit import materialize_callback_words
from sr_mod_readiness_inventory import inventory
from armport.sr_mod_object import ModObjectError
from tests.test_sr_mod_patch_declarations import typed, integer, array


def record_graph(name, offsets):
    names = ('where', 'before', 'after', 'length')
    fields = [dict(kind='FieldDecl',name=value,id='field-'+value) for value in names]
    record = dict(kind='CXXRecordDecl',name=name,completeDefinition=True,inner=fields)
    values = [typed('InitListExpr',name,inner=[integer(offset),
        array([integer(0,'unsigned char')]*8,'unsigned char [8]'),
        array([integer(7,'unsigned char')]*8,'unsigned char [8]'),integer(8)]) for offset in offsets]
    declaration = typed('VarDecl','const example::'+name+' ['+str(len(values))+']',
        name='different_storage',id='storage',constexpr=True,
        inner=[typed('InitListExpr',name+' ['+str(len(values))+']',inner=values)])
    root = dict(kind='NamespaceDecl',inner=[record,declaration])
    contract = dict(record=name,offset='where',expected='before',replacement='after',size='length')
    return root, contract, values


class SourcePatchAuditTests(unittest.TestCase):
    def test_inventory_resolves_literal_constant_ids_and_rejects_unknown_or_dynamic_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/'src/app/src/main/kotlin/com/taleworlds/mbwarband/mods/BuiltInMods.kt'
            metadata.parent.mkdir(parents=True)
            for identifier in ('"builtin.direct"','MOD_ID'):
                metadata.write_text('const val MOD_ID="builtin.direct"\nbuiltIn(id='+identifier+', hooks=listOf(functionHook("entry",0x20)))')
                result = inventory(root,dict(map=[dict(arm32_offset=32)]))
                self.assertEqual(result['mods'][0]['id'],'builtin.direct')
                self.assertEqual(result['counts']['mapped_function_hooks'],1)
            for identifier in ('UNKNOWN_ID','resolveId()','"builtin.$dynamic"'):
                metadata.write_text('builtIn(id='+identifier+', hooks=listOf())')
                with self.subTest(identifier=identifier),self.assertRaises(ValueError):
                    inventory(root,dict(map=[]))

    def test_different_record_names_and_extents_keep_complete_original_buffers(self):
        for name, offsets in [('AtomicEdits',[32,96]),('OtherEdits',[128,512,2048])]:
            root, contract, _ = record_graph(name, offsets)
            rows = extract_record_buffers(root, contract)
            self.assertEqual([row['rva'] for row in rows],offsets)
            self.assertTrue(all(row['expected']=='00'*8 and row['replacement']==[7]*8 for row in rows))

    def test_missing_fields_dynamic_storage_truncated_and_ambiguous_buffers_reject(self):
        root, contract, values = record_graph('Edits',[32,96])
        broken = copy.deepcopy(root)
        broken['inner'][0]['inner'].pop()
        with self.assertRaisesRegex(ModObjectError,'COMPLETE_SOURCE_PATCH_RECORD_FIELDS'):
            extract_record_buffers(broken,contract)
        broken = copy.deepcopy(root)
        broken['inner'][1]['constexpr']=False
        with self.assertRaisesRegex(ModObjectError,'CONSTEXPR_SOURCE_PATCH_ARRAY'):
            extract_record_buffers(broken,contract)
        values[0]['inner'][-1]=integer(9)
        with self.assertRaisesRegex(ModObjectError,'COMPLETE_BOUNDED_SOURCE_PATCH_RECORD_BUFFERS'):
            extract_record_buffers(root,contract)
        root, contract, values = record_graph('Edits',[32,32])
        values[1]['inner'][2]['inner'][0]=integer(8,'unsigned char')
        with self.assertRaisesRegex(ModObjectError,'AMBIGUOUS_SOURCE_PATCH_RECORD'):
            extract_record_buffers(root,contract)

    def test_typed_callback_words_reject_partial_mixed_or_untyped_references(self):
        values=[dict(callback='different_callback',prototype='void (void *)',byte=i) for i in range(4)]
        result, count = materialize_callback_words([1,2,3,4]+values,0xF0000000)
        self.assertEqual((result,count),(bytes([1,2,3,4,0,0,0,240]),1))
        for bad in (values[:3],[0,*values[1:]],
                    [dict(value,byte=0) for value in values],
                    [dict(value,prototype='') for value in values]):
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,'COMPLETE_TYPED_CALLBACK_WORD'):
                materialize_callback_words(bad,0xF0000000)
