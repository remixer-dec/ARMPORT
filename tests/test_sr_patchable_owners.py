from pathlib import Path
import unittest
from armport.errors import InputError
from armport.sr_contract import get_sr_contract
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver

class PatchableOwnerTests(unittest.TestCase):
    def emitter(self, spans):
        library=EmitLibrary('game',Path('source'),Path('packets'),Path('census'),0x10000000,
                            patchable_spans=spans)
        function=_Function(0,'function','f',0x1000,'arm',
                           [_Pc(0x1000,'A32',4,bytes.fromhex('0000a0e1'),None,'owned_packet')],
                           [(0x1000,'arm','primary')])
        resolver=_Resolver(library,[function],{},{});resolver.build()
        marker=object()
        emitter=FunctionEmitter(resolver,function,{},product_registry(),get_sr_contract(),
                                 engine_lowering_version='region-v2',guest_facts={'image_words':marker})
        return emitter,marker

    def test_only_owners_overlapping_predeclared_spans_lose_image_folding(self):
        for spans,disabled in [(((0x1000,4),),True),(((0x1004,4),),False),((),False)]:
            with self.subTest(spans=spans):
                emitter,marker=self.emitter(spans)
                self.assertIs(emitter.facts.image_words,None if disabled else marker)

    def test_malformed_source_ranges_reject(self):
        for span in [(0x1001,4),(0x1000,0),(0x1000,3),(-4,4),(2**32-4,8)]:
            with self.subTest(span=span),self.assertRaises(InputError):self.emitter((span,))


class DeltaSummaryRebindTests(unittest.TestCase):
    def test_reemitted_owner_without_lowering_updates_row_derived_counts(self):
        from tools.sr_source_delta_emit import rebind_row_summary
        lowered=lambda rva,function:dict(rva=rva,function=function,engine_lowering=dict(version='region-v2',rules=['cached-guest-values']))
        # Baseline: two owners lowered; the re-emitted patchable owner 'b' lost its lowering.
        summary=dict(engine_lowering=dict(version='region-v2',changed_pc_copies=3,unique_changed_pcs=3,functions=2,
                                          rules={'cached-guest-values':3},counts={'saved':7}),
                     vfp_alignment=dict(changed_pc_copies=2),
                     fp_status_batching=dict(version='v1',deferred_commits=1,guarded_runs=1,functions=1))
        rows=[lowered(0x10,'a'),lowered(0x14,'a'),dict(rva=0x20,function='b',vfp_alignment='host'),dict(rva=0x24,function='b')]
        result=rebind_row_summary(summary,rows)['engine_lowering']
        self.assertEqual((result['changed_pc_copies'],result['unique_changed_pcs'],result['functions']),(2,2,1))
        self.assertEqual(result['rules'],{'cached-guest-values':2})
        self.assertEqual((result['counts'],result['counts_scope']),({'saved':7},'baseline-emission'))
        self.assertEqual(summary['vfp_alignment']['changed_pc_copies'],1)
        self.assertEqual(summary['fp_status_batching']['deferred_commits'],0)
        self.assertEqual(summary['fp_status_batching']['functions'],0)

    def test_summary_without_optional_sections_is_unchanged(self):
        from tools.sr_source_delta_emit import rebind_row_summary
        self.assertEqual(rebind_row_summary(dict(decision='PASS'),[dict(rva=0,function='a')]),dict(decision='PASS'))
