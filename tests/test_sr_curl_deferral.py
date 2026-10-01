import unittest
import ctypes
import platform
from pathlib import Path
import subprocess
import tempfile
from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_curl_deferral import defer_curl_candidates, is_curl_owner, stub_lines, STUB_RETURNS, private_curl_helpers
from armport.sr_verify_fn import SrFunctionCandidate, pilot_promotion_report, validate_function_plan


class CurlDeferralTests(unittest.TestCase):
    def packet(self, name, targets=(), *, exported=False, seeds=('arm_exidx','direct_call')):
        return dict(symbol=name, function_id='lib:scope:'+name, exported=exported,
                    instructions=[dict(operands=[dict(type='target',label=t)]) for t in targets],
                    extraction_evidence=dict(coverage=dict(complete=True),
                        decoder_contract=dict(code_evidence=dict(seed_sources=list(seeds)))))

    def test_private_curl_graph_handles_recursive_components_and_preserves_game_callers(self):
        rows=[self.packet('curl_multi_socket',('hidden_a',)),
              self.packet('curlx_tvnow',('hidden_shared',)),
              self.packet('Game_tick',('curl_multi_socket','hidden_shared'),exported=True),
              self.packet('hidden_a',('hidden_b',)),self.packet('hidden_b',('hidden_a',)),
              self.packet('hidden_shared')]
        expected=frozenset({('lib.so','lib:scope:hidden_a'),('lib.so','lib:scope:hidden_b')})
        self.assertEqual(private_curl_helpers({'lib.so':rows}),expected)
        self.assertEqual(private_curl_helpers({'lib.so':list(reversed(rows))}),expected)
        helpers=private_curl_helpers({'lib.so':rows})
        candidates=tuple(self.candidate(name,(index*4,)) for index,name in enumerate(
            ('curl_multi_socket','curlx_tvnow','Game_tick','hidden_a','hidden_b','hidden_shared'),1))
        eligible, deferred, policy=defer_curl_candidates(candidates,private_helpers=helpers)
        self.assertEqual({c.function_id.split(':')[-1] for c in eligible},{'Game_tick','hidden_shared'})
        self.assertEqual(policy['deferred_private_functions'],2)
        plan=[dict(library=c.library,function_id=c.function_id,entry=c.entry,
                   exact_pcs=1,mapped_pc_copies=1) for c in eligible]
        promotion=pilot_promotion_report(eligible,eligible);promotion['cohort_policy']=policy
        summary=dict(decision='READY',scope='all_non_curl',cohort=dict(functions=2),pilot=promotion,
                     artifact_identity=stable_digest(dict(pilot=plan,cohort=promotion)))
        index={(c.library,c.function_id):c for c in candidates}
        self.assertEqual(validate_function_plan(plan,summary,index,scope='all_non_curl',packet_records={'lib.so':rows}),eligible)
        with self.assertRaisesRegex(InputError,'packet proof required'):
            validate_function_plan(plan,summary,index,scope='all_non_curl')
        changed=[*rows,self.packet('Other_game',('hidden_a',),exported=True)]
        with self.assertRaisesRegex(InputError,'ownership proof differs'):
            validate_function_plan(plan,summary,index,scope='all_non_curl',packet_records={'lib.so':changed})

    def test_private_curl_near_misses_address_taken_exported_and_missing_facts_stay_admitted(self):
        rows=[self.packet('curl_easy_perform',('hidden_address','hidden_export','hidden_missing','hidden_private')),
              self.packet('hidden_address',seeds=('arm_exidx','relocated_code_pointer:.data')),
              self.packet('hidden_export',exported=True),self.packet('hidden_missing',seeds=()),
              self.packet('hidden_private')]
        self.assertEqual(private_curl_helpers({'lib.so':rows}),
                         frozenset({('lib.so','lib:scope:hidden_private')}))
        with self.assertRaisesRegex(InputError,'ambiguous'):
            private_curl_helpers({'lib.so':[rows[0],rows[0]]})

    def candidate(self,name,pcs):
        return SrFunctionCandidate(library='lib.so',function_id='lib:scope:'+name,
            entry=pcs[0],exact_pcs=len(pcs),basic_blocks=1,code_size=8,exact_pc_values=pcs)

    def test_policy_is_static_and_preserves_original_and_shared_pc_accounting(self):
        rows=(self.candidate('curl_easy_perform',(4,8)),self.candidate('Curl_setopt',(12,)),
              self.candidate('Game_tick',(8,16)))
        eligible,deferred,policy=defer_curl_candidates(rows)
        self.assertEqual(len(eligible),1); self.assertEqual(len(deferred),2)
        self.assertEqual(policy['original_exact_pcs'],4)
        self.assertEqual(policy['eligible_exact_pcs'],2)
        self.assertEqual(policy['deferred_exact_pcs'],3)
        self.assertEqual(policy['shared_exact_pcs'],1)
        self.assertFalse(policy['original_equivalence'])

    def test_unproved_hidden_helpers_and_near_miss_names_are_not_guessed(self):
        for name in ('Curl_setopt','curl_easy_perform'): self.assertTrue(is_curl_owner('lib:id:'+name))
        for name in ('Game_curl_update','Curling','hidden_helper','curlish'):
            self.assertFalse(is_curl_owner('lib:id:'+name))
        with self.assertRaises(InputError): defer_curl_candidates((self.candidate('curl_easy_init',(4,)),))

    def test_stubs_disable_networking_without_fabricated_success_or_memory_writes(self):
        for api in STUB_RETURNS:
            lines=stub_lines('sr_f_10001000',api)
            self.assertEqual(lines[-2],'ret')
            self.assertFalse(any('[x28' in s or s.startswith('bl ') for s in lines))
        self.assertEqual(STUB_RETURNS['curl_easy_init'],0)
        self.assertEqual(STUB_RETURNS['curl_easy_perform'],2)
        self.assertEqual(STUB_RETURNS['curl_multi_perform'],1)
        self.assertIsNone(STUB_RETURNS['curl_easy_cleanup'])
        for utility in ('curl_mprintf','curl_free','curl_strequal','Curl_setopt'):
            with self.assertRaises(InputError): stub_lines('sr_f_10001000',utility)

    def test_deferred_plan_cannot_claim_full_s_tier_or_execute_curl(self):
        game=self.candidate('Game_tick',(16,20)); curl=self.candidate('curl_easy_perform',(4,8))
        eligible,_,policy=defer_curl_candidates((game,curl))
        plan=[dict(library=game.library,function_id=game.function_id,entry=game.entry,
                   exact_pcs=2,mapped_pc_copies=2)]
        promotion=pilot_promotion_report(eligible,eligible); promotion['cohort_policy']=policy
        summary=dict(decision='READY',scope='all_non_curl',cohort=dict(functions=1),pilot=promotion,
                     artifact_identity=stable_digest(dict(pilot=plan,cohort=promotion)))
        index={(c.library,c.function_id):c for c in (game,curl)}
        self.assertEqual(validate_function_plan(plan,summary,index,scope='all_non_curl'),eligible)
        with self.assertRaises(InputError): validate_function_plan(plan,summary,index,scope='all_s_tier')
        bad=[dict(plan[0],function_id=curl.function_id,entry=curl.entry)]
        with self.assertRaisesRegex(InputError,'curl deferral'):
            validate_function_plan(bad,summary,index,scope='all_non_curl')
        promotion['cohort_policy']=dict(policy,deferred_exact_pcs=-1)
        with self.assertRaisesRegex(InputError,'counts invalid'):
            validate_function_plan(plan,summary,index,scope='all_non_curl')

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 required')
    def test_native_stub_contracts_preserve_initialized_guest_lanes(self):
        # These are deliberate offline contracts, not ARM32 equivalence tests.
        from armport.sr_target_fn import build_native_function_target, NativeFunctionTargetRunner
        from tools.sr_function_worker_canary import canaries
        with tempfile.TemporaryDirectory(prefix='sr-curl-stubs-') as directory:
            root=Path(directory); source=root/'stubs.S'
            apis=tuple(STUB_RETURNS)
            source.write_text('.arch armv8-a\n.text\n'+ '\n'.join(
                '\n'.join(stub_lines('sr_f_%08x'%(0x10001000+i*4),api)) for i,api in enumerate(apis)))
            runner=NativeFunctionTargetRunner(build_native_function_target(root/'runner.so',extra_sources=(source,)))
            raw=canaries()[0][1]
            for i,api in enumerate(apis):
                result=runner.execute(raw,function_entry=runner.symbol_address('sr_f_%08x'%(0x10001000+i*4)),intercepts=())
                self.assertEqual(result.status,0)
                for v in result.results:
                    self.assertEqual(tuple(e.kind for e in v.events),('return',))
                    if STUB_RETURNS[api] is not None: self.assertEqual(v.final.core[0],STUB_RETURNS[api])
