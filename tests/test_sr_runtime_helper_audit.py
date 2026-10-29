import unittest
from pathlib import Path

from armport.sr_function import EmitLibrary, _Function, _Pc, _Resolver
from tools.sr_runtime_helper_audit import helper_continuation_paths


class RuntimeHelperAuditTests(unittest.TestCase):
    def audit(self, words, targets, returns):
        pcs=[_Pc(0x1000+4*i,'A32',4,word.to_bytes(4,'little'),None,'owned_packet')
             for i,word in enumerate(words)]
        owner=_Function(0,'fixture:owner','owner',0x1000,'arm',pcs,
                        [(0x1000,'arm','primary_function_entry')],returns=returns)
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),0x10000000),
                           [owner],{},{});resolver.build()
        return helper_continuation_paths(resolver,owner,targets)

    def test_sibling_shared_exit_does_not_imply_helper_reaches_it(self):
        result=self.audit([0xea0003fe,0xe12fff1e,0xe12fff1e],[0x1008],{0x1004,0x1008})
        self.assertEqual(result,dict(shared_exits=[],unknown_exits=[],visited_pcs=1))

    def test_conditional_helper_return_also_checks_shared_exit(self):
        result=self.audit([0xe3500000,0x012fff1e,0xea0003fc],[0x1000],{0x1004})
        self.assertEqual(result['shared_exits'],[0x1008])
        self.assertFalse(result['unknown_exits'])

    def test_unknown_indirect_and_missing_fallthrough_remain_unproved(self):
        for word in (0xe12fff13,0xe1a00000):
            with self.subTest(word=word):
                result=self.audit([word],[0x1000],set())
                self.assertTrue(result['unknown_exits'])

    def test_call_path_continues_to_return_without_treating_callee_as_tail(self):
        result=self.audit([0xeb0003fe,0xe12fff1e],[0x1000],{0x1004})
        self.assertEqual(result,dict(shared_exits=[],unknown_exits=[],visited_pcs=2))
