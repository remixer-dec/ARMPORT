"""Legacy Bionic word operations: strict admission and independent source behavior."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_atomic_abi import LEGACY_ATOMICS
from armport.sr_boundary import PROTOTYPES, Prototype, generate_prototype_proof
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger


class SrLegacyAtomicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='sr-legacy-atomics-')
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.ledger = import_ledger(cls.root, sorted(LEGACY_ATOMICS))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i,e in enumerate(cls.entries)]}

    def test_complete_category_uses_checked_local_runtime_routes(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({r['symbol'] for r in plan['operations']}, set(LEGACY_ATOMICS))
        self.assertEqual({r['route'] for r in plan['operations']}, {'guest_atomic_word'})
        source = _marshal_calls_c('independent', self.entries)
        proof = generate_prototype_proof(self.ledger)
        self.assertIn('#include <sys/atomics.h>', proof)
        self.assertNotIn(':got:', source)
        self.assertNotIn('sr_rt_marshal_dispatch_import(', source)
        for e in self.entries:
            self.assertEqual(e['boundary_class'], 'HLE_MARSHAL')
            self.assertEqual(e['errno'], 'preserve')
            self.assertEqual(e['prototype_proof'], 'guest_assignment')
            self.assertIn('sr_rt_marshal_dispatch(f, '+LEGACY_ATOMICS[e['symbol']][0]+');', source)
            self.assertIn('= &'+e['symbol']+';', proof)
        self.assertIn('#if defined(__arm__)\n#include <sys/atomics.h>', proof)

    def test_subsets_generalize_and_signature_near_misses_reject(self):
        for e in self.entries:
            single = copy.deepcopy(self.ledger)
            single['entries'] = [e]
            plan = build_marshal_plan(single, self.thunks)
            self.assertEqual([r['symbol'] for r in plan['operations']], [e['symbol']])
            for field,value in (('prototype_header','stdatomic.h'), ('prototype','int unknown(void)'),
                                ('prototype_proof','assignment'),
                                ('return_class','int64_pair'), ('boundary_class','HLE_DIRECT'),
                                ('errno','guest_errno'), ('parameters',[{'class':'int32'}]*3)):
                with self.subTest(symbol=e['symbol'],field=field):
                    bad = {**e,field:value}
                    with self.assertRaisesRegex(InputError,'SR_D4_ATOMIC'):
                        _marshal_calls_c('near-miss',[bad])
                    single['entries']=[bad]
                    with self.assertRaisesRegex(InputError,'SR_D4_ATOMIC'):
                        build_marshal_plan(single,self.thunks)
            p=PROTOTYPES[e['symbol']]
            with patch.dict(PROTOTYPES,{e['symbol']:Prototype(p.header,'long long',p.parameters)}):
                with self.assertRaisesRegex(InputError,'SR_D4_ATOMIC'):
                    _marshal_calls_c('near-miss',[e])

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_native_source_equivalence_concurrency_permissions_and_guest_pcs(self):
        output=Path(os.environ.get('ARMPORT_ATOMIC_TEST_OUTPUT',str(self.root/'native')))
        report=run_sr_marshal_linux_gate(output,atomic_entries=self.entries)
        self.assertEqual(report['decision'],'PASS')
        self.assertIn('legacy_atomic_word_bridge',report['families'])
        native=(output/'atomic-native.log').read_text()
        self.assertIn('LEGACY_ATOMICS decision=PASS',native)
        self.assertIn('contended_updates=32768',native)
        print(next(line for line in native.splitlines() if line.startswith('LEGACY_ATOMICS')))
