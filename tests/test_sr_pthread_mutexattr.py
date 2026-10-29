"""Mutex-attribute lifetime, Bionic guest effects and native hook ownership."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOL = 'pthread_mutexattr_destroy'


class SrPthreadMutexattrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-pthread-mutexattr-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, [SYMBOL])
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']

    def test_exact_admission_and_signature_near_misses(self):
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=SYMBOL, guest_address=0x10000)]}
        plan = build_marshal_plan(self.ledger, thunks)
        self.assertEqual([e['symbol'] for e in plan['operations']], [SYMBOL])
        entry, = self.entries
        self.assertEqual([p['class'] for p in entry['parameters']], ['struct(pthread32)'])
        for field, value in (('prototype_header', 'wrong.h'),
                             ('prototype_proof', 'guest_assignment'),
                             ('parameters', []), ('boundary_class', 'HLE_DIRECT'),
                             ('errno', 'guest_errno'), ('return_class', 'int64_pair'),
                             ('prototype', 'int '+SYMBOL+'(void *);')):
            with self.subTest(field=field):
                bad = copy.deepcopy(entry); bad[field] = value
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])
        for kind in ('gptr(inout,prototype_object)', 'int32', 'handle(pthread_mutexattr_t)'):
            bad = copy.deepcopy(entry); bad['parameters'][0]['class'] = kind
            with self.subTest(parameter=kind):
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_lifetime_permissions_reentry_concurrency_and_importers(self):
        output = Path(os.environ.get('ARMPORT_MUTEXATTR_TEST_OUTPUT', str(self.root/'native')))
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/pthread_mutexattr_tests.c'),
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('MUTEXATTR_IMPORTS decision=PASS importers=2 slots=2', log)
        print(next(line for line in log.splitlines() if line.startswith('MUTEXATTR_LIBC')))
