"""Common native libc admission and independent guest/native ABI fixtures."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_libc_abi import NATIVE_LIBC_CONTRACTS
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

INTEGER_CONTRACTS = ('strtoimax', 'strtoumax', 'lrand48', 'srand48')


class SrLibcContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-libc-contracts-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, sorted(NATIVE_LIBC_CONTRACTS))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_admission_subsets_and_signature_near_misses(self):
        for entry in self.entries:
            one = copy.deepcopy(self.ledger)
            one['entries'] = [entry]
            plan = build_marshal_plan(one, self.thunks)
            self.assertEqual([r['symbol'] for r in plan['operations']], [entry['symbol']])
            source = _marshal_calls_c('independent', [entry])
            self.assertIn('sr_rt_marshal_dispatch_import', source)
            for field, bad in (('prototype', 'void unknown(void)'), ('prototype_header', 'wrong.h'),
                               ('prototype_proof', 'guest_only'), ('return_class', 'guest_abi'),
                               ('boundary_class', 'HLE_DIRECT'), ('errno', 'unknown'),
                               ('parameters', [{'class': 'unsupported'}])):
                with self.subTest(symbol=entry['symbol'], field=field):
                    changed = {**entry, field: bad}
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('near-miss', [changed])
                    one['entries'] = [changed]
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        build_marshal_plan(one, self.thunks)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_integer_parse_and_random_state_against_native_and_arithmetic_reference(self):
        output = Path(os.environ.get('ARMPORT_LIBC_TEST_OUTPUT', str(self.root/'native')))
        entries = [e for e in self.entries if e['symbol'] in INTEGER_CONTRACTS]
        result = run_sr_marshal_linux_gate(output, contract_entries=entries,
            contract_fixture=Path('native/sr_marshal/tests/integer_libc_tests.c'))
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('INTEGER_LIBC decision=PASS', log)
        print(next(l for l in log.splitlines() if l.startswith('INTEGER_LIBC')))
