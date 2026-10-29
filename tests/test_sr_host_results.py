"""Direct libc results in native heap/static/TLS storage get guest copies."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _is_d4_entry, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('strdup', 'realpath', 'getenv', 'setlocale', 'inet_ntoa', 'basename')
ARGUMENT_RESULTS = ('memcpy', 'strchr', 'strstr')


class SrHostResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-host-result-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS + ARGUMENT_RESULTS + ('strerror',))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_native_storage_results_are_overlaid_and_argument_results_stay_direct(self):
        plan = build_marshal_plan(self.ledger, self.thunks, error_strings=True, host_results=True)
        self.assertEqual(plan['host_results'], 'guest_copy_v1')
        operations = {e['symbol']: e for e in plan['operations']}
        self.assertEqual(set(operations), set(SYMBOLS) | {'strerror'})
        for symbol in SYMBOLS:
            self.assertEqual(operations[symbol]['ledger_boundary_class'], 'HLE_DIRECT')
            self.assertEqual(operations[symbol]['route'], 'guest_copy_result')

    def test_unclassified_native_pointer_result_fails_closed(self):
        # Without the strerror staging contract its static text would escape.
        with self.assertRaisesRegex(InputError, 'SR_D4_HOST_RESULT: strerror'):
            build_marshal_plan(self.ledger, self.thunks, host_results=True)
        # Plans without the contract keep their accepted identity and cohort.
        legacy = build_marshal_plan(self.ledger, self.thunks, error_strings=True)
        self.assertNotIn('host_results', legacy)
        self.assertEqual({e['symbol'] for e in legacy['operations']}, {'strerror'})

    def test_signature_near_misses_fail_closed(self):
        for entry in self.entries:
            if entry['symbol'] not in SYMBOLS:
                continue
            for field, value in (('parameters', []), ('return_class', 'int32')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    changed = copy.deepcopy(entry); changed[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_HOST_RESULT'):
                        _is_d4_entry(changed, host_results=True)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_guest_copies(self):
        output = Path(os.environ.get('ARMPORT_HOST_RESULT_TEST_OUTPUT', str(self.root/'native')))
        entries = [e for e in self.entries if e['symbol'] in SYMBOLS]
        result = run_sr_marshal_linux_gate(output, contract_entries=entries,
            contract_fixture=Path('native/sr_marshal/tests/host_result_tests.c'))
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        line = next(l for l in log.splitlines() if l.startswith('HOST_RESULT_LIBC'))
        self.assertIn('decision=PASS', line)
        print(line)


if __name__ == '__main__':
    unittest.main()
