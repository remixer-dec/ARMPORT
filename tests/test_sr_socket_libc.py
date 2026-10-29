"""Exact socket contracts, independent datagrams and live native importer hooks."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('recvfrom', 'sendto')


class SrSocketLibcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-socket-libc-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_exact_admission_and_near_misses(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(SYMBOLS))
        for entry in self.entries:
            for field, value in (('prototype_header', 'wrong.h'),
                                 ('prototype_proof', 'bionic_definition'),
                                 ('parameters', [{'class': 'int64_pair'}]),
                                 ('boundary_class', 'HLE_DIRECT'), ('errno', 'preserve'),
                                 ('return_class', 'int64_pair')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    bad = copy.deepcopy(entry); bad[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])
            for index in (1, 4, 5):
                bad = copy.deepcopy(entry)
                bad['parameters'][index]['class'] = 'gptr(inout,prototype_object)'
                with self.subTest(symbol=entry['symbol'], parameter=index):
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_datagrams_and_importer_isolation(self):
        output = Path(os.environ.get('ARMPORT_SOCKET_TEST_OUTPUT', str(self.root/'native')))
        output.mkdir(parents=True, exist_ok=True)
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/socket_libc_tests.c'),
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('SOCKET_IMPORTS decision=PASS importers=2 slots=4', log)
        print(next(l for l in log.splitlines() if l.startswith('SOCKET_LIBC')))
