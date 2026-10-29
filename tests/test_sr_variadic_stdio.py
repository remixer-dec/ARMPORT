"""Variadic stdio family: strict contracts and actual native importer routes."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

ROOT = Path(__file__).resolve().parents[1]


class SrVariadicStdioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-variadic-stdio-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, ('vfprintf',))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.output = Path(os.environ.get('ARMPORT_VARIADIC_STDIO_TEST_OUTPUT', str(cls.root/'native')))

    def test_01_vfprintf_contract_admission_and_near_misses(self):
        entry, = self.entries
        self.assertEqual(entry['prototype_proof'], 'assignment')
        self.assertEqual(entry['errno'], 'guest_errno')
        self.assertEqual([p['class'] for p in entry['parameters']],
                         ['handle(FILE)', 'gptr(in,nul_terminated)', 'struct(va_list32)'])
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol='vfprintf', guest_address=0x10000)]}
        self.assertEqual(len(build_marshal_plan(self.ledger, thunks)['operations']), 1)
        for field, value in (('prototype_header', 'wrong.h'), ('prototype_proof', 'guest_assignment'),
                             ('errno', 'preserve'), ('parameters', []),
                             ('boundary_class', 'HLE_NATIVE'), ('return_class', 'int64_pair')):
            bad = copy.deepcopy(entry)
            bad[field] = value
            with self.subTest(field=field):
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])
        for i in range(3):
            bad = copy.deepcopy(entry)
            bad['parameters'][i]['class'] = 'int32'
            with self.subTest(parameter=i):
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_02_vfprintf_native_controls_and_importer_hooks(self):
        result = run_sr_marshal_linux_gate(self.output, contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/variadic_printf_tests.c', contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (self.output/'contract-native.log').read_text()
        self.assertIn('VARIADIC_PRINTF_IMPORTS decision=PASS importers=2 slots=2', log)
        print(next(line for line in log.splitlines() if line.startswith('VARIADIC_PRINTF decision=')))


class SrVariadicScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-variadic-scan-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, ('vfscanf', '__svfscanf'))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.output = Path(os.environ.get('ARMPORT_VARIADIC_SCANF_TEST_OUTPUT', str(cls.root/'native')))

    def test_01_scanner_admission_and_layout_near_misses(self):
        from armport.sr_marshal import validate_marshal_plan
        from armport.io import stable_digest
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(self.entries)]}
        plan = build_marshal_plan(self.ledger, thunks)
        self.assertEqual(len(plan['operations']), 2)
        self.assertEqual(next(x for x in plan['layout_families'] if x['name'] == 'va_list32'),
            dict(name='va_list32', source_size=4, target_size=32,
                 adapter='typed_variadic_arguments', comparison='logical_object'))
        bad = copy.deepcopy(plan)
        bad['layout_families'] = [x for x in bad['layout_families'] if x['name'] != 'va_list32']
        bad['marshal_plan_id'] = stable_digest({k:v for k,v in bad.items() if k != 'marshal_plan_id'})
        with self.assertRaisesRegex(InputError, 'SR_D4_PLAN'):
            validate_marshal_plan(bad, ledger=self.ledger, thunk_plan=thunks)
        bad = copy.deepcopy(plan)
        next(x for x in bad['layout_families'] if x['name'] == 'va_list32')['target_size'] = 64
        bad['marshal_plan_id'] = stable_digest({k:v for k,v in bad.items() if k != 'marshal_plan_id'})
        with self.assertRaisesRegex(InputError, 'SR_D4_PLAN: variadic layout differs'):
            validate_marshal_plan(bad, ledger=self.ledger, thunk_plan=thunks)
        for entry in self.entries:
            self.assertEqual([p['class'] for p in entry['parameters']],
                             ['handle(FILE)', 'gptr(in,nul_terminated)', 'struct(va_list32)'])
            self.assertEqual(entry['prototype_proof'],
                             'bionic_definition' if entry['symbol'] == '__svfscanf' else 'assignment')
            for field, value in (('prototype_header', 'wrong.h'), ('errno', 'preserve'),
                                 ('parameters', []), ('return_class', 'int64_pair')):
                bad = copy.deepcopy(entry)
                bad[field] = value
                with self.subTest(symbol=entry['symbol'], field=field):
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])
        code = _marshal_calls_c('scan-proof', self.entries)
        self.assertIn('.weak __svfscanf', code)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_02_native_partial_writes_aliases_hooks_and_private_locking(self):
        result = run_sr_marshal_linux_gate(self.output, contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/variadic_scanf_tests.c', contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (self.output/'contract-native.log').read_text()
        self.assertIn('VARIADIC_SCANF_IMPORTS decision=PASS importers=2 slots=4', log)
        print(next(line for line in log.splitlines() if line.startswith('VARIADIC_SCANF decision=')))
