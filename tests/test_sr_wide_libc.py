"""Wide libc contracts against the retained independent Android UTF-8 provider."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

ADAPTED = ('mbrlen', 'mbsrtowcs', 'wcsrtombs', 'wcscpy')
PREDICATES = ('iswalnum', 'iswalpha', 'iswdigit', 'iswspace', 'iswupper', 'iswxdigit')


class SrWideLibcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-wide-libc-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, ADAPTED + PREDICATES)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_admission_and_wrong_signature_fail_closed(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(ADAPTED))
        for entry in self.entries:
            if entry['symbol'] in PREDICATES:
                self.assertEqual(entry['boundary_class'], 'HLE_DIRECT')
                self.assertEqual(entry['return_class'], 'int32')
                continue
            for field, value in (('prototype_header', 'wrong.h'), ('errno', 'unknown'),
                                 ('parameters', []), ('boundary_class', 'HLE_DIRECT')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    changed = copy.deepcopy(entry); changed[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [changed])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_bionic_state_strings_and_sentinels(self):
        output = Path(os.environ.get('ARMPORT_WIDE_TEST_OUTPUT', str(self.root/'native')))
        output.mkdir(parents=True, exist_ok=True)
        reference = Path('native/sr_marshal/tests/reference/bionic-wide').resolve()
        wrappers = []
        for name in ('wchar.cpp', 'mbrtoc32.cpp', 'c32rtomb.cpp', 'mbrlen.c'):
            wrapper = output/(name+'.cpp')
            wrapper.write_text('#include "'+str(reference/'provider.hpp')+'"\n#include "'+str(reference/name)+'"\n')
            wrappers.append(str(wrapper))
        provider = output/'bionic-wide.so'
        built = subprocess.run(['g++', '-shared', '-fPIC', '-O2', '-fno-builtin', '-Wl,-Bsymbolic',
            '-I'+str(reference), *wrappers, '-o', str(provider)], capture_output=True, text=True)
        (output/'provider-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode, 0, built.stderr[-2000:])
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/wide_libc_tests.c'), contract_provider=provider,
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        self.assertIn('WIDE_IMPORTS decision=PASS importers=2', (output/'contract-native.log').read_text())
        print(next(l for l in (output/'contract-native.log').read_text().splitlines() if l.startswith('WIDE_LIBC')))
