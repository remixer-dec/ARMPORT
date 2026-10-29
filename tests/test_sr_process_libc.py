"""Process contracts, Bionic identifiers, isolated signals and importer hooks."""
import copy
import os
import platform
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('gethostname', 'getpid', 'isatty', 'sched_yield', 'sysconf', 'pause', '_exit')


class SrProcessLibcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-process-libc-')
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
                                 ('boundary_class', 'HLE_DIRECT'),
                                 ('errno', 'guest_errno' if entry['symbol']=='_exit' else 'preserve')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    bad = copy.deepcopy(entry); bad[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])
        for symbol, index, wrong in (('gethostname',0,'gptr(inout,nul_terminated)'),
                                      ('gethostname',1,'int64_pair'),('isatty',0,'handle(FILE)')):
            bad=copy.deepcopy(next(e for e in self.entries if e['symbol']==symbol))
            bad['parameters'][index]['class']=wrong
            with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])

    def test_sysconf_table_matches_independent_public_header(self):
        header=Path('native/sr_marshal/tests/reference/bionic-sysconf.h').read_text()
        expected={n:int(v,16) for n,v in re.findall(r'^#define\s+(_SC_\w+)\s+(0x[0-9a-f]+)',header,re.M)}
        actual={n:int(v,16) for n,v in re.findall(r'^X\((_SC_\w+), (0x[0-9a-f]+)\)',
            Path('native/sr_marshal/sr_marshal_sysconf.inc').read_text(),re.M)}
        self.assertEqual(len(expected),148);self.assertEqual(actual,expected)
        self.assertRegex(header,r'#define\s+_SC_UIO_MAXIOV\s+_SC_IOV_MAX')

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_process_and_importer_isolation(self):
        output=Path(os.environ.get('ARMPORT_PROCESS_TEST_OUTPUT',str(self.root/'native')))
        output.mkdir(parents=True,exist_ok=True)
        provider=output/'bionic-hostname.so'
        subprocess.run(['g++','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
            'native/sr_marshal/tests/reference/bionic_gethostname.cpp','-o',str(provider)],
            check=True,capture_output=True,text=True)
        result=run_sr_marshal_linux_gate(output,contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/process_libc_tests.c'),
            contract_provider=provider,contract_imports=True)
        self.assertEqual(result['decision'],'PASS')
        log=(output/'contract-native.log').read_text()
        self.assertIn('PROCESS_IMPORTS decision=PASS importers=2 slots=14',log)
        print(next(l for l in log.splitlines() if l.startswith('PROCESS_LIBC')))
