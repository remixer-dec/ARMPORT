"""Bionic assertion ABI, bounded input snapshots, importer hooks and termination."""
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

ROOT=Path(__file__).resolve().parents[1]
SYMBOL='__assert'


class SrAssertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='sr-assert-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)
        cls.ledger=import_ledger(cls.root,[SYMBOL])
        cls.entries=[e for e in cls.ledger['entries'] if e['kind']=='import']
        cls.output=Path(os.environ.get('ARMPORT_ASSERT_TEST_OUTPUT',str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)

    def test_exact_admission_and_signature_near_misses(self):
        thunks={'thunk_plan_id':'independent','trampolines':[
            dict(image='libindependent.so',symbol=SYMBOL,guest_address=0x10000)]}
        plan=build_marshal_plan(self.ledger,thunks)
        self.assertEqual([e['symbol'] for e in plan['operations']],[SYMBOL])
        entry,=self.entries
        self.assertEqual(entry['return_class'],'void')
        self.assertEqual([p['class'] for p in entry['parameters']],
                         ['gptr(in,nul_terminated)','int32','gptr(in,nul_terminated)'])
        for field,value in (('prototype_header','wrong.h'),('prototype_proof','bionic_definition'),
                            ('parameters',[]),('boundary_class','HLE_DIRECT'),('errno','guest_errno'),
                            ('return_class','int32'),('prototype','void __assert(const char *, const char *, int);')):
            bad=copy.deepcopy(entry);bad[field]=value
            with self.subTest(field=field):
                with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])
        for index,kind in ((0,'int32'),(1,'int64_pair'),(2,'gptr(out,nul_terminated)')):
            bad=copy.deepcopy(entry);bad['parameters'][index]['class']=kind
            with self.subTest(parameter=index):
                with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_native_assert_diagnostics_termination_validation_and_importer_hooks(self):
        reference=ROOT/'native/sr_marshal/tests/reference/bionic-assert'
        obj=self.output/'source-fatal.o';provider=self.output/'bionic-assert.so'
        self._build('source-fatal',['gcc','-O2','-fPIC','-Wall','-Wextra','-Werror','-c',
                    str(reference/'fatal.c'),'-o',str(obj)])
        self._build('source-provider',['g++','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                    '-I',str(reference/'include'),str(reference/'assert.cpp'),str(obj),'-o',str(provider)])
        result=run_sr_marshal_linux_gate(self.output,contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/assert_tests.c',
            contract_provider=provider,contract_imports=True)
        self.assertEqual(result['decision'],'PASS')
        log=(self.output/'contract-native.log').read_text()
        self.assertIn('ASSERT_IMPORTS decision=PASS importers=2 slots=2',log)
        print(next(line for line in log.splitlines() if line.startswith('ASSERT_LIBC')))

    def _build(self,label,command):
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (self.output/(label+'.log')).write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
