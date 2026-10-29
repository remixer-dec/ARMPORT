"""NetBSD stdio aliases, independent source controls and guest buffer ownership."""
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
SYMBOLS=('_fgetwln','_fparseln','_fileno')
class SrStdioOwnedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='sr-stdio-owned-');cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name);cls.ledger=import_ledger(cls.root,SYMBOLS)
        cls.entries=[e for e in cls.ledger['entries'] if e['kind']=='import']
        cls.output=Path(os.environ.get('ARMPORT_STDIO_OWNED_TEST_OUTPUT',str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)
    def test_01_source_alias_admission_and_transport_near_misses(self):
        thunks={'thunk_plan_id':'independent','trampolines':[
            dict(image='libindependent.so',symbol=s,guest_address=0x10000+i*16) for i,s in enumerate(SYMBOLS)]}
        self.assertEqual({e['symbol'] for e in build_marshal_plan(self.ledger,thunks)['operations']},set(SYMBOLS))
        expected={'_fgetwln':['handle(FILE)','gptr(out,size32)'],
                  '_fileno':['handle(FILE)'],
                  '_fparseln':['handle(FILE)','gptr(out,size32_optional)','gptr(inout,size32_optional)','gptr(in,delimiter3_optional)','int32']}
        for entry in self.entries:
            self.assertEqual(entry['prototype_proof'],'netbsd_definition')
            self.assertEqual([p['class'] for p in entry['parameters']],expected[entry['symbol']])
            for field,value in (('prototype_header','wrong.h'),('prototype_proof','assignment'),('errno','preserve'),
                                ('parameters',[]),('boundary_class','HLE_DIRECT'),('return_class','int64_pair')):
                bad=copy.deepcopy(entry);bad[field]=value
                with self.subTest(symbol=entry['symbol'],field=field):
                    with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])
            for i in range(len(entry['parameters'])):
                bad=copy.deepcopy(entry);bad['parameters'][i]['class']='guest_abi'
                with self.subTest(symbol=entry['symbol'],parameter=i):
                    with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])
        code=_marshal_calls_c('independent',self.entries)
        for s in SYMBOLS:self.assertIn('.weak '+s,code)
    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_02_native_source_equivalence_ownership_and_importer_hooks(self):
        reference=ROOT/'native/sr_marshal/tests/reference/netbsd-stdio'
        provider=self.output/'netbsd-stdio.so'
        objects=[]
        for name in ('fgetwln.c','fileno.c','fparseln.c','provider.c'):
            obj=self.output/(name+'.o');objects.append(str(obj))
            command=['gcc','-fPIC','-std=c11','-D_GNU_SOURCE','-O2','-Wall','-Wextra','-Werror',
                '-I',str(reference/'include'),'-c',str(reference/name),'-o',str(obj)]
            if name!='provider.c':command.insert(1,'-Drealloc=sr_ref_realloc')
            self._build('source-'+name,command)
        self._build('source-provider',['gcc','-shared',*objects,'-o',str(provider)])
        result=run_sr_marshal_linux_gate(self.output,contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/stdio_owned_tests.c',contract_provider=provider,contract_imports=True)
        self.assertEqual(result['decision'],'PASS')
        log=(self.output/'contract-native.log').read_text()
        self.assertIn('STDIO_OWNED_IMPORTS decision=PASS importers=2 slots=6',log)
        print(next(line for line in log.splitlines() if line.startswith('STDIO_OWNED decision=')))

    def _build(self,label,command):
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (self.output/(label+'.log')).write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
