"""ILP32 zlib graphs and owned native streams against independent zlib source."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_libc_abi import ZLIB_CONTRACTS, ZLIB_GZIP, ZLIB_STREAMS
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate, validate_marshal_plan
from tests.sr_boundary_fixtures import import_ledger

ROOT=Path(__file__).resolve().parents[1]

class SrZlibTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='sr-zlib-');cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)
        cls.output=Path(os.environ.get('ARMPORT_ZLIB_TEST_OUTPUT',str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)
        cls.ledger=import_ledger(cls.root,sorted(ZLIB_CONTRACTS))
        cls.entries=[e for e in cls.ledger['entries'] if e['kind']=='import']

    def test_01_exact_contracts_layouts_and_near_misses(self):
        thunks={'thunk_plan_id':'independent','trampolines':[]}
        for entries in ([e] for e in self.entries):
            ledger=import_ledger(self.root,[entries[0]['symbol']])
            plan=build_marshal_plan(ledger,thunks)
            name=entries[0]['symbol']
            self.assertEqual('gzFile' in plan['handle_families'],name in ZLIB_GZIP)
            self.assertEqual(any(x['name']=='z_stream32' for x in plan['layout_families']),name in ZLIB_STREAMS)
        plan=build_marshal_plan(self.ledger,thunks)
        layout=next(x for x in plan['layout_families'] if x['name']=='z_stream32')
        self.assertEqual(layout,dict(name='z_stream32',source_size=56,target_size=112,
            adapter='owned_zlib_stream',comparison='logical_object'))
        bad=copy.deepcopy(plan);next(x for x in bad['layout_families'] if x['name']=='z_stream32')['target_size']=56
        bad['marshal_plan_id']=stable_digest({k:v for k,v in bad.items() if k!='marshal_plan_id'})
        with self.assertRaisesRegex(InputError,'zlib layout differs'): validate_marshal_plan(bad,ledger=self.ledger,thunk_plan=thunks)
        for e in self.entries:
            for field,value in (('prototype_header','wrong.h'),('prototype_proof','guest_assignment'),
                                ('errno','preserve' if e['errno']=='guest_errno' else 'guest_errno'),
                                ('parameters',[] if e['parameters'] else [{'class':'int32'}]),
                                ('boundary_class','HLE_DIRECT'),('return_class','int64_pair'),
                                ('prototype','int arbitrary(void);')):
                b=copy.deepcopy(e);b[field]=value
                with self.subTest(symbol=e['symbol'],field=field):
                    with self.assertRaisesRegex(InputError,'SR_D4_LIBC'): _marshal_calls_c('bad',[b])
        generated=_marshal_calls_c('zlib',self.entries)
        for name in ZLIB_CONTRACTS: self.assertIn('.weak '+name,generated)

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_02_native_source_buffers_streams_callbacks_and_importers(self):
        source=ROOT/'native/sr_marshal/tests/reference/zlib-1.2.8'
        self.assertTrue((source/'inflate.c').is_file(),'retained independent source is required')
        provider=self.output/'source-zlib.so'
        names='adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees uncompr zutil'.split()
        command=['gcc','-std=c11','-D_GNU_SOURCE','-DHAVE_UNISTD_H','-DZ_PREFIX','-O2','-shared','-fPIC','-I',str(source),
            *[str(source/(n+'.c')) for n in names],'-o',str(provider)]
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (self.output/'source-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
        result=run_sr_marshal_linux_gate(self.output,contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/zlib_tests.c',contract_imports=True)
        self.assertEqual(result['decision'],'PASS')
        log=(self.output/'contract-native.log').read_text()
        self.assertIn('ZLIB_IMPORTS decision=PASS importers=2 slots=20',log)
        print(next(x for x in log.splitlines() if x.startswith('ZLIB decision=')))

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_03_default_allocator_with_empty_guest_entry_registry(self):
        entries=[e for e in self.entries if e['symbol'] in {'inflateInit2_','inflateEnd'}]
        output=self.output/'empty-guest-entry-registry'
        result=run_sr_marshal_linux_gate(output,contract_entries=entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/zlib_default_tests.c')
        self.assertEqual(result['decision'],'PASS')
        self.assertIn('ZLIB_DEFAULT decision=PASS cases=10 empty_registry=REJECTED',
            (output/'contract-native.log').read_text())

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_04_compressing_streams_round_trip_and_reset(self):
        entries=[e for e in self.entries if e['symbol'] in ZLIB_STREAMS]
        output=self.output/'deflate'
        run_sr_marshal_linux_gate(output,contract_entries=entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/zlib_deflate_tests.c')
        self.assertIn('ZLIB_DEFLATE decision=PASS',(output/'contract-native.log').read_text())
