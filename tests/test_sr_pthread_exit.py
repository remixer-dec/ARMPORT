"""The final declared pthread gap: opaque results and non-returning teardown."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, _MARSHAL_NATIVE_SOURCES, build_marshal_plan, marshal_overlay_assembly, run_sr_marshal_linux_gate
from armport.sr_runtime import _RUNTIME_CORE_SOURCES
from tests.sr_boundary_fixtures import import_ledger

ROOT=Path(__file__).resolve().parents[1]
SYMBOL='pthread_exit'


class SrPthreadExitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='sr-pthread-exit-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)
        cls.ledger=import_ledger(cls.root,[SYMBOL])
        cls.entries=[e for e in cls.ledger['entries'] if e['kind']=='import']
        cls.output=Path(os.environ.get('ARMPORT_EXIT_TEST_OUTPUT',str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)

    def test_exact_admission_and_opaque_result_near_misses(self):
        thunks={'thunk_plan_id':'independent','trampolines':[
            dict(image='libindependent.so',symbol=SYMBOL,guest_address=0x10000)]}
        plan=build_marshal_plan(self.ledger,thunks)
        self.assertEqual([e['symbol'] for e in plan['operations']],[SYMBOL])
        entry,=self.entries
        self.assertEqual(entry['return_class'],'void')
        self.assertEqual([p['class'] for p in entry['parameters']],['gptr(opaque,thread_result32)'])
        for field,value in (('prototype_header','wrong.h'),('prototype_proof','guest_assignment'),
                            ('parameters',[]),('boundary_class','HLE_DIRECT'),('errno','guest_errno'),
                            ('return_class','int32'),('prototype','int pthread_exit(void *);')):
            bad=copy.deepcopy(entry);bad[field]=value
            with self.subTest(field=field):
                with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])
        for kind in ('gptr(inout,prototype_object)','int32','handle(pthread_t)'):
            bad=copy.deepcopy(entry);bad['parameters'][0]['class']=kind
            with self.subTest(parameter=kind):
                with self.assertRaisesRegex(InputError,'SR_D4_LIBC'):_marshal_calls_c('bad',[bad])

    @unittest.skipUnless(platform.machine()=='aarch64','native AArch64 guest PCS')
    def test_native_exit_lifetimes_cleanup_hooks_and_errno(self):
        result=run_sr_marshal_linux_gate(self.output,contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/pthread_exit_tests.c',contract_imports=True)
        self.assertEqual(result['decision'],'PASS')
        log=(self.output/'contract-native.log').read_text()
        self.assertIn('EXIT_IMPORTS decision=PASS importers=2 slots=2',log)
        print(next(line for line in log.splitlines() if line.startswith('EXIT_LIBC')))

    @unittest.skipUnless(platform.machine()=='aarch64','native production runtime')
    def test_production_reverse_entry_and_final_destructor_round_cleanup(self):
        runtime=ROOT/'native/sr_runtime';hle=ROOT/'native/sr_hle';marshal=ROOT/'native/sr_marshal'
        calls=self.output/'runtime-calls.c';assembly=self.output/'runtime-thunks.S'
        calls.write_text(_marshal_calls_c('runtime-exit',self.entries))
        assembly.write_text(marshal_overlay_assembly(self.entries,[SYMBOL]))
        binary=self.output/'runtime-exit'
        sources=[runtime/name for name in (*_RUNTIME_CORE_SOURCES,'sr_stubs.S')]
        sources += [marshal/name for name in _MARSHAL_NATIVE_SOURCES]
        sources += [hle/name for name in ('sr_hle_core.c','sr_hle_thread.c','sr_hle_width.c')]
        sources += [calls,assembly,marshal/'tests/pthread_exit_runtime_tests.c',marshal/'tests/pthread_exit_runtime_guest.S']
        command=['gcc','-std=c11','-D_GNU_SOURCE','-O2','-march=armv8-a','-fno-builtin',
            '-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-pthread',
            '-I',str(runtime),'-I',str(hle),'-I',str(marshal),*[str(p) for p in sources],
            '-Wl,--gc-sections','-ldl','-lm','-o',str(binary)]
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (self.output/'runtime-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3500:])
        for key_first in (0,1):
            result=subprocess.run([str(binary),str(key_first)],capture_output=True,text=True,timeout=50)
            (self.output/('runtime-exit-key'+str(key_first)+'.log')).write_text(result.stdout+result.stderr)
            self.assertEqual(result.returncode,0,result.stderr[-3500:])
            self.assertIn('EXIT_RUNTIME decision=PASS cases=300 key_first='+str(key_first),result.stdout)
            print(result.stdout.strip())
