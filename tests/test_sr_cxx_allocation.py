"""Android system C++ byte ownership across the ARM32/native boundary."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_boundary import BoundaryImage, PROTOTYPES, build_boundary_ledger, generate_prototype_proof
from armport.sr_cxx_abi import CXX_ALLOCATIONS
from armport.sr_marshal import _marshal_calls_c, _MARSHAL_NATIVE_SOURCES, build_marshal_plan, marshal_overlay_assembly
from armport.sr_runtime import _RUNTIME_CORE_SOURCES
from tests.sr_boundary_fixtures import import_ledger

ROOT=Path(__file__).resolve().parents[1]


class SrCxxAllocationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='sr-cxx-allocation-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)
        cls.ledger=import_ledger(cls.root,list(CXX_ALLOCATIONS))
        cls.entries=[e for e in cls.ledger['entries'] if e['kind']=='import']
        cls.output=Path(os.environ.get('ARMPORT_CXX_TEST_OUTPUT',str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)

    def test_exact_system_cpp_contract_and_ownership_near_misses(self):
        thunks={'thunk_plan_id':'independent','trampolines':[
            dict(image='libindependent.so',symbol=s,guest_address=0x10000+i*16)
            for i,s in enumerate(CXX_ALLOCATIONS)]}
        plan=build_marshal_plan(self.ledger,thunks)
        self.assertEqual({r['symbol'] for r in plan['operations']},set(CXX_ALLOCATIONS))
        self.assertTrue(all(r['route']=='guest_heap_owner' for r in plan['operations']))
        self.assertNotIn('#include <new>',generate_prototype_proof(self.ledger))
        for entry in self.entries:
            p=PROTOTYPES[entry['symbol']]
            self.assertEqual(p.proof,'bionic_definition')
            self.assertEqual(entry['errno'],'preserve')
            for field,value in [('prototype_header','stdlib.h'),('prototype_proof','assignment'),
                                ('return_class','handle(native_pointer)'),('errno','guest_errno'),
                                ('prototype','void * _Znwm(size_t)'),('parameters',[]),
                                ('boundary_class','HLE_DIRECT')]:
                bad=copy.deepcopy(entry);bad[field]=value
                with self.subTest(symbol=entry['symbol'],field=field):
                    with self.assertRaisesRegex(InputError,'SR_D4_CXX_ALLOCATION'):
                        _marshal_calls_c('invalid',[bad])
            bad=copy.deepcopy(entry);bad['parameters'][0]['class']='gptr(inout,prototype_object)'
            with self.assertRaisesRegex(InputError,'SR_D4_CXX_ALLOCATION'):
                _marshal_calls_c('invalid',[bad])
        owner_asm=self.root/'owner.S';owner_obj=self.root/'owner.o';owner=self.root/'libowner.so'
        owner_asm.write_text('.syntax unified\n.arm\n.text\n.global _ZdlPv\n.type _ZdlPv,%function\n_ZdlPv: bx lr\n')
        subprocess.run(['arm-linux-gnueabihf-as',str(owner_asm),'-o',str(owner_obj)],check=True,capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld','-shared',str(owner_obj),'-o',str(owner)],check=True,capture_output=True)
        linked=build_boundary_ledger([BoundaryImage('libindependent.so',self.root/'libindependent.so'),BoundaryImage(owner.name,owner)])
        scalar=next(e for e in linked['entries'] if e.get('symbol')=='_ZdlPv')
        self.assertEqual((scalar['boundary_class'],scalar['target_image']),('G2G',owner.name))
        linked_plan=build_marshal_plan(linked,thunks)
        self.assertEqual({row['symbol'] for row in linked_plan['operations']},set(CXX_ALLOCATIONS)-{'_ZdlPv'})
        generated=_marshal_calls_c('local',self.entries)
        self.assertNotIn(':got:',generated)
        self.assertNotIn('sr_marshal_import_',generated)

    @unittest.skipUnless(platform.machine()=='aarch64','native production runtime')
    def test_production_heap_ownership_source_controls_and_guest_pcs(self):
        runtime,hle,marshal=(ROOT/'native'/p for p in ('sr_runtime','sr_hle','sr_marshal'))
        reference=marshal/'tests/reference/bionic-new'
        provider=self.output/'source-provider.so'
        command=['g++','-std=c++11','-O2','-fPIC','-shared','-fno-builtin','-Wall','-Wextra','-Werror',
                 '-I',str(reference),'-include',str(reference/'provider.hpp'),str(reference/'new.cpp'),
                 str(reference/'provider.cpp'),'-Wl,-Bsymbolic','-o',str(provider)]
        built=subprocess.run(command,capture_output=True,text=True,timeout=30)
        (self.output/'source-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
        calls=self.output/'runtime-calls.c';calls.write_text(_marshal_calls_c('cxx',self.entries))
        assembly=self.output/'runtime-thunks.S';assembly.write_text(marshal_overlay_assembly(self.entries,list(CXX_ALLOCATIONS)))
        sources=[runtime/p for p in (*_RUNTIME_CORE_SOURCES,'sr_stubs.S')]
        sources += [marshal/p for p in _MARSHAL_NATIVE_SOURCES]
        sources += [hle/p for p in ('sr_hle_core.c','sr_hle_thread.c','sr_hle_width.c')]
        sources += [calls,assembly,marshal/'tests/cxx_allocation_tests.c',
                    marshal/'tests/cxx_allocation_guest.S',ROOT/'native/sr_thunk/tests/gles_scalar_invoke.S']
        binary=self.output/'runtime-cxx'
        command=['gcc','-std=c11','-D_GNU_SOURCE','-O2','-march=armv8-a','-fno-builtin',
                 '-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-pthread',
                 '-I',str(runtime),'-I',str(hle),'-I',str(marshal),
                 '-I',str(marshal/'tests'),*map(str,sources),'-Wl,--gc-sections','-ldl','-lm','-o',str(binary)]
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (self.output/'runtime-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3500:])
        run=subprocess.run([str(binary),str(provider)],capture_output=True,text=True,timeout=50)
        (self.output/'contract-native.log').write_text(run.stdout+run.stderr)
        self.assertEqual(run.returncode,0,run.stderr[-3500:])
        self.assertIn('CXX_ALLOCATION decision=PASS',run.stdout)
        print(run.stdout.strip())
