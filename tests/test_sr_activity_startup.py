"""ARM32 protocol fixtures vary registers, fields and source coordinates."""
import struct
import unittest
import shutil
import subprocess
import tempfile
from pathlib import Path

from armport.sr_activity_startup import prove_nv_activity_protocol


class ActivityCreationBridgeTests(unittest.TestCase):
    def test_worker_waits_for_source_publication_and_preserves_shutdown(self):
        compiler = shutil.which('gcc')
        if not compiler:
            self.skipTest('C compiler unavailable')
        root = Path(__file__).resolve().parents[1]
        native = root / 'native'
        with tempfile.TemporaryDirectory(prefix='sr-activity-creation-') as temporary:
            binary = Path(temporary) / 'bridge-test'
            command = [compiler, '-std=c11', '-D_GNU_SOURCE', '-O2', '-fno-builtin',
                       '-Wall', '-Wextra', '-Werror', '-pthread']
            for component in ('sr_export', 'sr_marshal', 'sr_runtime'):
                command += ['-I', str(native / component)]
            command += [str(native / source) for source in (
                'sr_export/sr_export_bridge.c', 'sr_marshal/sr_marshal_handle.c',
                'sr_marshal/sr_marshal_activity.c', 'sr_marshal/sr_marshal_jni.c',
                'sr_export/tests/export_bridge_linux_tests.c')]
            command += ['-o', str(binary)]
            built = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr[-2000:])
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stderr[-2000:])
            self.assertIn('SR-D5 runtime bridge gate PASS', run.stdout)


class ActivityStartupProofTests(unittest.TestCase):
    def fixture(self, *, address=0x1000, app=5, activity=4, mutex=6,
                status=88, ready=116, owner=12, bit=1):
        words = []
        def emit(word): words.append(word)
        def call(target): emit(0xeb000000 | (((target-(address+len(words)*4+8))//4) & 0xffffff))
        emit(0xe92d4000 | (1 << app) | (1 << activity) | (1 << mutex))
        emit(0xe1a00000 | activity << 12)
        emit(0xe3a000c8)  # 200-byte source object
        call(0x8100)
        emit(0xe1a00000 | app << 12)
        emit(0xe5800000 | app << 16 | activity << 12 | owner)
        emit(0xe2800000 | app << 16 | mutex << 12 | 68)
        emit(0xea000002)  # to readiness load
        wait = address + len(words)*4
        emit(0xe1a00007)
        emit(0xe1a01000 | mutex)
        call(0x8200)
        emit(0xe5900000 | app << 16 | ready)
        emit(0xe3500000)
        emit(0x0a000000 | (((wait-(address+len(words)*4+8))//4) & 0xffffff))
        emit(0xe1a00000 | mutex)
        call(0x8300)
        emit(0xe5900000 | app << 16 | status)
        emit(0xe3800000 | bit)
        emit(0xe5800000 | app << 16 | status)
        emit(0xe5800000 | activity << 16 | app << 12 | 28)
        emit(0xe28dd004)
        emit(0xe8bd8000 | (1 << app) | (1 << activity) | (1 << mutex))
        return dict(query=struct.pack('<3I', 0xe5900000 | status, 0xe2000000 | bit, 0xe12fff1e),
                    constructor=struct.pack('<'+'I'*len(words), *words),
                    constructor_address=address,
                    imports={0x8100:'malloc',0x8200:'pthread_cond_wait',0x8300:'pthread_mutex_unlock'})

    def test_registers_layouts_bits_and_image_coordinates_generalize(self):
        for settings in ({}, dict(address=0x24300, app=8, activity=9, mutex=10,
                                  status=92, ready=128, owner=20, bit=4)):
            values=self.fixture(**settings)
            proof=prove_nv_activity_protocol(**values)
            self.assertEqual(proof['status_offset'],settings.get('status',88))
            self.assertEqual(proof['activity_offset'],settings.get('owner',12))
            self.assertEqual(proof['ready_offset'],settings.get('ready',116))
            self.assertEqual(proof['source_object_bytes'],200)

    def test_query_side_effects_nonboolean_masks_and_wrong_return_reject(self):
        for index,word in ((0,0xe5800058),(1,0xe2000003),(1,0x02000001),(2,0xe12fff10)):
            values=self.fixture();data=bytearray(values['query']);struct.pack_into('<I',data,index*4,word)
            values['query']=bytes(data)
            with self.subTest(word=word), self.assertRaisesRegex(ValueError,'QUERY_UNPROVED'):
                prove_nv_activity_protocol(**values)

    def test_unproved_owner_out_of_extent_and_clobbered_register_reject(self):
        for settings in (dict(owner=88),dict(ready=204),dict(app=2)):
            with self.subTest(settings=settings),self.assertRaisesRegex(ValueError,'PROTOCOL_UNPROVED'):
                prove_nv_activity_protocol(**self.fixture(**settings))

    def test_ready_wait_unlock_and_postpublication_dependency_near_misses(self):
        for index,word in ((10,0xeb000000),(15,0xeb000000),(18,0xe5850060),(20,0xeb000000)):
            values=self.fixture();data=bytearray(values['constructor']);struct.pack_into('<I',data,index*4,word)
            values['constructor']=bytes(data)
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,'PROTOCOL_UNPROVED'):
                prove_nv_activity_protocol(**values)


if __name__ == '__main__': unittest.main()
