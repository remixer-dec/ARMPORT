"""Execute current HLE scope and permission paths against independent contracts."""
from pathlib import Path
import os
import platform
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_runtime import _RUNTIME_CORE_SOURCES


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('gcc'), 'native AArch64')
class HleBoundaryReuse(unittest.TestCase):
    def build(self, root, fixture, *, marshal=False, bitmap=True):
        sources = ['native/sr_hle/sr_hle_core.c']
        if marshal:
            sources.append('native/sr_marshal/sr_marshal_bridge.c')
        command = ['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2', '-fno-builtin',
                   '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror',
                   '-Inative/sr_runtime', '-Inative/sr_hle', '-Inative/sr_marshal',
                   *sources, 'native/sr_hle/tests/'+fixture+'.c', '-Wl,--gc-sections',
                   '-pthread', '-ldl', '-o', str(root/fixture)]
        if not bitmap:
            command.insert(1, '-DSR_BOUNDARY_NO_BITMAP')
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return root/fixture

    def test_native_and_fallback_scope_storage_nesting_threads_and_late_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = self.build(Path(directory), 'import_scope_storage_tests')
            for mode in (0, 1, 2):
                result = subprocess.run([str(binary), str(mode)], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('scope_storage=PASS', result.stdout)

    def test_real_hle_and_marshal_permissions_bounds_and_revocation_match_byte_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            for bitmap in (True, False):
                with self.subTest(bitmap=bitmap):
                    binary = self.build(Path(directory), 'boundary_reuse_tests', marshal=True, bitmap=bitmap)
                    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('boundary_reuse=PASS', result.stdout)

    def test_real_runtime_helper_loader_and_api24_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            header = root/'android'
            header.mkdir()
            (header/'api-level.h').write_text('int android_get_device_api_level(void);\n')
            common = ['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2', '-ffunction-sections',
                      '-fdata-sections', '-Wall', '-Wextra', '-Werror',
                      '-Inative/sr_runtime', '-Inative/sr_hle']
            thread = root/'thread.o'
            result = subprocess.run([*common, '-D__ANDROID__', '-I'+str(root), '-c',
                'native/sr_runtime/sr_thread.c', '-o', str(thread)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            binary = root/'runtime-scope'
            result = subprocess.run([*common, '-DSR_SCOPE_REAL_RUNTIME',
                'native/sr_hle/sr_hle_core.c',
                'native/sr_hle/tests/import_scope_storage_tests.c', str(thread),
                *('native/sr_runtime/'+p for p in _RUNTIME_CORE_SOURCES if p != 'sr_thread.c'),
                'native/sr_runtime/sr_stubs.S', '-Wl,--gc-sections', '-pthread', '-ldl',
                '-o', str(binary)], capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stderr)
            good, bad, missing = (root/p for p in ('good', 'bad', 'missing'))
            for path in (good, bad, missing):
                path.mkdir()
            subprocess.run(['gcc', '-std=c11', '-O2', '-fPIC', '-shared',
                '-Inative/sr_runtime', 'native/sr_tls/sr_tls29.c', '-o',
                str(good/'libthreadbooster.so')], check=True, capture_output=True, timeout=60)
            bad_source = root/'bad.c'
            bad_source.write_text('unsigned sr_tls29_abi(void){return 99;}\n'
                                  'void **sr_tls29_slots(void){return 0;}\n')
            subprocess.run(['gcc', '-shared', '-fPIC', str(bad_source), '-o',
                str(bad/'libthreadbooster.so')], check=True, capture_output=True, timeout=60)
            for api, helper, expected in ((29, good, True), (24, good, False),
                                         (29, missing, False), (29, bad, False)):
                with self.subTest(api=api, helper=helper.name):
                    result = subprocess.run([str(binary), str(int(expected))],
                        env=dict(os.environ, TEST_DEVICE_API=str(api), LD_LIBRARY_PATH=str(helper)),
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('scope_storage=PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
