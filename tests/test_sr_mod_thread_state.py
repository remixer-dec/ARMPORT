"""Exercise the real mod thread-record provider, including optional helper loading."""
from pathlib import Path
import os
import platform
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
from tests.configured_paths import MOD_CPP_DIR, MOD_THREAD_STATE_FIXTURE, available


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('g++')
                     and available(MOD_CPP_DIR, MOD_THREAD_STATE_FIXTURE),
                     'requires AArch64 compiler and mod sources')
class SrModThreadStateTests(unittest.TestCase):
    def test_records_helper_fallback_alignment_reentry_growth_and_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='sr-mod-thread-state-') as temporary:
            root = Path(temporary)
            cpp = MOD_CPP_DIR
            fixture = MOD_THREAD_STATE_FIXTURE
            binary = root/'thread-state-tests'
            # Compile the Android binding against a fixture API-level query;
            # all storage, dlopen, pthread and record code is production code.
            command = ['g++', '-std=c++17', '-O2', '-g', '-fno-exceptions', '-fno-rtti',
                       '-D__ANDROID__', '-Wall', '-Wextra', '-Werror',
                       '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                       '-I'+str(cpp), '-I'+str(fixture), str(cpp/'modframework/thread_state.cpp'),
                       str(fixture/'thread_state_test.cpp'), '-pthread', '-ldl',
                       '-Wl,--wrap=pthread_getspecific', '-o', str(binary)]
            built = subprocess.run(command, capture_output=True, text=True, timeout=90)
            self.assertEqual(built.returncode, 0, built.stderr[-3500:])
            good, bad, missing = (root/name for name in ('good', 'bad', 'missing'))
            for directory in (good, bad, missing):
                directory.mkdir()
            helper = ['gcc', '-std=c11', '-O2', '-fPIC', '-shared',
                      '-I'+str(REPO/'native/sr_runtime'), str(REPO/'native/sr_tls/sr_tls29.c'),
                      '-o', str(good/'libthreadbooster.so')]
            subprocess.run(helper, check=True, capture_output=True, timeout=60)
            bad_source = root/'bad-helper.c'
            bad_source.write_text('unsigned sr_tls29_abi(void){return 99;}\n'
                                  'void **sr_tls29_slots(void){return 0;}\n')
            subprocess.run(['gcc', '-shared', '-fPIC', str(bad_source),
                            '-o', str(bad/'libthreadbooster.so')],
                           check=True, capture_output=True, timeout=60)
            for api, directory, expected in ((29, good, True), (24, good, False),
                                             (29, missing, False), (29, bad, False)):
                with self.subTest(api=api, helper=directory.name):
                    env = dict(os.environ, TEST_DEVICE_API=str(api),
                               TEST_EXPECT_HELPER=str(int(expected)), LD_LIBRARY_PATH=str(directory),
                               ASAN_OPTIONS='detect_leaks=1')
                    result = subprocess.run([str(binary)], env=env, capture_output=True,
                                            text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr[-3500:])
                    self.assertIn('thread_state=PASS', result.stdout)
                    self.assertIn('thread_state_main_cleanup=PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
