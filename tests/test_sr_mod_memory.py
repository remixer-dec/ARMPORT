"""Native execution of the mod memory contract, independent of game symbols."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('g++') and STARTER.exists(),
                     'requires native AArch64 compiler and starter')
class SrModMemoryTests(unittest.TestCase):
    def test_native_stack_heap_guards_reentry_and_thread_lifetime(self):
        with tempfile.TemporaryDirectory(prefix='sr-mod-memory-') as temporary:
            binary=Path(temporary)/'memory-tests'
            root=REPO/'native/sr_hook'
            command=['g++','-std=c++17','-O2','-fno-exceptions','-fno-rtti',
                     '-Wall','-Wextra','-Werror','-I'+str(root),
                     '-I'+str(REPO/'native/sr_runtime'),
                     '-I'+str(STARTER/'src/app/src/main/cpp'),
                     *(str(root/name) for name in ('sr_mod_memory.cpp','sr_mod_new.cpp',
                                                   'sr_mod_native_stack.S','tests/mod_memory_tests.cpp')),
                     str(STARTER/'src/app/src/main/cpp/modding/callbacks.cpp'), '-pthread','-o',str(binary)]
            built=subprocess.run(command,capture_output=True,text=True,timeout=60)
            self.assertEqual(built.returncode,0,built.stderr[-3000:])
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr[-2000:])
            self.assertIn('native_memory=PASS',result.stdout)


if __name__=='__main__': unittest.main()
