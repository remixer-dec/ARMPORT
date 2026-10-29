"""Native execution of the mod memory contract, independent of game symbols."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from tools.sr_mod_object_build import SAFE_STACK_FLAGS

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')
COMPILER = shutil.which('clang++') or shutil.which('clang++-19')


@unittest.skipUnless(platform.machine() == 'aarch64' and COMPILER and STARTER.exists(),
                     'requires native AArch64 Clang SafeStack compiler and starter')
class SrModMemoryTests(unittest.TestCase):
    def test_native_stack_heap_guards_reentry_and_thread_lifetime(self):
        with tempfile.TemporaryDirectory(prefix='sr-mod-memory-') as temporary:
            binary=Path(temporary)/'memory-tests'
            root=REPO/'native/sr_hook'
            # Match the production mod compilation contract. The fixture links
            # sr_mod_memory.cpp's pointer-address runtime, not compiler-rt's
            # separate TLS unsafe-stack owner.
            command=[COMPILER,'-std=c++17','-O2','-fno-exceptions','-fno-rtti',
                     *SAFE_STACK_FLAGS,'-fno-sanitize-link-runtime',
                     '-Wall','-Wextra','-Werror','-Wno-attributes','-I'+str(root),
                     '-I'+str(REPO/'native/sr_runtime'),
                     '-I'+str(STARTER/'src/app/src/main/cpp'),
                     *(str(root/name) for name in ('sr_mod_memory.cpp','sr_mod_new.cpp',
                                                   'tests/mod_memory_tests.cpp')),
                     str(STARTER/'src/app/src/main/cpp/modding/callbacks.cpp'), '-pthread','-o',str(binary)]
            built=subprocess.run(command,capture_output=True,text=True,timeout=60)
            self.assertEqual(built.returncode,0,built.stderr[-3000:])
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr[-2000:])
            self.assertIn('native_memory=PASS',result.stdout)


if __name__=='__main__': unittest.main()
