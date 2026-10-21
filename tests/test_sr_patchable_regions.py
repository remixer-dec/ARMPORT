"""Exercise the actual on-device patch resolver against SRCM cold entries."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CPP = Path('/workspace/android-mod-starter/src/app/src/main/cpp')


@unittest.skipUnless(shutil.which('g++') and CPP.exists(), 'requires starter and native compiler')
class PatchableRegions(unittest.TestCase):
    def test_real_resolver_preserves_legacy_policy_and_scopes_new_region_patches(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)
            (output/'android').mkdir()
            (output/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\n'
                'extern "C" int __android_log_print(int,const char*,const char*,...);\n')
            command=['g++','-std=c++17','-O2','-Wall','-Wextra','-Werror',
                '-Wno-missing-field-initializers','-I'+str(output),'-I'+str(CPP),
                '-I'+str(ROOT/'native/sr_hook'),'-I'+str(ROOT/'native/sr_runtime'),
                str(ROOT/'native/sr_hook/sr_mod_patch.cpp'),
                str(ROOT/'native/sr_hook/tests/mod_patch_region_tests.cpp'),
                '-pthread','-o',str(output/'patch-test')]
            result=subprocess.run(command,capture_output=True,text=True,timeout=60)
            self.assertEqual(result.returncode,0,result.stderr[-4000:])
            result=subprocess.run([str(output/'patch-test')],capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)
