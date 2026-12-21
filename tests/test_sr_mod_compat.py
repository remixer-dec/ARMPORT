"""Native regressions for source/native address and memory boundaries."""
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

from tests.configured_paths import MOD_CPP_DIR, MOD_SDK_DIR, available

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('g++') and available(MOD_CPP_DIR, MOD_SDK_DIR),
                     'requires ARMPORT_MOD_CPP_DIR, ARMPORT_MOD_SDK_DIR and a C++ compiler')
class SrModCompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='sr-mod-compat-')
        cls.root = Path(cls.temporary.name)
        for folder in ('android', 'EGL'):
            (cls.root/folder).mkdir()
        (cls.root/'android/log.h').write_text('''#pragma once
#include <stdarg.h>
#define ANDROID_LOG_DEBUG 3
#define ANDROID_LOG_INFO 4
#define ANDROID_LOG_WARN 5
#define ANDROID_LOG_ERROR 6
extern "C" int __android_log_print(int, const char*, const char*, ...);
extern "C" int __android_log_vprint(int, const char*, const char*, va_list);
''')
        (cls.root/'EGL/egl.h').write_text('extern "C" void (*eglGetProcAddress(const char*))(void);\n')
        cpp = MOD_CPP_DIR
        cls.flags = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-attributes',
                     '-I'+str(cls.root), '-I'+str(cpp), '-I'+str(REPO/'native/sr_hook'),
                     '-I'+str(REPO/'native/sr_runtime'),
                     '-I'+str(cpp/'third_party/shadowhook/include'),
                     '-I'+str(cpp/'third_party/bytehook/include')]
        cls.binary = cls.root/'mod-compat-tests'
        cls.library = cls.root/'libframework-compat-tests.so'
        jobs = [
            [*cls.flags, str(REPO/'native/sr_hook/sr_mod_compat.cpp'),
             str(REPO/'native/sr_hook/sr_mod_game_call.cpp'),
             str(REPO/'native/sr_hook/sr_mod_memory.cpp'), str(cpp/'modding/callbacks.cpp'),
             str(REPO/'native/sr_hook/tests/mod_compat_tests.cpp'), '-o', str(cls.binary)],
            [*cls.flags, '-fPIC', '-shared', str(REPO/'native/sr_hook/tests/framework_compat_tests.cpp'),
             str(REPO/'native/sr_hook/tests/framework_sdk_hook_tests.cpp'),
             *(str(cpp/'modframework'/name) for name in ('runtime.cpp', 'elf_loader.cpp', 'policy.cpp', 'text_template.cpp')),
             str(cpp/'modding/hooks.cpp'), str(cpp/'modding/callbacks.cpp'), '-pthread', '-ldl', '-o', str(cls.library)],
        ]
        processes = [subprocess.Popen(job, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for job in jobs]
        failures = []
        for process in processes:
            stdout, stderr = process.communicate(timeout=120)
            if process.returncode:
                failures.append(stderr[-4000:])
        if failures:
            cls.temporary.cleanup()
            raise AssertionError('\n'.join(failures))
        cls.sdk_object = cls.root/'public-sdk-hook-client.o'
        (cls.root/'sdk-storage').mkdir()
        sdk_flags = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-c',
                     '-fno-pic', '-fno-pie', '-fno-common', '-fno-exceptions', '-fno-rtti',
                     '-fno-gnu-unique',
                     '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-stack-protector',
                     '-I'+str(MOD_SDK_DIR)]
        result = subprocess.run([*sdk_flags, str(REPO/'native/sr_hook/tests/public_sdk_hook_client.cpp'),
                                 '-o', str(cls.sdk_object)], capture_output=True, text=True, timeout=30)
        if result.returncode: raise AssertionError(result.stderr[-4000:])
        cls.sdk_abi = cls.root/'public-sdk-abi-tests'
        result = subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
            '-I'+str(MOD_SDK_DIR), str(REPO/'native/sr_hook/tests/public_sdk_abi_tests.cpp'),
            '-o', str(cls.sdk_abi)], capture_output=True, text=True, timeout=30)
        if result.returncode: raise AssertionError(result.stderr[-4000:])
        game = cls.root/'public-sdk-game.cpp'
        game.write_text('''#include <stdint.h>
#include <string.h>
extern "C" uint64_t sdk_game_0(uint32_t a, uint32_t, uint32_t c, uint32_t d) {
    uint64_t pair=uint64_t(c) | uint64_t(d)<<32; double value; memcpy(&value,&pair,8);
    value+=static_cast<int32_t>(a)*10.0; memcpy(&pair,&value,8); return pair;
}
extern "C" uint64_t sdk_game_1(uint32_t a,uint32_t b,uint32_t c,uint32_t d) { return sdk_game_0(a,b,c,d)+1; }
extern "C" uint64_t sdk_game_2(uint32_t a,uint32_t b,uint32_t c,uint32_t d) { return sdk_game_0(a,b,c,d)+2; }
extern "C" uint64_t sdk_game_3(uint32_t a,uint32_t b,uint32_t c,uint32_t d) { return sdk_game_0(a,b,c,d)+3; }
extern "C" uint64_t sdk_game_4(uint32_t a,uint32_t b,uint32_t c,uint32_t d) { return sdk_game_0(a,b,c,d)+4; }
''')
        subprocess.run(['g++', '-std=c++17', '-O2', '-fPIC', '-shared', str(game),
                        '-o', str(cls.root/'libMBExpMobile.so')], check=True, capture_output=True, timeout=30)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_guest_data_ranges_pointer_slots_and_vector_stride(self):
        result = subprocess.run([str(self.binary)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def framework_case(self, with_data):
        code = '''import ctypes,sys
lib=ctypes.CDLL(sys.argv[1])
run=lib.run_framework_compat_tests
run.argtypes=[ctypes.c_char_p,ctypes.c_bool]
sys.exit(run(sys.argv[2].encode(), bool(int(sys.argv[3]))))
'''
        result = subprocess.run([sys.executable, '-c', code, str(self.library), str(self.root), str(int(with_data))],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_framework_routes_data_and_rejects_raw_calls_and_source_patches(self):
        self.framework_case(True)

    def test_missing_data_adapter_rejects_instead_of_native_address_fallback(self):
        self.framework_case(False)

    def sdk_hook_case(self, partial_uninstall):
        code = '''import ctypes,sys
lib=ctypes.CDLL(sys.argv[1])
run=lib.run_framework_sdk_hook_tests
run.argtypes=[ctypes.c_char_p,ctypes.c_bool]
sys.exit(run(sys.argv[2].encode(),bool(int(sys.argv[3]))))
'''
        result = subprocess.run([sys.executable, '-c', code, str(self.library), str(self.root),
            str(int(partial_uninstall))], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_real_public_sdk_object_uses_typed_hooks_and_shared_conflict_policy(self):
        self.sdk_hook_case(False)

    def test_partial_uninstall_clears_only_removed_originals_and_can_resume(self):
        self.sdk_hook_case(True)

    def test_public_helpers_preserve_source_words_lp64_sdk_stack_and_pointer_contracts(self):
        result = subprocess.run([str(self.sdk_abi)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([str(self.sdk_abi), 'denied-pointer'], capture_output=True, text=True, timeout=30)
        self.assertIn(result.returncode, (-signal.SIGILL, -signal.SIGTRAP),
            'Denied source pointers must never become raw native addresses')

    def test_public_helpers_reject_unproved_prototypes_without_private_headers(self):
        for declaration, signature in (
            ('__int128 replacement(__int128);', '__int128 (*)(__int128)'),
            ('int replacement(void (*)(int));', 'int (*)(void (*)(int))'),
            ('struct Pair {int a,b;}; Pair replacement(Pair);', 'Pair (*)(Pair)'),
            ('double replacement(double);', 'float (*)(float)'),
            ('int replacement(int,...);', 'int (*)(int,...)'),
        ):
            with self.subTest(signature=signature):
                source = '#include "mod_compat.hpp"\n'+declaration+'\nusing H=mf::compat::GameHook<'+signature+', replacement>;\nstatic_assert(sizeof(H)>0);\n'
                result = subprocess.run(['g++', '-std=c++17', '-fsyntax-only', '-x', 'c++',
                    '-I'+str(MOD_SDK_DIR), '-'], input=source, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, 'Unproved game ABI must reject')

    def test_admitted_patch_updates_all_copies_and_rejects_mismatch_overlap_or_empty_edit(self):
        code = '''import ctypes,sys
lib=ctypes.CDLL(sys.argv[1])
run=lib.run_framework_patch_tests
run.argtypes=[ctypes.c_char_p,ctypes.c_int]
sys.exit(run(sys.argv[2].encode(),int(sys.argv[3])))
'''
        for mode in (1, 2, 3, 4):
            with self.subTest(mode=mode):
                result = subprocess.run([sys.executable, '-c', code, str(self.library),
                    str(self.root), str(mode)], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_unsupported_prototypes_are_rejected_at_compile_time(self):
        for prototype in ('__int128 replacement(__int128);',
                          'int replacement(void (*)(int));',
                          'struct Pair { int a,b; }; Pair replacement(Pair);'):
            with self.subTest(prototype=prototype):
                source = '#include "sr_mod_abi.hpp"\n'+prototype+'\nusing Hook=sr_mod::NativeHook<&replacement>;\nstatic_assert(sizeof(Hook)>0);\n'
                result = subprocess.run([*self.flags, '-x', 'c++', '-fsyntax-only', '-'], input=source,
                                        capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('static assertion failed', result.stderr)


if __name__ == '__main__':
    unittest.main()
