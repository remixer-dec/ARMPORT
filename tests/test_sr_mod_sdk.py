"""The public SDK rejects loader-unsupported ARM64 allocated relocations."""
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from tests.configured_paths import MOD_SDK_DIR as SDK, available


@unittest.skipUnless(platform.machine()=='aarch64' and shutil.which('g++') and
                     shutil.which('objcopy') and available(SDK),
                     'requires native ARM64 SDK fixture tools and ARMPORT_MOD_SDK_DIR')
class SrModSdkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary=tempfile.TemporaryDirectory(prefix='sr-mod-sdk-')
        cls.root=Path(cls.temporary.name)
        cls.mod=cls.root/'mod'; cls.mod.mkdir()
        (cls.mod/'manifest.json').write_text('{"id":"test.sdk","version":"1"}\n')
        source=cls.mod/'mod.cpp'
        source.write_text('extern "C" { unsigned long value=7; unsigned long* pointer=&value; int mod_start(void*,void*) { return 0; } }\n')
        cls.object=cls.root/'fixture.o'
        subprocess.run(['g++','-c','-O2','-fno-pic','-fno-pie','-fno-exceptions','-fno-rtti',
                        '-fno-unwind-tables','-fno-asynchronous-unwind-tables',str(source),'-o',str(cls.object)],
                       check=True,capture_output=True)
        cls.compiler=cls.root/'clang++'
        cls.compiler.write_text('#!'+sys.executable+'\nimport os,shutil,sys\nargs=sys.argv[1:]\nif args == ["--version"]: print("clang fixture compiler"); sys.exit(0)\nshutil.copyfile(os.environ["SDK_FIXTURE"],args[args.index("-o")+1])\n')
        cls.compiler.chmod(0o755)

    @classmethod
    def tearDownClass(cls): cls.temporary.cleanup()

    def build(self,fixture,label):
        environment=dict(os.environ,ANDROID_ABI='arm64-v8a',CXX=str(self.compiler),
                         MF_COMPAT_MODE='native',
                         SDK_FIXTURE=str(fixture),OBJCOPY=shutil.which('objcopy'),READELF=shutil.which('readelf'))
        return subprocess.run(['bash',str(SDK/'build-mod.sh'),str(self.mod),str(self.root/label)],
                              env=environment,capture_output=True,text=True,timeout=15)

    def test_supported_arm64_relocations_pass_the_public_sdk_audit(self):
        result=self.build(self.object,'supported')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue((self.root/'supported/mod.arm64.o').is_file())

    def test_public_compiler_distribution_uses_only_the_standard_library(self):
        sdk = self.root/'standalone-producer'
        shutil.copytree(SDK/'_compiler', sdk/'_compiler', ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copyfile(SDK/'generate-bindings.py', sdk/'generate-bindings.py')
        # Supply just the staged SDK path, with site packages disabled and no
        # repository path.
        result = subprocess.run([sys.executable, '-S', '-c',
            'import sys,runpy; sys.path.insert(0,sys.argv[1]); sys.argv=["generate-bindings.py","--help"]; '
            'runpy.run_path(sys.path[0]+"/generate-bindings.py",run_name="__main__")', str(sdk)],
            cwd=sdk, env={'PATH': os.environ['PATH']}, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--compiler', result.stdout)

    @unittest.skipUnless(shutil.which('clang++'), 'requires Clang AST producer')
    def test_translation_macro_selects_same_branch_in_both_compiler_graphs(self):
        package = self.root/'translation-conditional'; package.mkdir()
        source = package/'mod.cpp'
        source.write_text('#if !defined(MF_TRANSLATED_ARM64) || MF_TRANSLATED_ARM64 != 1\n'
                          '#error translation macro missing from compiler phase\n#endif\n'
                          'extern "C" int mod_start(void*,void*) { return 0; }\n')
        result = subprocess.run([sys.executable, str(SDK/'generate-bindings.py'),
            '--compiler', shutil.which('clang++'), '--source', str(source),
            '--output', str(package/'generated.cpp')], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((package/'generated.cpp').is_file())

    def test_public_compiler_distribution_matches_shared_semantics(self):
        tool = Path(__file__).resolve().parents[1]/'tools/sr_mod_sdk_export.py'
        result = subprocess.run([sys.executable, str(tool), '--check'],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_third_party_client_compiles_with_only_staged_public_headers(self):
        sdk = self.root/'public-only-sdk'
        sdk.mkdir()
        shutil.copyfile(SDK/'mod_api.h', sdk/'mod_api.h')
        source = r'''#include "mod_api.h"
static void *previous;
static int replacement(int value) { return value + 1; }
static const uint32_t before = 0;
static const uint32_t after = 1;
mf_result_v1 public_features(const mf_api_v1 *api, const mf_mod_context_v1 *context) {
    mf_function_hook_v1 hook = {sizeof(hook), MF_HOOK_CHAIN, "independent-hook",
        "libMBExpMobile.so", 0, 0x40, (void *)&replacement, &previous};
    mf_byte_patch_v1 patch = {sizeof(patch), MF_HOOK_REPLACE, "independent-patch",
        "libMBExpMobile.so", 0x80, &before, &after, sizeof(after)};
    if (!api->resolve_game_address(context, "libMBExpMobile.so", 0x100, 4, MF_MEMORY_READ))
        return MF_ERROR_NOT_FOUND;
    mf_result_v1 result = api->hook_function(context, &hook);
    return result == MF_OK ? api->patch_bytes(context, &patch) : result;
}
'''
        for language in ('c', 'c++'):
            result = subprocess.run(['g++', '-x', language, '-std='+('c11' if language=='c' else 'c++17'),
                '-Wall', '-Wextra', '-Werror', '-fno-pic', '-fno-pie',
                '-I'+str(sdk), '-c', '-o', str(self.root/('public-only-'+language+'.o')), '-'],
                input=source, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_allocated_arm64_tls_relocation_is_rejected_by_the_relocation_audit(self):
        data=bytearray(self.object.read_bytes())
        with self.object.open('rb') as stream:
            elf=ELFFile(stream)
            for section in elf.iter_sections():
                if section['sh_type']=='SHT_RELA' and section.num_relocations() and elf.get_section(section['sh_info'])['sh_flags']&2:
                    relocation=section.get_relocation(0)
                    struct.pack_into('<Q',data,section['sh_offset']+8,(relocation['r_info_sym']<<32)|1028)
                    break
            else: self.fail('allocated relocation fixture required')
        invalid=self.root/'tls.o'; invalid.write_bytes(data)
        result=self.build(invalid,'unsupported')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('relocation R_AARCH64_TLS_DTPMOD64',result.stderr)
        self.assertFalse((self.root/'unsupported/mod.arm64.o').exists())


if __name__=='__main__': unittest.main()
