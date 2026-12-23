import copy
import ctypes
import io
import os
from pathlib import Path
import platform
import shlex
import subprocess
import struct
import tarfile
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from armport.errors import InputError
from armport.sr_launcher_integration import (link_declaration, audit_embedded_window,
                                           configure_launcher_integration, rebind_import_header)
from armport.io import tree_identity
from armport.io import write_json, read_json
from armport.sr_product import render_product_version_script, safe_library_name
from armport.sr_product import load_product_profile, product_link_order

ROOT = Path(__file__).resolve().parents[1]


class LauncherIntegrationTests(unittest.TestCase):
    def test_import_rebinding_preserves_primary_map_and_rejects_stale_routes(self):
        header='''static const sr_mod_entry sr_product_entries[] = {
{0x1000, 0x5000},
{0x2001, 0x6000},
};
static const sr_mod_import_call sr_product_import_calls[] = {
{0x3000, 0x9000, 0x7000},
{0x4000, 0xa000, 0x8000},
};
'''
        before={0x1000:(1,1,0x5000),0x2000:(2,1,0x6000),0x9000:(1,3,0x7000),0xa000:(1,3,0x8000)}
        after=dict(before);after[0x9000]=(1,3,0x7080);after[0xa000]=(1,3,0x8040)
        result, count=rebind_import_header(header,before,after)
        self.assertEqual(count,2)
        self.assertIn('{0x3000, 0x9000, 0x7080},',result)
        self.assertIn('{0x4000, 0xa000, 0x8040},',result)
        self.assertIn('{0x2001, 0x6000},',result)
        with self.assertRaisesRegex(InputError,'stale'):
            rebind_import_header(result,before,after)
        for key, value in ((0x1000,(1,1,0x5004)),(0x9000,(2,3,0x7000)),(0x9000,(1,1,0x7000))):
            bad=dict(after);bad[key]=value
            with self.assertRaises(InputError):rebind_import_header(header,before,bad)

    def test_configuration_preserves_source_objects_and_rejects_unbound_inputs(self):
        with tempfile.TemporaryDirectory(prefix='sr-launcher-config-') as tmp:
            root=Path(tmp); kit=root/'kit'; kit.mkdir()
            (kit/'include').mkdir(); (kit/'runtime').mkdir()
            profile=load_product_profile()
            for row in profile['libraries']:
                folder=kit/'libraries'/safe_library_name(row['name']);folder.mkdir(parents=True)
                (folder/'translated.o').write_bytes(b'frozen translation '+row['name'].encode())
                (folder/'exports.map').write_text(render_product_version_script(profile,row['name'],native_exports=['native_fixture']))
            for name in ('native-integration.json','translation-layout.json'):write_json(kit/name,{})
            from armport.sr_marshal import build_marshal_plan
            entry = dict(kind='import', symbol='clock_gettime', boundary_class='HLE_MARSHAL',
                         parameters=[{'class':'int32'}, {'class':'layout(out,timespec32)'}],
                         return_class='int32')
            plan = build_marshal_plan({'entries':[entry]}, {'trampolines':[
                dict(image=row['name'], symbol='clock_gettime', guest_address=0x1000+i*8)
                for i,row in enumerate(profile['libraries'])]})
            write_json(kit/'marshal-plan.json', plan)
            from armport.sr_marshal import _SPECIAL_OPERATIONS, _special_import_body
            for row in profile['libraries']:
                symbols = {r['symbol'] for r in plan['slots'] if r['image'] == row['name']}
                (kit/'libraries'/safe_library_name(row['name'])/'sr_marshal_calls.c').write_text(
                    '\n'.join(_special_import_body(s, _SPECIAL_OPERATIONS[s])
                              for s in sorted(symbols & set(_SPECIAL_OPERATIONS))))
            manifest=dict(product=profile,libraries=[r['name'] for r in profile['libraries']],
                          artifact_identity=tree_identity(kit,exclude=('manifest.json',)))
            write_json(kit/'manifest.json',manifest)
            identity=manifest['artifact_identity']
            result=configure_launcher_integration(kit,root/'combined','libalternative.so')
            self.assertEqual(tree_identity(kit,exclude=('manifest.json',)),identity)
            self.assertEqual(result['runtime_owner'],'libalternative.so')
            self.assertEqual(result['caller_scoped_imports'], 'native-got-v1')
            for row in profile['libraries']:
                relative=Path('libraries')/safe_library_name(row['name'])
                self.assertEqual((kit/relative/'translated.o').read_bytes(),(root/'combined'/relative/'translated.o').read_bytes())
                self.assertNotIn('sr_rt_*;',(root/'combined'/relative/'exports.map').read_text())
                self.assertIn('native_fixture;',(root/'combined'/relative/'exports.map').read_text())
            updated=read_json(root/'combined/manifest.json')
            self.assertEqual(updated['artifact_identity'],tree_identity(root/'combined',exclude=('manifest.json',)))
            # Warband keeps the CPU description it was tested with, also from a kit older than the setting.
            self.assertIn('sr_arm32_cpu_identity=0\n',(root/'combined/product-build.conf').read_text())
            older=read_json(kit/'manifest.json');del older['product']['arm32_cpu_identity']
            write_json(kit/'manifest.json',older)
            configure_launcher_integration(kit,root/'older','libalternative.so',settings=load_product_profile())
            self.assertIn('sr_arm32_cpu_identity=0\n',(root/'older/product-build.conf').read_text())
            with self.assertRaisesRegex(InputError,'other libraries'):
                configure_launcher_integration(kit,root/'other',settings=load_product_profile(ROOT/'native/sr_module/products/dmtest.json'))
            (kit/'unexpected').write_text('unbound input')
            with self.assertRaisesRegex(InputError,'bound native kit'):
                configure_launcher_integration(kit,root/'rejected')
            self.assertFalse((root/'rejected').exists())

    def test_native_owner_is_declared_without_reassigning_guest_images(self):
        profile = load_product_profile()
        original = copy.deepcopy(profile)
        for provider in ('libmodlauncher.so', 'libalternate_host.so'):
            declaration = link_declaration(profile, provider)
            self.assertEqual(product_link_order(declaration)[0], provider)
            self.assertEqual(declaration['runtime_owner'], provider)
            self.assertEqual(profile, original)
            self.assertTrue(all(provider in r['dependencies'] for r in declaration['libraries'][1:]))
        with self.assertRaisesRegex(InputError, 'native-only'):
            link_declaration(profile, profile['runtime_owner'])
        with self.assertRaisesRegex(InputError, 'invalid'):
            link_declaration(profile, '../injected.so')
        declaration['libraries'][0]['dependencies'] = [profile['runtime_owner']]
        with self.assertRaisesRegex(InputError, 'cyclic'):
            product_link_order(declaration)

    @unittest.skipUnless(platform.machine() == 'aarch64' and os.environ.get('SR_LAUNCHER_TEST_REMOTE') == '1',
                         'AArch64 host and existing remote NDK linker required')
    def test_platform_loaded_window_preserves_native_data_permissions_and_guards(self):
        from armport.machine_paths import worker_toolchain_bin, worker_variant_dir
        from tools.sr_mod_object_build import remote
        with tempfile.TemporaryDirectory(prefix='sr-launcher-window-') as tmp:
            work = Path(tmp)
            for source, name in ((ROOT/'native/sr_runtime/sr_window.c','window.o'),
                                 (ROOT/'native/sr_runtime/tests/embedded_window_tests.c','test.o')):
                subprocess.run(['gcc','-D_GNU_SOURCE','-DSR_EMBEDDED_WINDOW','-fPIC','-O2','-mno-outline-atomics','-Wall','-Wextra','-Werror',
                    '-I'+str(ROOT/'native/sr_runtime'),'-c',str(source),'-o',str(work/name)],check=True,capture_output=True)
            # Supply the Android note used as the shared script's insertion point;
            # leave libc imports for the host loader, exercising real mmap/dlopen.
            (work/'reserve.S').write_text((ROOT/'native/sr_hook/sr_mod_window.S').read_text()+
                '\n.section .note.android.ident,"a",%note\n.p2align 2\n.long 0,0,0\n')
            subprocess.run(['gcc','-c',str(work/'reserve.S'),'-o',str(work/'reserve.o')],check=True,capture_output=True)
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive,mode='w') as tar:
                for name in ('window.o','test.o','reserve.o'):tar.add(work/name,arcname=name)
                tar.add(ROOT/'native/sr_hook/sr_mod_window.ld',arcname='window.ld')
            scratch = worker_variant_dir()+'/launcher-window-check'
            remote('mkdir -p '+shlex.quote(scratch)+' && cd '+shlex.quote(scratch)+' && tar -xf -',input=archive.getvalue())
            command = [worker_toolchain_bin()+'ld.lld','-shared','-z','separate-loadable-segments','-z','max-page-size=65536',
                       '-z','common-page-size=65536','-T','window.ld','window.o','test.o','reserve.o','-o','window.so']
            remote('cd '+shlex.quote(scratch)+' && '+shlex.join(command))
            library=work/'window.so'
            library.write_bytes(remote('cat '+shlex.quote(scratch+'/window.so')).stdout)
            self.assertLess(library.stat().st_size, 2*1024*1024)
            with library.open('rb') as stream:audit_embedded_window(ELFFile(stream))
            # Keep the 4 GiB reservation and intentional fault children in a subprocess.
            result=subprocess.run(['python3','-c',
                'import ctypes,resource,sys; resource.setrlimit(resource.RLIMIT_CORE,(0,0)); '
                'sys.exit(ctypes.CDLL(sys.argv[1]).embedded_window_test())',str(library)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            # Android does not promise the p_align load bias used by glibc.
            # Let the host loader choose a hardware-page-aligned bias too.
            data=bytearray(library.read_bytes())
            phoff=struct.unpack_from('<Q',data,32)[0]
            size,count=struct.unpack_from('<HH',data,54)
            for i in range(count):
                at=phoff+i*size
                if struct.unpack_from('<I',data,at)[0]==1:
                    struct.pack_into('<Q',data,at+48,4096)
            page_library=work/'page-aligned.so';page_library.write_bytes(data)
            for _ in range(4):
                result=subprocess.run(['python3','-c',
                    'import ctypes,resource,sys; resource.setrlimit(resource.RLIMIT_CORE,(0,0)); '
                    'sys.exit(ctypes.CDLL(sys.argv[1]).embedded_window_test())',str(page_library)],capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
