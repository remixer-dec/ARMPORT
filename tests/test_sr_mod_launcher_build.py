"""Product coordinates retain source ISA tags in the native host binding."""
import unittest
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
from tools.sr_mod_launcher_build import binding_header, freeze_hook_sources


class SrModLauncherBindingTests(unittest.TestCase):
    def test_frozen_hook_bundle_compiles_without_repository_header_fallback(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as archive:
            freeze_hook_sources(archive)
        data.seek(0)
        with tempfile.TemporaryDirectory(prefix='sr-hook-source-bundle-') as temporary:
            root = Path(temporary)
            with tarfile.open(fileobj=data, mode='r') as archive:
                archive.extractall(root, filter='data')
            self.assertTrue((root/'sr_fp_status_asm.h').is_file())
            result = subprocess.run(['gcc', '-march=armv8-a', '-I', str(root), '-c',
                str(root/'sr_hook_trampoline.S'), '-o', str(root/'hook.o')], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def plan(self):
        return dict(hook_map_entries=2, guest_image_regions=[dict(offset=0, size=65536, writable=False)])

    def entries(self):
        return dict(map=[dict(guest=0x10000100, arm32_offset=0x100, arm64_offset=0x700, isa='arm'),
                         dict(guest=0x10000201, arm32_offset=0x200, arm64_offset=0x900, isa='thumb')])

    def test_arm_and_thumb_share_base_without_rewriting_entry_keys(self):
        header = binding_header(self.plan(), self.entries())
        self.assertIn('sr_product_guest_base = 0x10000000;', header)
        self.assertIn('{0x10000201, 0x900}', header)

    def test_second_image_shape_has_independent_coordinates(self):
        entries = self.entries()
        for entry in entries['map']: entry['guest'] += 0x20000
        self.assertIn('sr_product_guest_base = 0x10020000;', binding_header(self.plan(), entries))

    def test_inconsistent_source_isa_rejects(self):
        entries = self.entries(); entries['map'][1]['isa'] = 'arm'
        with self.assertRaisesRegex(ValueError, 'ISA_TAG'): binding_header(self.plan(), entries)

    def test_multiple_image_bases_reject(self):
        entries = self.entries(); entries['map'][1]['guest'] += 0x20000
        with self.assertRaisesRegex(ValueError, 'UNIQUE_PRODUCT_GUEST_BASE'): binding_header(self.plan(), entries)

    def test_duplicate_or_incomplete_entries_reject(self):
        entries = self.entries(); entries['map'][1] = entries['map'][0]
        with self.assertRaisesRegex(ValueError, 'ENTRY_MAP'): binding_header(self.plan(), entries)

    def test_overlapping_image_regions_reject(self):
        plan = self.plan(); plan['guest_image_regions'].append(dict(offset=100, size=200, writable=True))
        with self.assertRaisesRegex(ValueError, 'REGIONS_OVERLAP'): binding_header(plan, self.entries())

    def test_call_only_import_catalog_is_separate_from_hook_entries(self):
        rows=[dict(source_guest=0x10000300,target_guest=0x800080,host_offset=0x4000)]
        header=binding_header(self.plan(),self.entries(),rows)
        self.assertIn('sr_product_import_call_count = 1;',header)
        self.assertIn('{0x10000300, 0x800080, 0x4000}',header)
        for field,value in (('source_guest',0x10000100),('source_guest',0x10000301),('target_guest',0x800081)):
            with self.subTest(field=field,value=value):
                changed=[dict(rows[0],**{field:value})]
                with self.assertRaisesRegex(ValueError,'IMPORT_CALL_MAP'):binding_header(self.plan(),self.entries(),changed)

    def test_creation_query_uses_existing_entry_and_proved_arm32_fields(self):
        contract=dict(guest=0x10000100,host_offset=0x700,activity_offset=12,
                      ready_offset=116,status_offset=88,source_object_bytes=164)
        header=binding_header(self.plan(),self.entries(),activity_startup=contract)
        self.assertIn('sr_product_activity_startup{0x10000100, 0x700, 0xc, 0x74, 0x58, 0xa4}',header)
        for field,value in (('guest',0x10000201),('host_offset',0x704),('ready_offset',88),
                            ('source_object_bytes',112)):
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'ACTIVITY_STARTUP'):
                binding_header(self.plan(),self.entries(),activity_startup=dict(contract,**{field:value}))


if __name__ == '__main__': unittest.main()
