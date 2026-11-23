"""Release emission paths remain bound when qualification reuses construction."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import tree_identity, write_json
from armport.sr_module import translated_emission_identity


class ReleaseEmissionCheckTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-as") and shutil.which("aarch64-linux-gnu-ld"),
                         "AArch64 assembler and linker required")
    def test_reused_construction_requires_same_options_and_exact_emission_path(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
                sys, 'path', [str(Path(__file__).resolve().parents[1]/'tools'), *sys.path]):
            import sr_release_emission_check as release
            root = Path(temporary)
            construction, qualification = root/'construction', root/'qualification'
            directory = construction/'emission-1'/'fixture'
            support = directory.with_name('support')
            directory.mkdir(parents=True)
            support.mkdir()
            qualification.mkdir()
            config = dict(libraries=[dict(name='fixture')], emissions=['emission-1'])
            write_json(construction/'construction-config.json', config)
            write_json(construction/'construction-status.json', dict(decision='PASS'))
            write_json(qualification/'qualification-config.json',
                       dict(config, construction_root=str(construction)))
            write_json(qualification/'qualification-status.json',
                       dict(decision='PASS', through='campaign'))
            write_json(directory/'emit-summary.json', dict(decision='PASS', functions=1,
                private_call_frame_policy='decoded-continuation-closure-v2',
                engine_lowering=dict(version='region-v2'), peephole=dict(version='v2')))
            (support/'emit-summary.json').write_bytes((directory/'emit-summary.json').read_bytes())
            module = root/'build-config.json'
            profile_path = root/'profile.json'
            profile = dict(schema='armport_sr_product_v1', runtime_owner='native.so',
                boundary_owner='native.so', boundary_base=65536, lookup_owners=[],
                libraries=[dict(name='native.so', tag='native', dependencies=[], android_libraries=[])],
                images=[dict(name='game', owner='native.so', guest_base=0x10000000),
                        dict(name='support', owner='native.so', guest_base=0x14000000)])
            write_json(profile_path, profile)

            def write_module(emit_dir):
                write_json(module, dict(schema='armport_sr_c5_build_config_v2',
                    prelink_dir='prelinked', boundary_ledger='boundary.json', thunk_kit='thunks',
                    build_id='fixture', product_profile=str(profile_path),
                    images=dict(game=dict(emit_dir=str(emit_dir), source='game.so', srimg='game.srimg'),
                                support=dict(emit_dir=str(support), source='support.so', srimg='support.srimg'))))

            write_module(directory)
            kit = root/'kit'
            linked = kit/'libraries'/'native_so'/'translated.o'
            linked.parent.mkdir(parents=True)
            obj = directory/'functions'/'sr_f_fixture.o'
            obj.parent.mkdir()
            support_obj = support/'functions'/'sr_f_support.o'
            support_obj.parent.mkdir()

            def assemble(path, immediate):
                symbol = path.stem
                subprocess.run(["aarch64-linux-gnu-as", "-o", str(path), "-"], input=f"""
.text
.global {symbol}
.type {symbol}, %function
{symbol}:
    mov w0, #{immediate}
    b sr_f_external
.size {symbol}, .-{symbol}
""", text=True, check=True, capture_output=True)

            def partial_link(path):
                subprocess.run(["aarch64-linux-gnu-ld", "-r", "-o", str(linked),
                                str(path), str(support_obj)],
                               check=True, capture_output=True)

            assemble(support_obj, 3)
            assemble(obj, 1)
            partial_link(obj)
            original_object = obj.read_bytes()

            def write_manifest():
                write_json(kit/'manifest.json', dict(schema='armport_sr_c5_link_kit_v1',
                    libraries=['native.so'], product=profile,
                    artifact_identity=tree_identity(kit, exclude=("manifest.json",)),
                    translated_emission_identities={
                        'game': translated_emission_identity(directory, [obj]),
                        'support': translated_emission_identity(support, [support_obj]),
                    }))

            write_manifest()
            args = argparse.Namespace(qualification=qualification, build_config=module,
                link_kit=kit, engine_lowering='region-v2', range_optimizer='v2', workers=1)
            self.assertEqual(release.check(args)['functions'], 2)
            wrong_library = kit/'libraries'/'fixture'/'translated.o'
            wrong_library.parent.mkdir()
            linked.rename(wrong_library)
            write_manifest()
            with self.assertRaisesRegex(InputError, 'translated objects do not match the configured images'):
                release.check(args)
            wrong_library.rename(linked)
            write_manifest()
            assemble(obj, 2)
            with self.assertRaisesRegex(InputError, 'emission object bytes differ'):
                release.check(args)
            partial_link(obj)
            obj.write_bytes(original_object)
            write_manifest()
            with self.assertRaisesRegex(InputError, r'resized=0 changed=1'):
                release.check(args)
            partial_link(obj)
            write_manifest()
            for changed, message in (
                    (dict(config, guest_optimizations=['stack-alignment']), 'configuration differs'),
                    (dict(config, emissions=['emission-2']), 'configuration differs')):
                write_json(qualification/'qualification-config.json',
                           dict(changed, construction_root=str(construction)))
                with self.subTest(config=changed), self.assertRaisesRegex(InputError,message):
                    release.check(args)
            write_json(qualification/'qualification-config.json',
                       dict(config, construction_root=str(construction)))
            write_module(construction/'emission-2'/'fixture')
            with self.assertRaisesRegex(InputError,'links .* not '):
                release.check(args)
            write_module(directory)
            write_json(construction/'construction-status.json',dict(decision='STOP'))
            with self.assertRaisesRegex(InputError,'construction did not pass'):
                release.check(args)
