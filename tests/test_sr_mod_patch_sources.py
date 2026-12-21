"""Public-package input isolation and fail-closed target binding."""
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import sr_mod_patch_sources as pipeline
from tests.test_sr_mod_patch_declarations import public_patch


class SrModPatchSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sr-public-patch-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.package = self.root/'package'
        self.package.mkdir()
        (self.package/'arbitrary.c').write_text('#include "mod_api.h"\n')
        (self.package/'helpers.hpp').write_text('// Package-owned helper\n')
        self.game = self.root/'source.so'
        self.game.write_bytes(b'original source fixture')
        self.config = dict(package_root=str(self.package), sources=['arbitrary.c'],
                           game_source=str(self.game), game_library='libIndependent.so')

    def run_pipeline(self, config, output, dependency=None):
        graph, _, _ = public_patch(c=True)
        calls = []
        def remote(command, **kwargs):
            calls.append(command)
            if command.endswith('cat public-patch-inputs.d'):
                return SimpleNamespace(stdout=(dependency or
                    'armport_patch_contract: arbitrary.c modsdk/mod_api.h helpers.hpp\n').encode())
            return SimpleNamespace(stdout=json.dumps(graph).encode())
        with patch.object(pipeline, 'remote', side_effect=remote), \
                patch.object(pipeline, '_Elf') as elf, \
                patch('armport.progress_reporting.ProgressReporter.report'):
            elf.return_value.read.return_value = bytes(4)
            report = pipeline.extract(config, output)
        return report, calls

    def test_arbitrary_c_package_freezes_only_public_sdk_and_owned_inputs(self):
        output = self.root/'accepted'
        report, calls = self.run_pipeline(self.config, output)
        with tarfile.open(output/'original-source-inputs.tar') as archive:
            self.assertEqual(set(archive.getnames()), {'arbitrary.c', 'helpers.hpp', 'modsdk/mod_api.h'})
        compiler = next(command for command in calls if '-ast-dump=json' in command)
        self.assertIn('-x c -std=c11', compiler)
        self.assertIn('-Imodsdk', compiler)
        self.assertNotIn('-ast-dump-filter', compiler)
        self.assertNotIn('builtin', compiler)
        self.assertEqual(report['decision'], 'EXTRACTED_AWAITING_QUALIFICATION')
        self.assertFalse(report['game_verified'])
        self.assertEqual(report['promotion'], 0)

    def test_outside_inputs_and_sdk_shadowing_reject_before_remote_execution(self):
        (self.root/'external.hpp').write_text('// Outside package\n')
        cases = [dict(sources=['../external.hpp']), dict(include_dirs=['..'])]
        for index, change in enumerate(cases):
            with patch.object(pipeline, 'remote') as remote, self.assertRaisesRegex(ValueError, 'PATH_NOT_OWNED'):
                pipeline.extract({**self.config, **change}, self.root/('bad-path-'+str(index)))
            remote.assert_not_called()
        (self.package/'mod_api.h').write_text('// Counterfeit SDK\n')
        with patch.object(pipeline, 'remote') as remote, self.assertRaisesRegex(ValueError, 'SDK_SHADOWING'):
            pipeline.extract(self.config, self.root/'shadowed')
        remote.assert_not_called()
        (self.package/'mod_api.h').unlink()
        (self.package/'leaked.hpp').symlink_to(self.root/'external.hpp')
        with patch.object(pipeline, 'remote') as remote, self.assertRaisesRegex(ValueError, 'PATH_NOT_OWNED'):
            pipeline.extract(self.config, self.root/'symlink')
        remote.assert_not_called()

    def test_package_cannot_bind_a_patch_to_an_unrelated_game_library(self):
        output = self.root/'wrong-game'
        with self.assertRaisesRegex(ValueError, 'PATCH_TARGET_LIBRARY_NOT_BOUND'):
            self.run_pipeline({**self.config, 'game_library':'libDifferent.so'}, output)
        report = json.loads((output/'patch-buffers.json').read_text())
        self.assertEqual(report['decision'], 'STOP')
        self.assertEqual(report['declarations'], [])
        self.assertEqual(report['promotion'], 0)

    def test_relative_include_escape_cannot_read_unfrozen_framework_headers(self):
        output = self.root/'include-escape'
        with self.assertRaisesRegex(ValueError, 'UNFROZEN_INCLUDE_DENIED'):
            self.run_pipeline(self.config, output,
                'armport_patch_contract: arbitrary.c modsdk/mod_api.h ../modframework/runtime.h\n')
        report = json.loads((output/'patch-buffers.json').read_text())
        self.assertEqual(report['decision'], 'STOP')
        self.assertEqual(report['declarations'], [])

    def test_platform_includes_are_limited_to_ndk_system_and_resource_headers(self):
        bin_dir = '/ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/'
        root = Path(bin_dir).parent
        with patch.object(pipeline, 'worker_toolchain_bin', lambda: bin_dir):
            self.check_platform_headers(root)

    def check_platform_headers(self, root):
        self.assertTrue(pipeline.platform_header(str(root/'sysroot/usr/include/stdint.h')))
        self.assertTrue(pipeline.platform_header(str(root/'lib64/clang/14.0.6/include/stddef.h')))
        self.assertFalse(pipeline.platform_header('/usr/include/stdint.h'))
        self.assertFalse(pipeline.platform_header(str(root/'modframework/runtime.h')))
        self.assertFalse(pipeline.platform_header(str(root/'sysroot/usr/include/../../private.h')))

    def test_same_named_records_without_the_staged_public_sdk_do_not_admit(self):
        output = self.root/'counterfeit-sdk'
        with self.assertRaisesRegex(ValueError, 'PUBLIC_PACKAGE_SDK_HEADER_REQUIRED'):
            self.run_pipeline(self.config, output, 'armport_patch_contract: arbitrary.c helpers.hpp\n')
        report = json.loads((output/'patch-buffers.json').read_text())
        self.assertEqual(report['decision'], 'STOP')
        self.assertEqual(report['declarations'], [])


if __name__ == '__main__':
    unittest.main()
