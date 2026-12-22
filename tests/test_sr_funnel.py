import io
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from armport.cli import main
from armport.errors import InputError
from armport.io import read_json, read_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_boundary import BoundaryImage, build_boundary_ledger, survey_boundary_imports
from armport.sr_funnel import run_static_funnel
from elftools.elf.elffile import ELFFile

from tests.sr_filesystem import ample_disk


class SrFunnelTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        # The stage cache keeps a 2 GiB disk reserve; these tests store a few
        # kilobytes and must not depend on the host's free space.
        free = patch('armport.sr_work_cache.shutil.disk_usage', ample_disk)
        free.start()
        self.addCleanup(free.stop)
        if not all(shutil.which(name) for name in ('arm-linux-gnueabihf-as', 'arm-linux-gnueabihf-ld')):
            self.skipTest('ARM binutils required for independent shared ELF fixture')
        asm = self.root/'source.s'
        asm.write_text('''.syntax unified
.arm
.text
.global entry
.type entry,%function
entry:
push {r4,lr}
mov r0,#4
bl malloc
bl mystery_api
pop {r4,pc}
.size entry,.-entry
.section .note.GNU-stack,"",%progbits
''')
        obj, self.source = self.root/'source.o', self.root/'libsurvey.so'
        subprocess.run(['arm-linux-gnueabihf-as', '-march=armv7-a', str(asm), '-o', str(obj)], check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', str(obj), '-o', str(self.source)], check=True, capture_output=True)
        self.images = [BoundaryImage('libsurvey.so', self.source)]

    def reporter(self, **_):
        return ProgressReporter(server='')

    def test_unknown_import_is_accounted_and_release_construction_still_rejects_it(self):
        report = survey_boundary_imports(self.images)
        self.assertEqual(report['decision'], 'ACCOUNTED')
        self.assertEqual(report['accounted_imports'], report['total_imports'])
        records = {row['symbol']: row for row in report['records']}
        self.assertEqual(records['mystery_api']['status'], 'PROTOTYPE_REQUIRED')
        self.assertEqual(records['malloc']['category'], 'HLE_NATIVE')
        with self.assertRaisesRegex(InputError, 'SR_BOUNDARY_PROTOTYPE_MISSING'):
            build_boundary_ledger(self.images)

    def test_funnel_reaches_source_census_with_unknown_import_and_without_native_activity(self):
        output = self.root/'survey'
        before = self.source.read_bytes()
        result = run_static_funnel(self.source, output, reporter=self.reporter(), cache_root=self.root/'cache')
        self.assertEqual(result['decision'], 'SURVEY_COMPLETE')
        self.assertGreater(result['census']['counts']['mapped_pcs'], 0)
        self.assertEqual(result['census']['counts']['unknown_or_undecodable'], 0)
        self.assertEqual(result['imports']['undeclared_imports'], 1)
        self.assertFalse(result['startup']['native_activity'])
        self.assertEqual(result['execution'], 'NOT_RUN')
        self.assertEqual(result['exact_pc_promotion']['status'], 'UNMEASURED')
        self.assertEqual(self.source.read_bytes(), before)
        self.assertTrue(result['cache']['accessed'])
        replay = self.root/'restored'
        with patch('armport.sr_funnel.scan_elf', side_effect=AssertionError('expected static cache hit')):
            repeated = run_static_funnel(self.source, replay, reporter=self.reporter(),
                                         cache_root=self.root/'cache')
        self.assertEqual(repeated['cache']['hits'], 1)
        for name in ('functions.jsonl.gz', 'census/instances.jsonl.gz', 'census/census-summary.json'):
            self.assertEqual((output/name).read_bytes(), (replay/name).read_bytes())
        self.assertTrue(list(read_jsonl(output/'functions.jsonl.gz')))
        self.assertEqual(read_json(output/'progress.json')['completed_stages'], 5)
        human = (output/'README.md').read_text()
        self.assertIn('mystery_api', (output/'boundary-survey.json').read_text())
        self.assertNotIn('sha256', human)
        self.assertIn('Verified exact-PC promotion is unmeasured', human)

    def test_failure_keeps_incomplete_packets_and_never_publishes_success(self):
        output = self.root/'failed'
        with patch('armport.sr_funnel.scan_elf', side_effect=InputError('decode input invalid')):
            with self.assertRaisesRegex(InputError, 'decode input invalid'):
                run_static_funnel(self.source, output, reporter=self.reporter(), cache_root=self.root/'cache')
        self.assertEqual(read_json(output/'funnel-report.json')['decision'], 'STOP')
        self.assertTrue((output/'functions.incomplete.jsonl.gz').is_file())
        self.assertFalse((output/'functions.jsonl.gz').exists())
        self.assertFalse((output/'census').exists())
        with self.assertRaisesRegex(InputError, 'fresh output'):
            run_static_funnel(self.source, output, reporter=self.reporter(), cache_root=self.root/'cache')

    def test_cli_runtime_reference_recovers_independently_proved_runtime_code(self):
        # Unreachable code is admitted only after exact runtime object replay,
        # rather than inferred from a successful instruction decode.
        assembly = self.root/'runtime.s'
        assembly.write_text('.syntax unified\n.arm\n.text\n.global add_one\n'
                            '.type add_one,%function\nadd_one:\nbx lr\nadd r0,r0,#1\n'
                            'add r1,r1,#2\nadd r2,r2,#3\nbx lr\n'
                            '.size add_one,.-add_one\n')
        reference, source = self.root/'runtime.o', self.root/'linked.so'
        subprocess.run(['arm-linux-gnueabihf-as', '-march=armv7-a', str(assembly), '-o', str(reference)],
                       check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', str(reference), '-o', str(source)],
                       check=True, capture_output=True)
        with source.open('rb') as stream:
            source_section = ELFFile(stream).get_section_index('.text')
        with reference.open('rb') as stream:
            reference_section = ELFFile(stream).get_section_index('.text')
        archive, matches = self.root/'runtime.a', self.root/'matches.jsonl'
        subprocess.run(['ar', 'rcs', str(archive), str(reference)], check=True, capture_output=True)
        matches.write_text(json.dumps(dict(section_index=source_section, section_offset=0,
            matches=[dict(member='runtime.o', reference_section=reference_section, reference_offset=0,
                          size=20, symbol='add_one', mode='arm')]))+'\n')
        output = self.root/'runtime-survey'
        with patch('armport.sr_funnel.ProgressReporter', side_effect=self.reporter), redirect_stdout(io.StringIO()):
            code = main(['sr', 'funnel', str(source), '--workers', '1',
                         '--runtime-reference', str(archive), str(matches), '--cache-root', str(self.root/'cache'), '-o', str(output)])
        self.assertEqual(code, 0)
        packets = list(read_jsonl(output/'functions.jsonl.gz'))
        self.assertEqual(len(packets), 1)
        self.assertIn(dict(offset=4, size=16, kind='code', evidence='runtime_object_mapping_code'),
                      packets[0]['extraction_evidence']['regions'])
        self.assertEqual(read_json(output/'funnel-report.json')['census']['counts']['mapped_pcs'], 5)
        # A changed unreachable instruction must not inherit the old object proof.
        with source.open('rb') as stream:
            offset = int(ELFFile(stream).get_section_by_name('.text')['sh_offset'])
        changed = bytearray(source.read_bytes())
        changed[offset+8] ^= 1
        source.write_bytes(changed)
        rejected_output = self.root/'changed-runtime-survey'
        with patch('armport.sr_funnel.ProgressReporter', side_effect=self.reporter), redirect_stdout(io.StringIO()):
            code = main(['sr', 'funnel', str(source), '--workers', '1',
                         '--runtime-reference', str(archive), str(matches), '--cache-root', str(self.root/'cache'), '-o', str(rejected_output)])
        self.assertEqual(code, 0)
        packets = list(read_jsonl(rejected_output/'functions.jsonl.gz'))
        self.assertNotIn('runtime_object_mapping_code',
                         [region['evidence'] for region in packets[0]['extraction_evidence']['regions']])

    def test_untranslated_function_blocks_the_next_stage(self):
        # Capstone cannot decode the reachable word, so the function is rejected.
        assembly = self.root/'gap.s'
        assembly.write_text('.syntax unified\n.arm\n.text\n.global good, bad\n'
                            '.type good,%function\ngood:\nbx lr\n.size good,.-good\n'
                            '.type bad,%function\nbad:\n.inst 0xf7f0f0f0\nbx lr\n.size bad,.-bad\n')
        reference, source = self.root/'gap.o', self.root/'gap.so'
        subprocess.run(['arm-linux-gnueabihf-as', '-march=armv7-a', str(assembly), '-o', str(reference)],
                       check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', str(reference), '-o', str(source)],
                       check=True, capture_output=True)
        output = self.root/'gap-survey'
        report = run_static_funnel(source, output, reporter=self.reporter(), cache_root=self.root/'cache')
        self.assertEqual(report['decision'], 'UNTRANSLATED_CODE')
        self.assertEqual([row['name'] for row in report['untranslated']], ['bad'])
        self.assertIn('`bad`', (output/'README.md').read_text())
        report = run_static_funnel(source, self.root/'gap-accepted', reporter=self.reporter(),
                                   cache_root=self.root/'cache', accepted_untranslated=('bad',))
        self.assertEqual(report['decision'], 'SURVEY_COMPLETE')
        self.assertEqual([(row['name'], row['accepted']) for row in report['untranslated']], [('bad', True)])

    def test_cli_summary_omits_hashes_and_preserves_unknown_counts(self):
        with patch('armport.sr_funnel.ProgressReporter', side_effect=self.reporter), redirect_stdout(io.StringIO()) as captured:
            code = main(['sr', 'funnel', str(self.source), '--cache-root', str(self.root/'cache'), '-o', str(self.root/'cli')])
        self.assertEqual(code, 0)
        self.assertIn('imports=2/2 undeclared=1', captured.getvalue())
        self.assertNotIn('sha256', captured.getvalue())

    def test_cross_image_export_resolves_unknown_without_inventing_a_prototype(self):
        inventories = {'libsurvey.so': ({'new_api'}, set(), set()),
                       'other.so': (set(), set(), {'new_api'})}
        (self.root/'other.so').write_bytes(self.source.read_bytes())
        with patch('armport.sr_boundary._dynamic_symbols', side_effect=lambda path: inventories[path.name]):
            report = survey_boundary_imports([*self.images, BoundaryImage('other.so', self.root/'other.so')])
        self.assertEqual(report['undeclared_imports'], 0)
        self.assertEqual(report['records'][0]['category'], 'G2G')


if __name__ == '__main__':
    unittest.main()
