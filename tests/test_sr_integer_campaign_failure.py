import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_json
from tools import sr_integer_campaign_failure as retain


class IntegerCampaignFailureTests(unittest.TestCase):
    def setup_input(self, root):
        run = root/'run'
        run.mkdir()
        write_json(run/'qualification-plan.json', dict(
            phase='campaign', instances=4, shards=2, vectors=256, exact_pc_denominator=4))
        cases = tuple(SimpleNamespace(
            accepted_pc_count=1, vector_count=64,
            template_instance=SimpleNamespace(library='fixture.so'),
            form_key={'base_mnemonic': 'add'}, oracle_instance=lambda: 'instance',
        ) for _ in range(4))
        return run, cases

    def test_retains_only_the_failed_boundary_with_zero_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run, cases = self.setup_input(root)
            args = ['retain', '--run', str(run), '--census', 'frozen-census',
                    '--completed-instances', '2', '--max-output-bytes', '4096',
                    '--reason', 'WORKER_EXECUTION_FAILURE', '-o', str(root/'failure')]
            with patch.object(sys, 'argv', args), \
                 patch.object(retain, 'build_integer_qualification_plan', return_value=SimpleNamespace(cases=cases)), \
                 patch.object(retain, 'shard_integer_cases', return_value=(cases[:2], cases[2:])), \
                 patch.object(retain, '_integer_pages', return_value=()), \
                 patch.object(retain, 'encode_oracle_batch', return_value=b'input') as encode:
                retain.main()
            summary = json.loads((root/'failure/failure-summary.json').read_text())
            self.assertEqual(summary['failed_shard'], 2)
            self.assertEqual(summary['exact_pc'], {'numerator': 0, 'denominator': 4})
            self.assertFalse(summary['native_replay_performed'])
            self.assertEqual((root/'failure/failure-input.bin').read_bytes(), b'input')
            self.assertEqual(encode.call_args.kwargs['max_output_bytes'], 4096)

    def test_non_boundary_counter_does_not_publish_an_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run, cases = self.setup_input(root)
            args = ['retain', '--run', str(run), '--census', 'frozen-census',
                    '--completed-instances', '1', '--reason', 'FAIL', '-o', str(root/'failure')]
            with patch.object(sys, 'argv', args), \
                 patch.object(retain, 'build_integer_qualification_plan', return_value=SimpleNamespace(cases=cases)), \
                 patch.object(retain, 'shard_integer_cases', return_value=(cases[:2], cases[2:])):
                with self.assertRaisesRegex(InputError, 'shard boundary'):
                    retain.main()
            self.assertFalse((root/'failure').exists())


if __name__ == '__main__':
    unittest.main()
