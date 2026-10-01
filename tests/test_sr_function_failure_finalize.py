import json
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json,write_jsonl
from tools.sr_function_pilot_failure_finalize import finalize_failure


class FailureFinalizeTests(unittest.TestCase):
    def test_killed_native_shard_is_incomplete_and_never_joins_successful_cohort(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);run=root/'run';plan=root/'plan';guard=root/'guard'
            for p in (run,plan,guard):p.mkdir()
            records=[dict(function_id=f'f{i}',library='game') for i in range(3)]
            write_jsonl(plan/'pilot-functions.jsonl',records)
            write_json(plan/'pilot-summary.json',dict(scope='all_s_tier',artifact_identity='fixture'))
            contract=dict(test=True);write_json(run/'input-contract.json',contract)
            write_json(guard/'storage-summary.json',dict(reason='INTERRUPTED',exit_code=130,elapsed_seconds=1))
            for i in range(3):(run/'shards'/f'f{i+1:05d}').mkdir(parents=True)
            first=run/'shards/f00001'
            write_json(first/'pilot-summary.json',dict(decision='PASS'))
            write_jsonl(first/'pilot-evidence.jsonl',[dict(records[0],input_contract=contract,exact_pcs=10,
                                                         vectors=1,event_differences=0)])
            stopped=run/'shards/f00003'
            write_json(stopped/'pilot-summary.json',dict(decision='FAIL',failure=dict(stage='coverage_target',status=6)))
            result=finalize_failure(run,plan,guard)
            self.assertEqual(result['decision'],'FAIL')
            self.assertFalse(result['predeclared_cohort_completed'])
            self.assertEqual(result['functions_completed'],1)
            self.assertEqual(result['incomplete_shards'],1)
            self.assertEqual(result['stopped_at'],'f2')
            self.assertEqual(result['failure']['status'],6)
            self.assertFalse((run/'shards/f00002/pilot-summary.json').exists())
            with self.assertRaises(InputError):finalize_failure(run,plan,guard)

    def test_live_or_completed_noninterrupted_guard_never_allows_finalization(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);run=root/'run';guard=root/'guard'
            run.mkdir();guard.mkdir()
            write_json(guard/'storage-summary.json',dict(reason='RUNNING',exit_code=None))
            with self.assertRaises(InputError):finalize_failure(run,root/'absent-plan',guard)
            self.assertFalse((run/'pilot-summary.json').exists())
