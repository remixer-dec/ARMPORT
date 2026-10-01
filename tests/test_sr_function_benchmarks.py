from __future__ import annotations

from argparse import Namespace
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_json
from tools import sr_function_worker_benchmark as worker
from tools.sr_function_cache_benchmark import sample_ordinals


class FakeClient:
    def __init__(self):
        self.count,self.max_concurrency = 4,4
        self.calls = []
        self.cache_store = self

    def snapshot(self):
        return {}

    def _request_recoverable(self,method,path,value=None):
        self.calls.append((method,path,value))
        if method=='POST':
            self.count = value['worker_count']
        if path.endswith('capabilities'):
            self.max_concurrency = self.count
            return dict(limits=dict(max_concurrency=self.count))
        return dict(worker_count=self.count,max_admissible_workers=8)


class SrFunctionBenchmarkTests(unittest.TestCase):
    def test_presets_and_static_sample_reject_duplicates_and_near_misses(self):
        self.assertEqual(worker.presets('2,4,8'),(2,4,8))
        self.assertEqual(sample_ordinals('82,83,274'),(81,82,273))
        for raw in ('','3','4,4','8,no','0'):
            with self.assertRaises(InputError):
                worker.presets(raw)
        for raw in ('','0','82,82','no'):
            with self.assertRaises(InputError):
                sample_ordinals(raw)

    def run_benchmark(self,root,fail_count=None):
        args = Namespace(presets='2,4,8,10',repeats=2,limit=12,start=0,
                         function_workers=1,cache_read_policy='reuse',auth_token_env='BENCH_TOKEN',
                         cache_max_mib=512,cache_reserve_mib=1024,
                         output_dir=root,no_remote_progress=True)
        client = FakeClient()
        context = dict(client=client,plan_summary=dict(pilot=dict(exact_pc=dict(numerator=100))),
                       pilot_records=[dict(library='fixture',function_id=f'f{i}') for i in range(12)],
                       candidates={('fixture',f'f{i}'):SimpleNamespace(library='fixture',exact_pc_values=(i,i+1))
                                   for i in range(12)})
        observed = []
        def run(args,state):
            observed.append((args.workers,args.cache_read_policy,args.function_workers))
            passed = args.workers!=fail_count
            write_json(args.output_dir/'pilot-summary.json',dict(decision='PASS' if passed else 'FAIL',
                functions_completed=12 if passed else 2,vectors=12,cache_hits=0,cache_read_policy='fresh',
                elapsed_seconds=10/args.workers,scheduling=dict(jobs=24)))
            return 0 if passed else 2
        with patch.dict('os.environ',BENCH_TOKEN='fixture'),patch.object(worker.pilot,'load_pilot_context',return_value=context),patch.object(worker.pilot,'run_pilot',side_effect=run):
            code = worker.benchmark(args)
        summary = json.loads((root/'worker-benchmark-summary.json').read_text())
        return code,summary,client,observed

    def test_uncached_rounds_reverse_order_and_restore_original_count(self):
        with tempfile.TemporaryDirectory() as raw:
            code,summary,client,observed = self.run_benchmark(Path(raw)/'run')
        self.assertEqual(code,0)
        self.assertEqual([row[0] for row in observed],[2,4,8,8,4,2])
        self.assertTrue(all(row[1]=='fresh' for row in observed))
        self.assertEqual(client.count,4)
        self.assertEqual(summary['best_workers'],8)
        self.assertEqual(len(summary['excluded']),2)
        self.assertEqual(summary['exact_pc_promotion']['numerator'],0)
        self.assertEqual(summary['exact_pc_promotion']['denominator'],13)

    def test_first_failed_gate_stops_before_next_preset(self):
        with tempfile.TemporaryDirectory() as raw:
            code,summary,client,observed = self.run_benchmark(Path(raw)/'run',4)
        self.assertEqual(code,2)
        self.assertEqual(summary['decision'],'FAIL')
        self.assertEqual([row[0] for row in observed],[2,4])
        self.assertEqual(client.count,4)
        self.assertIsNone(summary['best_workers'])

    def test_startup_failure_is_terminal_and_cannot_overwrite_previous_result(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)/'run'
            name = 'worker-benchmark-summary.json'
            self.assertEqual(worker.startup_failure(root,name,InputError('capability connection refused')),2)
            path = root/name
            original = path.read_bytes()
            summary = json.loads(original)
            self.assertEqual(summary['guest_jobs_started'],0)
            self.assertEqual(summary['decision'],'FAIL')
            with self.assertRaisesRegex(InputError,'original bytes preserved'):
                worker.startup_failure(root,name,InputError('later failure'))
            self.assertEqual(path.read_bytes(),original)
