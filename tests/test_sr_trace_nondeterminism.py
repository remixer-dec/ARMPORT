"""Source output variation must never conceal a candidate input/control fault."""
import copy
import tempfile
import unittest
from pathlib import Path

from armport.io import stable_digest, write_json
from armport.sr_replay import build_alignment_replay, compare_traces
from armport.sr_replay_trace import buffer_record, write_trace
from armport.sr_trace import TraceError
from armport.sr_trace_nondeterminism import build_output_mask
from tests.fixtures.sr_replay_fixture import meta, plan, record


class SrTraceNondeterminismTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plan = plan([meta(0, 'observe', ['int32']), meta(1, 'other', []),
                          meta(2, 'copy', ['gptr(inout,bytes)']),
                          meta(3, 'allocate', [], 'gptr(inout,object)')])
        self.plan_path = self.root/'plan.json'
        write_json(self.plan_path, self.plan)

    def freeze(self, first, second):
        self.sources = [self.root/f'source-{i}.trace' for i in (1, 2)]
        for path, rows in zip(self.sources, (first, second)):
            write_trace(path, self.plan, rows)
        self.mask = build_output_mask(self.plan_path, self.sources, scenario='M1')
        self.mask_path = self.root/'mask.json'
        write_json(self.mask_path, self.mask)

    def compare(self, rows, *, masked=True):
        candidate = self.root/f'candidate-{len(list(self.root.glob("candidate-*")))}.trace'
        write_trace(candidate, self.plan, rows)
        return compare_traces(self.plan_path, self.sources[0], candidate,
                              output_mask_path=self.mask_path if masked else None)

    def test_source_observed_outputs_generalize_but_strict_default_still_fails(self):
        a = record('observe', 0, words=[[7]], classes=['int32'], result=[11, 0])
        b = copy.deepcopy(a); b['result'][0] = 12; b['errno'] = 5
        self.freeze([a], [b])
        c = copy.deepcopy(a); c['result'][0] = 30; c['errno'] = 9
        self.assertEqual(self.compare([c])['decision'], 'PASS')
        self.assertEqual(self.compare([c], masked=False)['decision'], 'FAIL')
        c['arguments'][0]['words'][0] = 8
        self.assertEqual(self.compare([c])['first_divergence']['reason'], 'arguments')

    def test_changed_source_inputs_do_not_establish_output_masks(self):
        a = record('observe', 0, words=[[7]], classes=['int32'], result=[11, 0])
        b = copy.deepcopy(a); b['arguments'][0]['words'][0] = 8; b['result'][0] = 12
        self.freeze([a], [b])
        self.assertEqual(self.mask['fields'], {})

    def test_unobserved_errno_and_result_words_are_checked(self):
        a = record('observe', 0, words=[[7]], classes=['int32'])
        b = copy.deepcopy(a); b['result'][0] = 12
        self.freeze([a], [b])
        c = copy.deepcopy(b); c['errno'] = 9
        self.assertEqual(self.compare([c])['first_divergence']['reason'], 'errno')

    def test_post_contents_only_preserve_pre_contents_and_extent(self):
        a = record('copy', 0, words=[[100]], classes=['gptr(inout,bytes)'])
        a['buffers'] = [buffer_record(0, 'pre', b'input'), buffer_record(0, 'post', b'abc')]
        b = copy.deepcopy(a); b['buffers'][1] = buffer_record(0, 'post', b'xyz')
        self.freeze([a], [b])
        self.assertEqual(self.compare([b])['decision'], 'PASS')
        for phase, data in [('post', b'longer'), ('pre', b'fault')]:
            c = copy.deepcopy(b); c['buffers'][phase == 'post'] = buffer_record(0, phase, data)
            self.assertEqual(self.compare([c])['first_divergence']['reason'], 'buffers')

    def test_call_order_missing_records_and_events_cannot_be_masked(self):
        a = record('observe', 0, words=[[7]], classes=['int32'])
        b = copy.deepcopy(a); b['result'][0] = 1
        tail = record('other', 1)
        self.freeze([a, tail], [b, tail])
        self.assertEqual(self.compare([b])['first_divergence']['reason'], 'missing_record')
        self.assertEqual(self.compare([record('other', 0), tail])['first_divergence']['reason'], 'call_order')

    def test_alignment_loss_never_resynchronizes_mask_derivation(self):
        a = record('observe', 1, words=[[7]], classes=['int32'])
        b = copy.deepcopy(a); b['result'][0] = 1
        self.freeze([record('other', 0), a],
                    [record('observe', 0, words=[[7]], classes=['int32']), b])
        self.assertEqual(self.mask['fields'], {})
        self.assertEqual(self.mask['alignment_reason_counts'], {'call_order': 1})

    def test_pointer_results_keep_alias_and_null_contracts(self):
        a = record('allocate', 0, result=[100, 0], returned='gptr(inout,object)')
        use = record('copy', 1, words=[[100]], classes=['gptr(inout,bytes)'])
        b = copy.deepcopy(a); b['result'][0] = 200
        used = copy.deepcopy(use); used['arguments'][0]['words'][0] = 200
        self.freeze([a, use], [b, used])
        self.assertEqual(self.mask['fields'], {})
        self.assertEqual(self.compare([b, used])['decision'], 'PASS')
        used['arguments'][0]['words'][0] = 300
        self.assertEqual(self.compare([b, used])['first_divergence']['reason'], 'pointer_alias')
        b['result'][0] = 0
        self.assertEqual(self.compare([b, used])['first_divergence']['reason'], 'pointer_alias')

    def test_forged_mask_and_changed_sources_fail_closed(self):
        a = record('observe', 0, words=[[7]], classes=['int32'])
        self.freeze([a], [a])
        changed = copy.deepcopy(self.mask)
        changed['fields'] = {'observe': dict(result_words=[0], errno=True, post_buffers=[])}
        changed['mask_id'] = stable_digest({k: v for k, v in changed.items() if k != 'mask_id'})
        write_json(self.mask_path, changed)
        with self.assertRaisesRegex(TraceError, 'MASK_BINDING'):
            self.compare([a])
        write_json(self.mask_path, self.mask)
        self.sources[1].write_bytes(self.sources[1].read_bytes()[:-1])
        with self.assertRaises(TraceError):
            self.compare([a])

    def test_failed_captures_and_identical_paths_reject(self):
        a = record('other', 0); a['flags'] = 1
        p = self.root/'bad.trace'; write_trace(p, self.plan, [a])
        with self.assertRaisesRegex(TraceError, 'MASK_SOURCES'):
            build_output_mask(self.plan_path, [p, p], scenario='M1')
        q = self.root/'other.trace'; q.write_bytes(p.read_bytes())
        with self.assertRaisesRegex(TraceError, 'CAPTURE'):
            build_output_mask(self.plan_path, [p, q], scenario='M1')

    def test_optional_replay_admits_only_source_scope_after_alignment_need(self):
        self.plan = plan([meta(0, 'getpid', []), meta(1, 'getuid', [])])
        write_json(self.plan_path, self.plan)
        a = record('getpid', 0, result=[17, 0])
        b = copy.deepcopy(a); b['result'][0] = 23
        stable = record('getuid', 1, result=[42, 0])
        self.freeze([a, stable], [b, stable])
        def replay(symbols, needed=True):
            return build_alignment_replay(self.plan_path, self.sources[0], symbols,
                output_mask_path=self.mask_path, alignment_required=needed)
        admitted = replay(['getpid'])
        self.assertEqual(admitted['decision'], 'READY')
        self.assertEqual(admitted['l4_scope']['eligible_imports'], ['getpid'])
        self.assertEqual(admitted['replay_plan_id'], stable_digest(
            {k: v for k, v in admitted.items() if k != 'replay_plan_id'}))
        for symbols in (['getuid'], ['onCreate.enter'], ['getpid', 'getuid']):
            with self.assertRaisesRegex(TraceError, 'REPLAY_SCOPE'):
                replay(symbols)
        for symbols, needed in ((['getpid'], False), ([], True)):
            with self.assertRaisesRegex(TraceError, 'REPLAY_NEED'):
                replay(symbols, needed)
