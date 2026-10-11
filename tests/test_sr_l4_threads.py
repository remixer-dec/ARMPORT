"""Independent creator/child logs: role admission must not choose permutations."""
import copy
import unittest

from armport.sr_l4_threads import thread_roles
from armport.sr_trace import TraceError


def log(child_ids=(91, 72), sizes=(32768, 131072)):
    rows = []
    sequences = {}
    def row(thread, name, *words, event=False):
        record = dict(thread=thread, sequence=sequences.get(thread, 0), name=name,
                      kind='event' if event else 'call', arguments=[dict(words=[w]) for w in words],
                      result=[0, 0])
        sequences[thread] = record['sequence']+1
        rows.append(record)
    row(11, 'onCreate.enter', event=True)
    row(11, 'onCreate.exit', event=True)
    row(22, 'AConfiguration_new')
    row(33, 'pthread_self')
    row(33, 'eglGetDisplay')
    row(44, 'gettimeofday')
    row(44, 'pthread_cond_timedwait')
    for semaphore, attributes, child, size in zip((128, 256), (512, 768), child_ids, sizes):
        row(22, 'sem_init', semaphore, 0, 0)
        row(22, 'pthread_attr_setstacksize', attributes, size)
        row(22, 'pthread_create', 1024, attributes, 4096, 2048)
        # Completion logging may put a woken wait before the child's POST log;
        # the zero-count semaphore's successful wait still proves causality.
        row(22, 'sem_wait', semaphore)
        row(child, 'sem_post', semaphore)
        row(child, 'usleep', 1000)
    row(4294967295, 'capture.mark', event=True)
    return rows


class L4ThreadAdmissionTests(unittest.TestCase):
    def test_semantic_creation_inputs_bind_distinct_children_despite_reversed_ids(self):
        roles, evidence = thread_roles(log())
        self.assertEqual(roles['semaphore_child_stack_32768'], 91)
        self.assertEqual(roles['semaphore_child_stack_131072'], 72)
        self.assertEqual(len(roles), 7)
        self.assertEqual(evidence['semaphore_child_stack_32768']['parent_thread'], 22)

    def test_generalizes_to_other_sizes_and_thread_ordinals(self):
        roles, _ = thread_roles(log((501, 301), (98304, 262144)))
        self.assertEqual(roles['semaphore_child_stack_98304'], 501)
        self.assertEqual(roles['semaphore_child_stack_262144'], 301)

    def test_nonzero_initial_semaphore_cannot_prove_child_post_needed(self):
        rows = log()
        next(r for r in rows if r['name']=='sem_init')['arguments'][2]['words'] = [1]
        with self.assertRaisesRegex(TraceError, 'invalid semaphore'):
            thread_roles(rows)

    def test_extra_poster_or_create_cannot_be_resolved_by_candidate_success(self):
        for name in ('sem_post', 'pthread_create'):
            rows = log()
            rows.append(copy.deepcopy(next(r for r in rows if r['name']==name)))
            with self.subTest(name=name), self.assertRaises(TraceError):
                thread_roles(rows)

    def test_indistinguishable_child_contracts_reject(self):
        with self.assertRaisesRegex(TraceError, 'ambiguous role'):
            thread_roles(log(sizes=(32768,32768)))

    def test_unmapped_thread_and_mixed_controller_cannot_be_dropped(self):
        for thread in (123,4294967295):
            rows = log()
            rows.append(dict(thread=thread,sequence=1,name='unrelated',kind='call',arguments=[],result=[0,0]))
            with self.subTest(thread=thread), self.assertRaises(TraceError):
                thread_roles(rows)
