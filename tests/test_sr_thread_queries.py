"""Semaphore, thread attribute, aligned heap, dlerror and sigsuspend contracts."""
import platform
import tempfile
import unittest
from pathlib import Path

from armport.sr_marshal import build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('dlerror', 'memalign', 'sem_getvalue', 'sem_timedwait', 'sem_trywait',
           'pthread_attr_getdetachstate', 'pthread_attr_getstack', 'pthread_getattr_np', 'sigsuspend')


class SrThreadQueryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sr-thread-queries-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ledger = import_ledger(self.root, SYMBOLS)
        self.entries = [e for e in self.ledger['entries'] if e['kind'] == 'import']

    def test_every_function_has_a_runtime_operation(self):
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(self.entries)]}
        plan = build_marshal_plan(self.ledger, thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(SYMBOLS))

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_results(self):
        run_sr_marshal_linux_gate(self.root/'native', contract_entries=self.entries,
                                  contract_fixture=Path('native/sr_marshal/tests/thread_query_tests.c'))
        self.assertIn('THREAD_QUERIES decision=PASS', (self.root/'native/contract-native.log').read_text())


if __name__ == '__main__':
    unittest.main()
