"""Page reconstruction and engine ownership failure boundaries."""
import unittest

from armport.mproj_unicorn_resources import (
    _OwnedEngine, _engine_attempt, UnicornMeasurements,
)


class MemoryEngine:
    def __init__(self):
        self.data = bytearray(4 * 4096)
        self.hooks = {}
        self.serial = 0

    def mem_write(self, address, data):
        self.data[address:address + len(data)] = data

    def mem_read(self, address, size):
        return self.data[address:address + size]

    def hook_add(self, kind, callback, *args, **kwargs):
        self.serial += 1
        self.hooks[self.serial] = callback
        return self.serial

    def hook_del(self, handle):
        del self.hooks[handle]


class UnicornLifecycleTests(unittest.TestCase):
    def test_engine_budget_collects_without_per_unit_collection(self):
        from unittest.mock import patch
        from armport.mproj_emulator import MprojUnicornBoundaryRunner
        runner = MprojUnicornBoundaryRunner.__new__(MprojUnicornBoundaryRunner)
        runner.measurements = UnicornMeasurements()
        runner._attempt_engines = []
        runner._gc_engine_budget = 2
        with patch.object(runner.measurements, 'collect') as collect:
            for _ in range(5):
                runner._own_engine(MemoryEngine())
                runner._attempt_engines.clear()
            self.assertEqual(collect.call_count, 2)

    def test_dirty_reads_reset_recipe_changes_and_overlay_removal(self):
        raw = MemoryEngine()
        metrics = UnicornMeasurements()
        engine = _OwnedEngine(raw, metrics)
        start, base = 13, bytes(i % 251 for i in range(15000))
        engine.restore(start, base)
        engine.dirty_pages.clear()
        self.assertIs(engine.logical_read(start, base), base)
        self.assertEqual(metrics.counts['readback_bytes'], 0)
        # Host writes, cross-page writes, same-value stores, overlapping writes.
        for address, data in ((4095, b'abcd'), (4097, b'efgh'), (8193, base[8180:8183])):
            engine.mem_write(address, data)
        self.assertEqual(engine.logical_read(start, base), bytes(raw.mem_read(start, len(base))))
        self.assertLess(metrics.counts['readback_bytes'], len(base))
        engine.restore(start, base)
        engine.dirty_pages.clear()
        self.assertEqual(raw.mem_read(start, len(base)), base)
        # A new recipe must replace a page that was never written by the guest.
        changed = b'new' + base[3:]
        engine.restore(start, changed)
        engine.dirty_pages.clear()
        self.assertEqual(raw.mem_read(start, len(base)), changed)
        engine.mem_write(start + 20, b'overlay')
        engine.restore(start, changed)
        engine.dirty_pages.clear()
        self.assertEqual(engine.logical_read(start, changed), changed)

    def test_callback_host_writes_are_tracked_and_hooks_release_on_failure(self):
        for failure in ('setup', 'callback', 'capture', None):
            raw = MemoryEngine()

            class Runner:
                measurements = UnicornMeasurements()
                reset = False

                def reset_unit_execution_state(self):
                    self.reset = True

                @_engine_attempt
                def run(self):
                    engine = _OwnedEngine(raw, self.measurements)
                    self._attempt_engines.append(engine)

                    def callback(uc):
                        uc.mem_write(4095, b'abcd')
                        if failure == 'callback':
                            raise RuntimeError('callback')

                    handle = engine.hook_add(1, callback)
                    if failure == 'setup':
                        raise RuntimeError('setup')
                    raw.hooks[handle](raw)
                    self.pages = set(engine.dirty_pages)
                    if failure == 'capture':
                        raise KeyboardInterrupt()
                    return engine

            runner = Runner()
            if failure:
                with self.assertRaises((RuntimeError, KeyboardInterrupt)):
                    runner.run()
                self.assertTrue(runner.reset)
            else:
                runner.run()
                self.assertEqual(runner.pages, {0, 1})
            self.assertFalse(raw.hooks)
            self.assertIsNone(runner._attempt_engines)

    def test_unknown_baseline_restores_all_bytes(self):
        raw = MemoryEngine()
        raw.data[:] = b'\xff' * len(raw.data)
        engine = _OwnedEngine(raw, UnicornMeasurements())
        engine.restore(17, b'\x00' * 9000)
        self.assertEqual(raw.mem_read(17, 9000), bytes(9000))
        self.assertEqual(raw.data[16], 255)
