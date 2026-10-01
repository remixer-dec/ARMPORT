import pickle
import struct
import tracemalloc
import unittest
from dataclasses import FrozenInstanceError, replace

from armport.errors import InputError
from armport.sr_memory_delta import PackedMemoryDelta, validate_memory_delta
from armport.sr_verify_fn import parse_function_output
import armport.sr_verify_fn as fn


def output(changes):
    count = len(changes) // 8
    result = fn._RESULT_PREFIX.pack(0, 0, 0, 0, 0) + fn._OBSERVATION.pack(
        *(0,)*20, bytes(256), 6, 0, 0, 1, 0xFFFFFFFF, 0x14001004, 0, count, 0, 0)
    end = 96 + len(result)
    return fn._OUTPUT_HEADER.pack(fn.SR_FUNCTION_OUTPUT_MAGIC, 1, 96,
        end+len(changes), 0, 1, 0, count, 1, 96, end, end, 0, 0, 0, 0,
        1000, 0, 0, 0, 0, 0, 0) + result + changes


class PackedMemoryDeltaTests(unittest.TestCase):
    def test_tuple_equality_slices_indexes_and_pickle_preserve_semantic_values(self):
        values = ((0, 255), (7, 0), (0xFFFFFFFF, 128))
        wire = b''.join(struct.pack('<IB3x', *x) for x in values)
        packed = PackedMemoryDelta(wire)
        self.assertEqual(packed, values)
        self.assertEqual(values, packed)
        self.assertEqual(packed[-1], values[-1])
        self.assertEqual(packed[1:], values[1:])
        self.assertIs(packed[1:]._wire.obj, wire)
        self.assertEqual(packed[::-1], values[::-1])
        self.assertEqual(packed[2:1], ())
        self.assertEqual(pickle.loads(pickle.dumps(packed)), values)
        self.assertEqual(hash(packed), hash(values))
        self.assertNotEqual(packed, list(values))
        with self.assertRaises(IndexError): packed[3]
        with self.assertRaises(FrozenInstanceError): packed._wire = memoryview(b'')

    def test_ignored_wire_padding_does_not_change_equality_or_canonical_observation_bytes(self):
        canonical = output(struct.pack('<IB3x', 12, 7))
        padded = canonical[:-3] + b'abc'
        left, right = parse_function_output(canonical), parse_function_output(padded)
        self.assertEqual(left, right)
        tuple_final = replace(left.results[0].final, memory_delta=((12, 7),))
        self.assertEqual(tuple_final, right.results[0].final)
        self.assertEqual(tuple_final.to_bytes(), right.results[0].final.to_bytes())

    def test_mutability_truncation_duplicate_and_descending_addresses_fail_closed(self):
        for wire in (bytearray(8), memoryview(bytearray(8)).toreadonly(), b'x',
                     memoryview(bytes(16))[::2], memoryview(bytes(8)).cast('I'),
                     struct.pack('<IB3xIB3x', 1, 2, 1, 3),
                     struct.pack('<IB3xIB3x', 2, 2, 1, 3)):
            with self.subTest(kind=type(wire).__name__):
                with self.assertRaises(InputError): PackedMemoryDelta(wire)
        for value in (((1, 0), (1, 1)), ((2, 0), (1, 1)), ((1, 256),), [(1, 0)]):
            with self.assertRaises(InputError): validate_memory_delta(value, 'test')
        with self.assertRaises(InputError):
            parse_function_output(output(struct.pack('<IB3xIB3x', 2, 2, 1, 3)))

    def test_event_and_final_deltas_validate_separately_even_when_global_addresses_repeat(self):
        changes = struct.pack('<IB3xIB3x', 12, 7, 12, 9)
        result = fn._RESULT_PREFIX.pack(0, 0, 0, 1, 1) + fn._OBSERVATION.pack(
            *(0,)*20, bytes(256), 6, 0, 0, 1, 0xFFFFFFFF, 0x14001004, 1, 1, 0, 0)
        event = fn._EVENT.pack(0, 0, 1, 0x14002000, 0x14001004,
            0, 0, 0, 0, 0x20000000, 0, bytes(64), 0, 1)
        changes_start = 96 + len(result) + len(event)
        raw = fn._OUTPUT_HEADER.pack(fn.SR_FUNCTION_OUTPUT_MAGIC, 1, 96,
            changes_start+len(changes), 0, 1, 1, 2, 1, 96, 96+len(result),
            changes_start, 0, 0, 0, 0, 1000, 0, 0, 0, 0, 0, 0) + result + event + changes
        parsed = parse_function_output(raw).results[0]
        self.assertEqual(parsed.events[0].memory_delta, ((12, 7),))
        self.assertEqual(parsed.final.memory_delta, ((12, 9),))
        corrupted = bytearray(raw)
        struct.pack_into('<I', corrupted, 96+len(result)+116, 3)
        with self.assertRaises(InputError): parse_function_output(corrupted)

    def test_parser_snapshots_mutable_input_and_retains_only_packed_changes(self):
        raw = bytearray(output(struct.pack('<IB3x', 12, 7)))
        result = parse_function_output(raw)
        raw[-4] = 99
        self.assertEqual(result.results[0].final.memory_delta, ((12, 7),))
        self.assertIsInstance(result.results[0].final.memory_delta, PackedMemoryDelta)

    def test_large_validated_delta_uses_constant_auxiliary_memory(self):
        raw = output(b''.join(struct.pack('<IB3x', i, i % 256) for i in range(100000)))
        tracemalloc.start()
        try:
            result = parse_function_output(raw)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(result.results[0].final.memory_delta), 100000)
        self.assertLess(peak, 128*1024)

    def test_first_difference_keeps_exact_byte_values_without_expanding_the_delta(self):
        from tools.sr_function_pilot_run import first_comparison_difference
        def result(value):
            return parse_function_output(output(struct.pack('<IB3xIB3x', 12, 7, 20, value)))
        diagnostic = first_comparison_difference(result(9), result(10))
        self.assertEqual(diagnostic['field'], 'final.memory_delta')
        self.assertEqual(diagnostic['memory_difference'], dict(
            index=1, reference=(20, 9), target=(20, 10)))
