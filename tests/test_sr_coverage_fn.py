from __future__ import annotations

import tempfile
import json
import struct
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_coverage_fn import (
    coverage_artifact_identity,
    coverage_guided_inputs,
    instrument_coverage_source,
    SrCoverageUnavailable,
    retain_rejected_coverage_input,
    load_retained_coverage_input,
)


class SrFunctionCoverageTests(unittest.TestCase):
    def test_rejected_inputs_retain_exact_bytes_with_one_copy_of_shared_pages(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw);templates = {}
            first = bytearray(128)+bytearray(b'page'*16384)
            struct.pack_into('<I',first,12,len(first))
            one = retain_rejected_coverage_input(root,0,first,templates)
            (root/'one.json').write_text(json.dumps(one))
            second = bytearray(first);struct.pack_into('<Q',second,64,91)
            two = retain_rejected_coverage_input(root,1,second,templates)
            (root/'two.json').write_text(json.dumps(two))
            self.assertEqual(one['input_format'],'complete')
            self.assertEqual(two['input_format'],'header-overlay-v1')
            self.assertEqual(load_retained_coverage_input(root/'one.json'),first)
            self.assertEqual(load_retained_coverage_input(root/'two.json'),second)
            self.assertEqual(sum(p.stat().st_size for p in root.glob('*.bin')),len(first)+128)
            third = bytearray(second);third[-1] ^= 1
            three = retain_rejected_coverage_input(root,2,third,templates)
            self.assertEqual(three['input_format'],'complete')
            self.assertEqual((root/'b00000.input.bin').read_bytes(),first)
            for bad in ({**two,'input_base':'../b00000.input.bin'},
                        {**two,'input_header':'/outside'}, {'input_format':'unknown'}):
                (root/'bad.json').write_text(json.dumps(bad))
                with self.assertRaises(InputError):load_retained_coverage_input(root/'bad.json')
            (root/'b00001.header.bin').write_bytes(b'truncated')
            with self.assertRaises(InputError):load_retained_coverage_input(root/'two.json')

    def test_rejected_original_arm_input_never_contributes_coverage_or_selection(self):
        calls = []
        def execute(candidate):
            calls.append(candidate)
            return SrCoverageUnavailable(6) if candidate.first_vector_index == 0 else (1,)
        guidance = coverage_guided_inputs(2,execute,vector_seed=17,batch_vectors=1,max_batches=2)
        self.assertEqual(guidance.rejected_batches,1)
        self.assertEqual([c.first_vector_index for c in calls],[0,1])
        self.assertEqual(guidance.selected,(calls[1],))
        self.assertEqual(guidance.covered_blocks,(1,))
        self.assertEqual(guidance.uncovered_blocks,(0,))

    def test_all_rejected_inputs_are_bounded_and_never_become_successes(self):
        guidance = coverage_guided_inputs(3,lambda c:SrCoverageUnavailable(5),
                                         vector_seed=17,batch_vectors=1,max_batches=7)
        self.assertEqual(guidance.rejected_batches,7)
        self.assertFalse(guidance.selected)
        self.assertFalse(guidance.covered_blocks)
        self.assertEqual(guidance.uncovered_blocks,(0,1,2))
        for status in (True,0,7):
            with self.assertRaises(InputError):SrCoverageUnavailable(status)

    def _records(self):
        return tuple(
            {
                "function": "fixture:function",
                "symbol": "sr_f_10000100",
                "rva": rva,
                "guest_pc": 0x1000_0000 + rva,
                "size": 4,
                "transfer": transfer,
            }
            for rva, transfer in (
                (0x100, "template"),
                (0x104, "template"),
                (0x108, "local"),
                (0x10C, "template"),
            )
        )

    def _source(self):
        return """.arch armv8-a
.text
.globl sr_f_10000100
sr_f_10000100:
b .Lg_00000100
.Lg_00000100:
mov w0, w0
.Lge_00000100:
.Lg_00000104:
b .Lg_00000108
.Lge_00000104:
.Lg_00000108:
.globl sr_fc_10000108
sr_fc_10000108:
b .Lg_0000010c
.Lge_00000108:
.Lg_0000010c:
ret
.Lge_0000010c:
.size sr_f_10000100, .-sr_f_10000100
.section .sr_map,"a",%progbits
.word .Lg_00000100 - sr_f_10000100
.word .Lg_00000104 - sr_f_10000100
.word .Lg_00000108 - sr_f_10000100
.word .Lg_0000010c - sr_f_10000100
.section .note.GNU-stack,"",%progbits
"""

    def test_instruments_only_conservative_block_leaders(self) -> None:
        source, blocks = instrument_coverage_source(
            self._source(), self._records(), entry_rvas=(0x100, 0x108),
        )
        self.assertEqual([item.rva for item in blocks], [0x100, 0x108, 0x10C])
        self.assertEqual(source.count("mrs x16, nzcv"), 3)
        self.assertEqual(source.count("msr nzcv, x16"), 3)
        self.assertNotIn(".hidden sr_cov_10000100", source)
        continuation = source.index("sr_fc_10000108:")
        counter = source.index("mrs x16, nzcv", continuation)
        body = source.index("b .Lg_0000010c", continuation)
        self.assertLess(continuation, counter)
        self.assertLess(counter, body)
        self.assertIn(".zero 12", source)

    def test_missing_mapped_label_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "source labels"):
            instrument_coverage_source(
                self._source().replace(".Lg_0000010c:", ".Lwrong:"),
                self._records(),
            )

    def test_guidance_is_deterministic_and_retains_only_coverage_gains(self) -> None:
        base = 0x1234_5678_9ABC_DEF0

        def execute(candidate):
            values = {0}
            changed = candidate.vector_seed ^ base
            if changed & 1:
                values.add(1)
            if changed & (1 << 7):
                values.add(2)
            return values

        first = coverage_guided_inputs(
            4, execute, vector_seed=base, budget_seconds=10, max_batches=20,
        )
        second = coverage_guided_inputs(
            4, execute, vector_seed=base, budget_seconds=10, max_batches=20,
        )
        self.assertEqual(first.selected, second.selected)
        self.assertEqual(first.covered_blocks, (0, 1, 2))
        self.assertEqual(first.uncovered_blocks, (3,))
        self.assertEqual(len(first.selected), 3)
        self.assertGreater(first.attempted_batches, len(first.selected))

    def test_artifact_identity_binds_completed_image_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "coverage.so"
            image.write_bytes(b"first")
            first = coverage_artifact_identity(
                library="fixture", functions=1, blocks=3, image=image,
            )
            image.write_bytes(b"other")
            second = coverage_artifact_identity(
                library="fixture", functions=1, blocks=3, image=image,
            )
        self.assertNotEqual(first, second)

    def test_parallel_waves_preserve_canonical_selection_and_bound_launches(self) -> None:
        base = 17
        def execute(candidate):
            changed = candidate.vector_seed ^ base
            return {0} | ({1} if changed & 1 else set()) | ({2} if changed & 128 else set())
        calls = []
        def execute_many(wave):
            calls.append(tuple(wave))
            return tuple(execute(candidate) for candidate in wave)
        serial = coverage_guided_inputs(4, execute, vector_seed=base, max_batches=20)
        parallel = coverage_guided_inputs(4, execute, vector_seed=base, max_batches=20,
            execute_many=execute_many, execution_window=4)
        self.assertEqual(parallel.selected, serial.selected)
        self.assertEqual(parallel.covered_blocks, serial.covered_blocks)
        self.assertEqual(parallel.uncovered_blocks, serial.uncovered_blocks)
        self.assertEqual(parallel.attempted_batches, sum(map(len, calls)))
        self.assertEqual(parallel.attempted_batches, 20)
        self.assertEqual(len(calls[0]), 1)
        self.assertTrue(all(len(wave) <= 4 for wave in calls))

    def test_parallel_wave_surplus_failure_and_malformed_results_fail_closed(self) -> None:
        for mode in ("short", "invalid", "failure"):
            calls = []
            def execute_many(wave):
                calls.append(tuple(wave))
                if len(calls) == 1:
                    return ((0,),)
                if mode == "failure":
                    from armport.errors import InputError
                    raise InputError("native execution failed")
                values = [(1,)] * len(wave)
                if mode == "short": return values[:-1]
                values[-1] = (2,)  # Invalid surplus after the first result would finish coverage.
                return values
            with self.subTest(mode=mode), self.assertRaises(InputError):
                coverage_guided_inputs(2, lambda candidate:(), vector_seed=17,
                    execute_many=execute_many, execution_window=4)
        with self.assertRaises(InputError):
            coverage_guided_inputs(2, lambda candidate:(), vector_seed=17, execution_window=4)


if __name__ == "__main__":
    unittest.main()
