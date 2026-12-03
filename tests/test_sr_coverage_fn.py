from __future__ import annotations

import tempfile
import ctypes
import platform
import json
import struct
import unittest
import os
import shutil
import subprocess
from pathlib import Path

from armport.errors import InputError, ToolchainError
from armport.sr_coverage_fn import (
    coverage_artifact_identity,
    coverage_guided_inputs,
    instrument_coverage_source,
    SrCoverageUnavailable,
    retain_rejected_coverage_input,
    load_retained_coverage_input,
    SrCoverageCounters,
    SR_COVERAGE_BLOCK_BUDGET,
    SR_COVERAGE_BLOCK_BUDGET_SYMBOL,
)


class SrFunctionCoverageTests(unittest.TestCase):
    def test_batched_symbol_scan_matches_independent_object_reads(self):
        from armport.sr_coverage_fn import _coverage_symbols
        nm = shutil.which('aarch64-linux-gnu-nm')
        assembler = shutil.which('aarch64-linux-gnu-as')
        if nm is None or assembler is None:
            self.skipTest('AArch64 binutils unavailable')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, obj = root/'fixture.s', root/'fixture.o'
            source.write_text('.text\n.globl sr_f_defined\nsr_f_defined:\n'
                'bl sr_thunk_missing\nret\n.globl sr_fc_defined\nsr_fc_defined:\nret\n'
                '.data\n.globl sr_cov_counter\nsr_cov_counter:\n.word 0\n')
            subprocess.run([assembler, '-o', str(obj), str(source)], check=True,
                           capture_output=True)
            objects = []
            for index in range(205):
                path = root/('sr_object_%d.o' % index)
                os.link(obj, path)
                objects.append(path)
            for option in ('-u', '--defined-only'):
                expected = set()
                for path in objects:
                    result = subprocess.run([nm, option, str(path)], check=True,
                                            text=True, capture_output=True)
                    for line in result.stdout.splitlines():
                        fields = line.split()
                        if fields and fields[-1].startswith('sr_'):
                            if option == '-u' or fields[-1].startswith(('sr_f_', 'sr_fc_')):
                                expected.add(fields[-1])
                progress = []
                actual = _coverage_symbols(nm, objects, option, workers=3,
                    progress_callback=lambda done, total: progress.append((done, total)))
                self.assertEqual(actual, expected)
                self.assertEqual(progress, [(200, 205), (205, 205)])
            with self.assertRaises(ToolchainError):
                _coverage_symbols(nm, objects + [root/'missing.o'], '-u', workers=2)

    def test_scalar_edges_precede_costly_page_rejections_for_each_argument(self):
        from armport.sr_vectors import function_scalar_edge_indices, SR_FUNCTION_BOUNDED_SCALAR_EDGES
        edges = SR_FUNCTION_BOUNDED_SCALAR_EDGES
        for seed in (17, 0xffffffffffffffff):
            for reg in (2, 3):
                calls = []
                elapsed = [0.0]
                def execute(candidate):
                    calls.append(candidate)
                    elapsed[0] += 10.0
                    value = edges[(candidate.first_vector_index + reg - 1) % len(edges)]
                    return (0,) if value == 0 else SrCoverageUnavailable(6)
                result = coverage_guided_inputs(1, execute, vector_seed=seed,
                    initial_vector_indices=function_scalar_edge_indices('bounded-arguments-v1'),
                    budget_seconds=60, clock=lambda: elapsed[0])
                self.assertEqual(result.covered_blocks, (0,))
                self.assertEqual(len(result.selected), 1)
                self.assertTrue(all(c.writable_page_variant == 0 for c in calls))
                self.assertLessEqual(len(calls), 3)

    def test_scalar_edge_sweep_cannot_admit_unexecutable_inputs(self):
        result = coverage_guided_inputs(2, lambda _: SrCoverageUnavailable(6),
            vector_seed=17, initial_vector_indices=(0, 11, 10),
            max_batches=6, max_rejected_batches=3)
        self.assertFalse(result.selected)
        self.assertFalse(result.covered_blocks)
        self.assertEqual(result.uncovered_blocks, (0, 1))
        for indices in ((True,), (-1,), (1, 1), (2**64,)):
            with self.subTest(indices=indices), self.assertRaises(InputError):
                coverage_guided_inputs(1, lambda _: (0,), vector_seed=17,
                                      initial_vector_indices=indices)

    def test_resource_stop_counts_confirmations_across_duplicate_successes(self):
        elapsed = 0

        def execute(candidate):
            nonlocal elapsed
            if candidate.first_vector_index >= 4 and candidate.first_vector_index % 2 == 0:
                elapsed += 7
                return SrCoverageUnavailable(6)
            return (0,)

        settings = dict(vector_seed=17, batch_vectors=1, max_batches=20,
                        initial_vector_indices=tuple(range(1, 16)),
                        min_selected_batches=4, max_post_selection_rejected_batches=2,
                        budget_seconds=20, clock=lambda: elapsed)
        with self.assertRaisesRegex(InputError, 'deterministic search deadline exceeded'):
            coverage_guided_inputs(2, execute, stop_policy='deterministic-batches-v1', **settings)
        elapsed = 0
        result = coverage_guided_inputs(2, execute, stop_policy='deterministic-resource-batches-v2', **settings)
        self.assertEqual(elapsed, 14)
        self.assertEqual(result.attempted_batches, 7)
        self.assertEqual(result.rejected_batches, 2)
        self.assertEqual([b.first_vector_index for b in result.selected], [0, 1, 2, 3])
        self.assertEqual(result.uncovered_blocks, (1,))

    def test_resource_stop_requires_the_comparison_batch_floor(self):
        def execute(candidate):
            return (0,) if candidate.first_vector_index in (0, 3) else SrCoverageUnavailable(6)

        settings = dict(vector_seed=17, batch_vectors=1, initial_vector_indices=(1, 2, 3),
                        min_selected_batches=2, max_post_selection_rejected_batches=2,
                        stop_policy='deterministic-resource-batches-v2')
        with self.assertRaisesRegex(InputError, 'found 1/2 required comparison batches'):
            coverage_guided_inputs(2, execute, max_batches=3, **settings)
        result = coverage_guided_inputs(2, execute, max_batches=4, **settings)
        self.assertEqual([b.first_vector_index for b in result.selected], [0, 3])
        self.assertEqual(result.rejected_batches, 2)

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
            self.assertEqual(one['input_format'],'complete-gzip-v1')
            self.assertEqual(two['input_format'],'header-overlay-gzip-v1')
            self.assertEqual(load_retained_coverage_input(root/'one.json'),first)
            self.assertEqual(load_retained_coverage_input(root/'two.json'),second)
            self.assertEqual((root/'b00001.header.bin').stat().st_size,128)
            self.assertLess((root/'b00000.input.bin.gz').stat().st_size,len(first))
            third = bytearray(second);third[-1] ^= 1
            three = retain_rejected_coverage_input(root,2,third,templates)
            self.assertEqual(three['input_format'],'complete-gzip-v1')
            self.assertEqual(load_retained_coverage_input(root/'b00000.input.bin.gz'),first)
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
            return SrCoverageUnavailable(6) if len(calls) == 1 else (1,)
        guidance = coverage_guided_inputs(2,execute,vector_seed=17,batch_vectors=1,max_batches=5)
        self.assertGreaterEqual(guidance.rejected_batches,1)
        self.assertTrue(guidance.selected)
        self.assertNotIn(calls[0], guidance.selected)
        self.assertTrue(all(c in calls for c in guidance.selected))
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
        self.assertEqual(source.count("stp x11, x13, [sp, #-32]!"), 3)
        self.assertEqual(source.count("stp x16, x17, [sp, #16]"), 3)
        self.assertEqual(source.count("ldp x16, x17, [sp, #16]"), 3)
        self.assertEqual(source.count("ldp x11, x13, [sp], #32"), 3)
        self.assertNotIn(".hidden sr_cov_10000100", source)
        continuation = source.index("sr_fc_10000108:")
        counter = source.index("mrs x16, nzcv", continuation)
        body = source.index("b .Lg_0000010c", continuation)
        self.assertLess(continuation, counter)
        self.assertLess(counter, body)
        self.assertIn(".zero 12", source)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-as"), "requires AArch64 assembler")
    def test_coverage_relaxes_branches_after_counter_insertions(self):
        for transfer, inverse, byte_reach in (("b.eq", "b.ne", 1 << 20),
                                              ("tbz w1, #2,", "tbnz w1, #2,", 1 << 15)):
            with self.subTest(transfer=transfer), tempfile.TemporaryDirectory() as tmp:
                # The uninstrumented branch fits. The counter at 0x108
                # places the 0x10c target out of range.
                padding = ".quad " + ", ".join(["0"] * ((byte_reach-16)//8))
                original = self._source().replace(
                    "b .Lg_00000108", f"{transfer} .Lg_0000010c"
                ).replace("sr_fc_10000108:\n", f"sr_fc_10000108:\n{padding}\n")
                result, blocks = instrument_coverage_source(original, self._records(), entry_rvas=(0x108,))
                self.assertEqual([block.rva for block in blocks], [0x100, 0x108, 0x10c])
                self.assertIn(f"{inverse} .Lsr_cov_far_skip_", result)
                self.assertIn("cbnz w13, .Lsr_cov_", result)
                for name, assembly in (("original", original), ("coverage", result)):
                    path = Path(tmp) / (name + ".s")
                    path.write_text(assembly)
                    subprocess.run(["aarch64-linux-gnu-as", "-o", str(path.with_suffix(".o")),
                                    str(path)], check=True, capture_output=True)

    def test_missing_mapped_label_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "source labels"):
            instrument_coverage_source(
                self._source().replace(".Lg_0000010c:", ".Lwrong:"),
                self._records(),
            )

    def test_cpu_timeout_cannot_be_a_coverage_admission_result(self):
        with self.assertRaises(InputError):
            SrCoverageUnavailable(8, reason='local-coverage-cpu-budget')
        rejected = SrCoverageUnavailable(10, reason='local-coverage-block-budget')
        result = coverage_guided_inputs(3, lambda _: rejected, vector_seed=17,
            max_batches=4, stop_policy='deterministic-batches-v1')
        self.assertEqual(result.rejected_batches, 4)
        self.assertFalse(result.selected)
        self.assertFalse(result.covered_blocks)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 host required')
    def test_cold_condition_uses_final_reach_after_counters(self):
        from armport.sr_engine_labels import relax_cold_conditional_branches

        symbol = 'sr_f_10000100'
        target = '.Lsr_address_cold_00000100'
        records = [dict(function='fixture', symbol=symbol, guest_pc=0x10000000 + rva,
                        rva=rva, size=4, transfer='local') for rva in (0x100, 0x104)]
        for padding in (32000, 32752):
            with self.subTest(padding=padding), tempfile.TemporaryDirectory() as raw:
                body = ['.text', f'{symbol}:', '.Lg_00000100:', 'sr_region_guard_00000100:',
                        'nop', f'tbz x11, #0, {target}', f'.zero {padding}', '.Lg_00000104:',
                        'ret', f'{target}:', 'ret', '.section .sr_map,"a",%progbits']
                plain, count = relax_cold_conditional_branches(body, 0x10000100)
                self.assertEqual(count, 0)
                instrumented, _ = instrument_coverage_source('\n'.join(plain)+'\n', records)
                self.assertIn('sr_region_guard_00000100:\nnop\n', instrumented)
                if padding == 32000:
                    self.assertIn(f'tbz x11, #0, {target}\n', instrumented)
                else:
                    self.assertIn(f'b {target}\n', instrumented)
                    self.assertIn('tbnz x11, #0, .Lsr_far_cold_skip_', instrumented)
                path = Path(raw)/'source.s'
                path.write_text(instrumented)
                subprocess.run(['aarch64-linux-gnu-as', '-o', str(path.with_suffix('.o')), str(path)],
                               check=True, capture_output=True)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 host required')
    def test_native_block_budget_is_shared_exact_repeatable_and_reset_after_exhaustion(self):
        from armport.sr_target_fn import NativeFunctionTargetRunner, build_native_function_target
        from tools.sr_function_worker_canary import canaries
        # Native tail transfer into another instrumented owner must consume the
        # same budget. The finite owner also checks preservation of live NZCV.
        def source(rva, body):
            symbol = f'sr_f_{0x10000000+rva:08x}'
            record = dict(function=symbol, symbol=symbol, rva=rva,
                guest_pc=0x10000000+rva, size=4, transfer='local')
            return instrument_coverage_source(f'''.text
.globl {symbol}
{symbol}:
.Lg_{rva:08x}:
{body}
.section .sr_map,"a",%progbits
.word .Lg_{rva:08x} - {symbol}
.section .note.GNU-stack,"",%progbits
''', (record,))
        caller, caller_blocks = source(0x100, 'b sr_f_10000200')
        loop, loop_blocks = source(0x200, 'b .Lg_00000200')
        finite, finite_blocks = source(0x300, 'b.ne 1f\nmov w0, #42\nret\n1: mov w0, #99\nret')
        preserve_symbol = 'sr_f_10000400'
        preserve_record = dict(function=preserve_symbol, symbol=preserve_symbol,
            rva=0x400, guest_pc=0x10000400, size=4, transfer='local')
        preserve, preserve_blocks = instrument_coverage_source(f''' .text
.globl {preserve_symbol}
{preserve_symbol}:
movz x17, #0x5678
.Lg_00000400:
mov x0, x17
ret
.section .sr_map,"a",%progbits
.word .Lg_00000400 - {preserve_symbol}
.section .note.GNU-stack,"",%progbits
'''.lstrip(), (preserve_record,))
        # Set flags before entering the instrumented block; counters must not
        # change the conditional result or the non-scratch guest registers.
        finite = finite.replace('sr_f_10000300:\n', 'sr_f_10000300:\ncmp wzr, wzr\n')
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            assembly = root/'budget.S'
            assembly.write_text(caller+loop+finite+preserve)
            runner = NativeFunctionTargetRunner(build_native_function_target(root/'runner.so', extra_sources=(assembly,)))
            self.assertEqual(runner.coverage_block_budget_version, 1)
            library = runner._library
            entry = lambda name: ctypes.cast(getattr(library, name), ctypes.c_void_p).value
            counters = SrCoverageCounters(library, caller_blocks)
            loop_counters = SrCoverageCounters(library, loop_blocks)
            finite_counters = SrCoverageCounters(library, finite_blocks)
            preserve_counters = SrCoverageCounters(library, preserve_blocks)
            encoded = bytearray(next(b for name,b,_ in canaries() if name == 'return'))
            struct.pack_into('<I', encoded, 48, 1)
            # The small worker smoke fixture predates the 4 KiB guide reserve.
            stack_low = struct.unpack_from('<I', encoded, 96)[0]
            struct.pack_into('<I', encoded, 100, stack_low + 32768)
            pages_offset = struct.unpack_from('<I', encoded, 80)[0]
            for index in range(struct.unpack_from('<I', encoded, 52)[0]):
                offset = pages_offset + index * 16
                if struct.unpack_from('<I', encoded, offset)[0] == stack_low:
                    struct.pack_into('<I', encoded, offset+4, 32768)
            for timeout in (1_000_000, 2_000_000):
                counters.reset(); loop_counters.reset()
                result = runner.execute(encoded, function_entry=entry('sr_f_10000100'),
                    intercepts=(), coverage_cpu_budget_us=timeout)
                self.assertEqual((result.status, result.vector_runs), (10, 0))
                self.assertEqual(ctypes.c_uint32.in_dll(library, caller_blocks[0].counter_symbol).value, 1)
                self.assertEqual(ctypes.c_uint32.in_dll(library, loop_blocks[0].counter_symbol).value, SR_COVERAGE_BLOCK_BUDGET-1)
                self.assertEqual(ctypes.c_uint32.in_dll(library, SR_COVERAGE_BLOCK_BUDGET_SYMBOL).value, 0)
                finite_counters.reset()
                result = runner.execute(encoded, function_entry=entry('sr_f_10000300'),
                    intercepts=(), coverage_cpu_budget_us=timeout)
                self.assertEqual((result.status, result.vector_runs), (0, 1))
                self.assertEqual(result.results[0].final.core[0], 42)
                self.assertEqual(ctypes.c_uint32.in_dll(library, SR_COVERAGE_BLOCK_BUDGET_SYMBOL).value, SR_COVERAGE_BLOCK_BUDGET-1)
                # x17 is live translator metadata (the VFP lane map), not a
                # scratch register available to the coverage interceptor.
                preserve_counters.reset()
                result = runner.execute(encoded, function_entry=entry(preserve_symbol),
                    intercepts=(), coverage_cpu_budget_us=timeout)
                self.assertEqual((result.status, result.vector_runs), (0, 1))
                self.assertEqual(result.results[0].final.core[0], 0x5678)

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
