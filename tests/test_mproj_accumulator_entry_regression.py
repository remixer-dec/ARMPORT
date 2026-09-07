"""Entry accumulator provenance across unrelated flag/control effects."""

import struct
import unittest

from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import GUEST_DATA_BASE, _folded_accumulator_input
from armport.mproj_fp_semantics import (
    MPROJ_FP_ORDERED_ACCUMULATES_VERSION,
    MPROJ_FP_SEMANTICS_VERSION,
    mproj_fp_semantics_version,
)
from tests.test_milestone_r import MilestoneRTests


class AccumulatorEntryRegressionTests(unittest.TestCase):
    @staticmethod
    def _effect(mnemonic, names):
        return {
            "side": "arm32_source", "mnemonic": mnemonic,
            "register_reads": list(names if mnemonic.startswith("vmla") else names[1:]),
            "register_writes": [names[0]],
            "operands": [{"type": "register", "name": name} for name in names],
        }

    @staticmethod
    def _binary(opcode, destination, left, right, *, double=False):
        return (opcode | (int(double) << 22) | destination | (left << 5)
                | (right << 16)).to_bytes(4, "little")

    def test_computed_accumulator_is_consumed_in_execution_order(self):
        runner = MilestoneRTests("test_expanded_accumulates_execute_arm32_against_aarch64")
        for double, prefix, names, arm_add, arm_accumulate in (
            (False, "f32", ("s8", "s14", "s16"), "084a37ee", "084a07ee"),
            (True, "f64", ("d8", "d10", "d12"), "0c8b3aee", "0c8b0aee"),
        ):
            with self.subTest(precision=prefix):
                width, fmt = (8, "<d") if double else (4, "<f")
                vector = bytearray(256)
                for name, value in zip(names[1:], (2.0, 3.0), strict=True):
                    start = int(name[1:]) * width
                    vector[start:start + width] = struct.pack(fmt, value)
                add = self._binary(0x1E202800, 4, 22, 23, double=double)
                accumulate = (
                    self._binary(0x1E200800, 24, 22, 23, double=double)
                    + self._binary(0x1E202800, 4, 4, 24, double=double)
                )
                source, cache = runner._run_synthetic_fp_unit(
                    source_code=bytes.fromhex(arm_add + arm_accumulate * 2 + "1eff2fe1"),
                    cache_code=add + accumulate * 2 + bytes.fromhex("c0035fd6"),
                    effects=(self._effect("vadd." + prefix, names),
                             self._effect("vmla." + prefix, names),
                             self._effect("vmla." + prefix, names)),
                    vector_image=bytes(vector),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(source.vector_image[8 * width:9 * width], struct.pack(fmt, 17.0))

    def test_loaded_operand_requires_its_proved_native_definition(self):
        runner = MilestoneRTests("test_expanded_accumulates_execute_arm32_against_aarch64")
        load = {
            "side": "arm32_source", "mnemonic": "vldr",
            "register_reads": ["r1"], "register_writes": ["s8"],
            "operands": [
                {"type": "register", "name": "s8"},
                {"type": "memory", "base": "r1", "index": None,
                 "displacement": 0, "scale": 1, "shift_type": 0, "shift_value": 0},
            ],
            "writeback": False,
        }
        vector = bytearray(256)
        vector[64:68] = struct.pack("<f", 3.0)
        arguments = dict(
            source_code=bytes.fromhex("004a91ed084a04ee1eff2fe1"),
            effects=(load, self._effect("vmla.f32", ("s8", "s8", "s16"))),
            vector_image=bytes(vector), gprs={1: GUEST_DATA_BASE + 0x80},
            guest_data_patches=((0x80, struct.pack("<f", 2.0)),),
        )

        def native(left):
            return (bytes.fromhex("240040bd")
                    + self._binary(0x1E200800, 24, left, 23)
                    + self._binary(0x1E202800, 4, 4, 24)
                    + bytes.fromhex("c0035fd6"))

        source, cache = runner._run_synthetic_fp_unit(cache_code=native(4), **arguments)
        self.assertEqual(source.boundary, cache.boundary)
        self.assertEqual(source.vector_image, cache.vector_image)
        self.assertEqual(source.vector_image[32:36], struct.pack("<f", 8.0))
        with self.assertRaisesRegex(MprojCacheError, "expanded input provenance differs"):
            runner._run_synthetic_fp_unit(cache_code=native(5), **arguments)

    def test_ordered_semantic_version_is_limited_to_aliasing_producers(self):
        accumulate = self._effect("vmla.f32", ("s8", "s14", "s16"))
        self.assertEqual(mproj_fp_semantics_version((accumulate,)), MPROJ_FP_SEMANTICS_VERSION)
        unrelated = self._effect("vabs.f32", ("s7", "s6"))
        self.assertEqual(mproj_fp_semantics_version((unrelated, accumulate)), MPROJ_FP_SEMANTICS_VERSION)
        for producer in (self._effect("vabs.f32", ("s8", "s6")),
                         self._effect("vabs.f64", ("d4", "d7"))):
            self.assertEqual(mproj_fp_semantics_version(iter((producer, accumulate))),
                             MPROJ_FP_ORDERED_ACCUMULATES_VERSION)

    def test_unchanged_entry_accumulator_survives_folding_barriers(self):
        for guest, precision in (("s0", "f32"), ("s17", "f32"), ("d7", "f64")):
            for mnemonic, writes in (("cmp", ["cpsr"]), ("vmrs", ["apsr"]), ("b", ["pc"])):
                with self.subTest(guest=guest, mnemonic=mnemonic):
                    effects = ({"mnemonic": mnemonic, "register_writes": writes},)
                    self.assertEqual(
                        _folded_accumulator_input(effects, len(effects), guest, precision),
                        guest,
                    )

    def test_folding_still_rejects_barriers_and_nonentry_definitions(self):
        move = {
            "mnemonic": "vmov.f32",
            "register_writes": ["s0"],
            "operands": [
                {"type": "register", "name": "s0"},
                {"type": "register", "name": "s2"},
            ],
        }
        barrier = {"mnemonic": "cmp", "register_writes": ["cpsr"]}
        self.assertEqual(_folded_accumulator_input((move,), 1, "s0", "f32"), "s2")
        with self.assertRaisesRegex(MprojCacheError, "crosses control or flags"):
            _folded_accumulator_input((move, barrier), 2, "s0", "f32")
        # D0 aliases S0: even a write before the barrier is not an entry value.
        alias_write = {"mnemonic": "vldr", "register_writes": ["d0"]}
        with self.assertRaisesRegex(MprojCacheError, "not an unconditional move"):
            _folded_accumulator_input((alias_write, barrier), 2, "s0", "f32")
        predicated = dict(move, mnemonic="vmovne.f32")
        with self.assertRaisesRegex(MprojCacheError, "not an unconditional move"):
            _folded_accumulator_input((predicated,), 1, "s0", "f32")
