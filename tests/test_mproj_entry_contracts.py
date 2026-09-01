from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from armport.io import write_gzip_jsonl, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_entry_contracts import (
    MprojEntryContractError,
    entry_equation_is_unit_invariant,
    entry_register_materialization_plan,
    entry_register_materializations_match,
    entry_state_materialization_plan,
    entry_state_materializations_match,
    recovered_loop_entry_equation_is_proven,
    source_access_has_linear_entry_prefix,
    source_access_entry_equation,
)
from armport.mproj_regression_corpus import (
    MPROJ_REGRESSION_CORPUS_VERSION,
    mproj_regression_corpus_id,
    validate_mproj_regression_corpus,
)


def _unit(*effects: dict[str, object]) -> SimpleNamespace:
    return SimpleNamespace(
        pairing_proof={"loop_backedge": True},
        normalized_effects=effects,
    )


class MprojEntryContractsTests(unittest.TestCase):
    def test_aliases_and_unknown_registers_fail_closed(self) -> None:
        unit = _unit(
            {
                "side": "arm32_source",
                "effect_id": "write",
                "register_writes": ["fp"],
            }
        )
        self.assertFalse(
            entry_equation_is_unit_invariant(
                unit,
                {"coefficients": {"r11": 1}},
            )
        )
        self.assertFalse(
            entry_equation_is_unit_invariant(
                unit,
                {"coefficients": {"unknown": 1}},
            )
        )

    def test_loop_proof_accepts_only_one_bounded_ssa_load(self) -> None:
        unit = _unit()
        dependency = {
            "ordinal": 2,
            "address_equation": {"coefficients": {"r4": 1}},
        }
        equation = {
            "coefficients": {"r5": 1},
            "load_coefficients": {"2": 1},
            "load_materializations": [dependency],
            "load_value_model": "per-load-ssa-v1",
        }
        self.assertTrue(recovered_loop_entry_equation_is_proven(unit, equation))
        equation["load_materializations"] = [dependency, {**dependency, "ordinal": 3}]
        self.assertFalse(recovered_loop_entry_equation_is_proven(unit, equation))

    def test_entry_register_write_plan_is_bounded(self) -> None:
        equation = {
            "register_materializations": [
                {
                    "register": "r1",
                    "value": 0,
                    "reason": "shift_zero_source",
                }
            ]
        }
        plan = entry_register_materialization_plan(equation)
        self.assertEqual(plan, ((1, 0),))
        self.assertTrue(entry_register_materializations_match([4, 0], plan))
        self.assertFalse(entry_register_materializations_match([4, 1], plan))

        equation["register_materializations"][0]["register"] = "sp"
        with self.assertRaises(MprojEntryContractError):
            entry_register_materialization_plan(equation)

    def test_entry_fp_state_plan_is_bounded(self) -> None:
        equation = {
            "state_materializations": [
                {
                    "ordinal": 0,
                    "kind": "fpscr_nzcv",
                    "value": 1,
                    "reason": "predicated_move_fallthrough",
                },
                {
                    "ordinal": 1,
                    "kind": "vector_u32",
                    "index": 6,
                    "value": 0x3F80_0000,
                    "reason": "predicated_move_fallthrough",
                },
            ]
        }
        plan = entry_state_materialization_plan(equation)
        image = bytearray(256)
        image[24:28] = (0x3F80_0000).to_bytes(4, "little")
        self.assertTrue(
            entry_state_materializations_match(
                fpscr=0x1000_0000, vector_image=bytes(image), plan=plan
            )
        )
        equation["state_materializations"][1]["index"] = 64
        with self.assertRaises(MprojEntryContractError):
            entry_state_materialization_plan(equation)

    def test_linear_prefix_stops_after_control_flow(self) -> None:
        target = {"side": "arm32_source", "effect_id": "target"}
        straight = _unit(target)
        branched = _unit(
            {
                "side": "arm32_source",
                "effect_id": "branch",
                "control_flow": {"kind": "branch"},
            },
            target,
        )
        access = {"source_effect_id": "target"}
        self.assertTrue(source_access_has_linear_entry_prefix(straight, access))
        self.assertFalse(source_access_has_linear_entry_prefix(branched, access))

    def test_source_access_equation_recovers_only_at_proven_boundary(self) -> None:
        target = {
            "side": "arm32_source",
            "effect_id": "target",
            "mnemonic": "ldr",
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "memory", "base": "r1", "displacement": 4},
            ],
        }
        access = {
            "source_effect_id": "target",
            "source_address": {
                "base": "r1", "index": None, "displacement": 4,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
        }
        ordinary = SimpleNamespace(
            pairing_proof={}, normalized_effects=(target,)
        )
        self.assertIsNotNone(source_access_entry_equation(ordinary, access))

        loop = _unit(
            {
                "side": "arm32_source",
                "effect_id": "write",
                "mnemonic": "add",
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 4},
                ],
            },
            target,
        )
        self.assertIsNone(source_access_entry_equation(loop, access))

    def test_regression_corpus_binds_units_anchors_and_exact_pcs(self) -> None:
        unit = {
            "unit_id": "unit",
            "source_instructions": [
                {"guest_pc": "0x1000", "isa_state": "arm", "size": 4}
            ],
        }
        anchor = {"anchor_id": "anchor"}
        pc = {
            "pc_key": "00001000:arm:4",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "size": 4,
        }
        with TemporaryDirectory() as directory:
            root = Path(directory)
            units = root / "units.jsonl.gz"
            anchors = root / "anchors.jsonl.gz"
            exact_pcs = root / "exact-pcs.jsonl.gz"
            manifest = root / "corpus-manifest.json"
            write_gzip_jsonl(units, [unit])
            write_gzip_jsonl(anchors, [anchor])
            write_gzip_jsonl(exact_pcs, [pc])
            body = {
                "schema_version": 1,
                "corpus_version": MPROJ_REGRESSION_CORPUS_VERSION,
                "kind": "accepted_ledger_current_backend_regression",
                "units": 1,
                "anchors": 1,
                "exact_pcs": 1,
                "required_current_backend_percent": 100.0,
                "artifacts": {
                    "units": units.name,
                    "anchors": anchors.name,
                    "exact_pcs": exact_pcs.name,
                },
                "corpus_id": mproj_regression_corpus_id(
                    units=[unit],
                    anchors=[anchor],
                    exact_pcs=[pc],
                ),
            }
            write_json(manifest, body)
            summary = validate_mproj_regression_corpus(
                manifest,
                units_path=units,
                anchors_path=anchors,
            )
            self.assertEqual(summary["exact_pcs"], 1)

            pc["guest_pc"] = "0x1004"
            write_gzip_jsonl(exact_pcs, [pc])
            with self.assertRaises(MprojCacheError):
                validate_mproj_regression_corpus(
                    manifest,
                    units_path=units,
                    anchors_path=anchors,
                )


if __name__ == "__main__":
    unittest.main()
