from __future__ import annotations

import unittest

from armport.io import stable_digest
from armport.mproj_cfg import source_control_flow_region
from armport.mproj_dispatcher import MprojIsaState
from armport.mproj_execution_cache import MprojExecutionCacheKey
from armport.mproj_verification_builder import _source_control_flow_region
from armport.mproj_verification_ir import MprojSourceInstruction, MprojVerificationUnit
from .mproj_support.units import _verification_unit


class MprojCompatibilityIdentityTests(unittest.TestCase):
    def test_fp_ownership_has_a_dependency_scoped_execution_cache_key(self) -> None:
        neutral = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
        )
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        fp_unit = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            normalized_effects=(compare, transfer),
        )

        def key(unit: MprojVerificationUnit) -> MprojExecutionCacheKey:
            return MprojExecutionCacheKey.create(
                unit=unit,
                backend_manifest={"backend": "fixture", "backend_id": "f" * 64},
                differential_contract_id="e" * 64,
                obligation_id="d" * 64,
                recipe_id="c" * 64,
                deterministic_seed=1,
                runner_limits={"instruction_limit": 1},
            )

        neutral_key = key(neutral)
        fp_key = key(fp_unit)
        self.assertEqual(neutral_key.repair_family, "none")
        self.assertEqual(
            neutral_key.repair_component_id,
            stable_digest(
                {
                    "repair_version": None,
                    "repair_family": "none",
                    "repair_plan_id": None,
                }
            ),
        )
        self.assertEqual(
            fp_key.repair_family,
            "fp_flag_transfer_source_ordinal+fp_semantics",
        )
        self.assertNotEqual(
            fp_key.repair_component_id,
            neutral_key.repair_component_id,
        )

    def test_v8_linear_unit_identity_is_unchanged(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = tuple(
            {"mnemonic": "add", "register_writes": [f"r{index}"]}
            for index in range(3)
        )
        extracted = source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        compatibility_export = _source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        self.assertEqual(extracted, compatibility_export)
        self.assertEqual(extracted["cfg_version"], "source-acyclic-direct-v1")


if __name__ == "__main__":
    unittest.main()
