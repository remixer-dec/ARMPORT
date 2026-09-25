from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.mproj_bridge import MprojCacheError
from armport.mproj_dispatcher import MprojDispatcher
from armport.mproj_verification_adapter import (
    MprojVerificationBoundaryAdapter,
)
from armport.mproj_verification_ir import MprojVerificationUnit

from .mproj_support.cache import _cache
from .mproj_support.units import _verification_unit


def _runner(*, mutate_target_bytes: bool = False) -> SimpleNamespace:
    cache = _cache()
    if mutate_target_bytes:
        values = {
            name: getattr(cache, name)
            for name in cache.__dataclass_fields__
        }
        values["code_image"] = b"\xff\xff\xff\xff" + cache.code_image[4:]
        cache = type(cache)(**values)
    source_sha256 = "b" * 64
    runtime_sha256 = "c" * 64
    return SimpleNamespace(
        cache=cache,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        backend_id="3" * 64,
        dispatcher=MprojDispatcher(
            cache=cache,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
        ),
        elf_regions=(
            SimpleNamespace(
                name="fixture-text",
                start=0x1000,
                data=b"\x00\x00\xa0\xe1",
                memory_size=4,
                permissions="rx",
            ),
        ),
    )


def _unit(*, owner_fragment_index: int = 0) -> MprojVerificationUnit:
    original = _verification_unit(
        source_pc=0x1000,
        cache_start=0,
        exit_pc=0x1004,
    )
    if owner_fragment_index == original.owner_fragment_index:
        return original
    return MprojVerificationUnit.create(
        cache_sha256=original.cache_sha256,
        source_sha256=original.source_sha256,
        runtime_sha256=original.runtime_sha256,
        binding_profile_id=original.binding_profile_id,
        owner_record_id=original.owner_record_id,
        owner_fragment_index=owner_fragment_index,
        cache_start=original.cache_start,
        cache_end=original.cache_end,
        source_instructions=original.source_instructions,
        entry_cutpoints=original.entry_cutpoints,
        paired_exits=original.paired_exits,
        live_in=original.live_in,
        normalized_effects=original.normalized_effects,
        memory_accesses=original.memory_accesses,
        required_path_outcome_ids=original.required_path_outcome_ids,
        required_fault_ids=original.required_fault_ids,
        required_state_obligations=original.required_state_obligations,
        entry_dependency_unit_ids=original.entry_dependency_unit_ids,
        dominance_proof=original.dominance_proof,
        pairing_proof=original.pairing_proof,
        opaque_dependencies=original.opaque_dependencies,
    )


class MprojVerificationAdapterTests(unittest.TestCase):
    def test_adapter_binds_existing_unit_target_and_source_image(self) -> None:
        runner = _runner()
        unit = _unit()
        target = runner.dispatcher.require(unit.entry_cutpoints[0].key)

        boundary = MprojVerificationBoundaryAdapter(runner).bind(
            unit=unit, target=target
        )

        self.assertEqual(
            boundary.source_region.translation_region.region_id, unit.unit_id
        )
        self.assertEqual(
            boundary.source_region.translation_region.instruction_ids,
            ("arm:0x1000:4",),
        )
        self.assertEqual(boundary.target.artifact_identity, target.artifact_sha256)
        self.assertEqual(
            boundary.target.validation_identity, target.validation_id
        )
        self.assertEqual(
            boundary.target.target_bytes,
            runner.cache.code_image[unit.cache_start:unit.cache_end],
        )
        self.assertEqual(boundary.target.executable_ranges[0].start, 0)
        self.assertEqual(
            boundary.target.executable_ranges[0].end,
            unit.cache_end - unit.cache_start,
        )
        self.assertEqual(
            [item.name for item in boundary.target.runtime_requirements],
            ["mproj-runtime", "mproj-binding-profile"],
        )

    def test_mutated_target_bytes_fail_closed(self) -> None:
        runner = _runner(mutate_target_bytes=True)
        unit = _unit()
        target = runner.dispatcher.require(unit.entry_cutpoints[0].key)

        with self.assertRaisesRegex(
            MprojCacheError, "MPROJ_BOUNDARY_TARGET_BYTES"
        ):
            MprojVerificationBoundaryAdapter(runner).bind(
                unit=unit, target=target
            )

    def test_mutated_owner_fails_closed(self) -> None:
        runner = _runner()
        unit = _unit(owner_fragment_index=1)
        target = runner.dispatcher.require(unit.entry_cutpoints[0].key)

        with self.assertRaisesRegex(
            MprojCacheError, "MPROJ_BOUNDARY_OWNER_MISMATCH"
        ):
            MprojVerificationBoundaryAdapter(runner).bind(
                unit=unit, target=target
            )

    def test_contracted_external_fragment_exit_maps_to_closed_boundary(self) -> None:
        runner = _runner()
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            cache_exit_offset=8,
            cache_exit_boundary_contract_id="f" * 64,
        )
        target = runner.dispatcher.require(unit.entry_cutpoints[0].key)

        boundary = MprojVerificationBoundaryAdapter(runner).bind(
            unit=unit, target=target
        )

        self.assertEqual(len(boundary.target.target_bytes), 4)
        self.assertEqual(boundary.target.exits[0].offset, 4)

    def test_external_fragment_exit_requires_registered_contracted_entry(self) -> None:
        runner = _runner()
        target_offset = 8
        for contract in (None, "f" * 64):
            with self.subTest(contract=contract is not None):
                unit = _verification_unit(
                    source_pc=0x1000,
                    cache_start=0,
                    exit_pc=0x1004,
                    cache_exit_offset=(target_offset if contract is None else 12),
                    cache_exit_boundary_contract_id=contract,
                )
                target = runner.dispatcher.require(unit.entry_cutpoints[0].key)
                with self.assertRaisesRegex(
                    MprojCacheError, "MPROJ_BOUNDARY_EXIT"
                ):
                    MprojVerificationBoundaryAdapter(runner).bind(
                        unit=unit, target=target
                    )


if __name__ == "__main__":
    unittest.main()
