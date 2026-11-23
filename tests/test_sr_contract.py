from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

import armport.sr_contract as contract_module
from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_contract import (
    SR_CONTRACT_ID,
    SR_INITIAL_FPSCR,
    SR_WINDOW_GRANULE,
    get_sr_contract,
    require_sr_environment_contract_inputs,
    serialize_sr_contract,
    validate_sr_contract,
    validate_sr_contract_body,
)
from armport.sr_product import load_product_profile, product_image_ranges


class SrContractTests(unittest.TestCase):
    def test_contract_covers_every_section_five_component(self) -> None:
        contract = get_sr_contract()
        self.assertTrue(
            {
                "register_map",
                "fp_lane_rules",
                "flag_rules",
                "fpcr_policy",
                "window",
                "frame",
                "control_transfer",
                "non_local_control",
                "traps",
                "boundary",
            }.issubset(contract)
        )
        self.assertEqual(contract["initial_fpscr"], 0x6000_0000)

    def test_one_identity_covers_the_complete_contract(self) -> None:
        contract = get_sr_contract()
        identity = contract.pop("sr_contract_id")
        self.assertEqual(identity, SR_CONTRACT_ID)
        self.assertEqual(identity, stable_digest(contract))
        self.assertFalse(
            any(key.endswith("_id") for key in _nested_keys(contract))
        )

    def test_identity_and_serialization_are_stable_across_processes(self) -> None:
        command = [
            sys.executable,
            "-c",
            "from armport.sr_contract import serialize_sr_contract; "
            "import sys; sys.stdout.buffer.write(serialize_sr_contract())",
        ]
        first = subprocess.run(command, check=True, capture_output=True).stdout
        second = subprocess.run(command, check=True, capture_output=True).stdout
        self.assertEqual(first, second)
        self.assertEqual(first, serialize_sr_contract())

    def test_pinned_and_scratch_registers_are_disjoint_and_x18_is_absent(self) -> None:
        registers = get_sr_contract()["register_map"]
        pinned = {_physical(item) for item in registers["guest_core"].values()}
        pinned.update(_physical(item) for item in registers["dedicated_host"].values())
        scratch = {_physical(item) for item in registers["integer_scratch"]}
        assigned = pinned | scratch | {
            _physical(item) for item in registers["host_frame"]
        }
        self.assertFalse(pinned & scratch)
        self.assertNotIn("x18", assigned)
        self.assertEqual(registers["forbidden"], ["x18"])

    def test_fp_pinned_and_scratch_registers_are_disjoint(self) -> None:
        registers = get_sr_contract()["register_map"]
        pinned = set(registers["guest_vectors"]["host"])
        scratch = set(registers["fp_scratch"])
        self.assertFalse(pinned & scratch)
        self.assertEqual(len(pinned), 16)
        self.assertEqual(len(scratch), 16)

    def test_every_window_region_is_aligned_and_non_overlapping(self) -> None:
        regions = get_sr_contract()["window"]["regions"]
        self.assertEqual(regions[0]["start"], 0)
        self.assertEqual(regions[-1]["end"], 1 << 32)
        for index, region in enumerate(regions):
            self.assertEqual(region["start"] % SR_WINDOW_GRANULE, 0)
            self.assertEqual(region["end"] % SR_WINDOW_GRANULE, 0)
            if index:
                self.assertEqual(regions[index - 1]["end"], region["start"])

    def test_product_placement_does_not_change_the_translator_abi(self) -> None:
        contract = get_sr_contract()
        profile = load_product_profile()
        intervals = product_image_ranges(profile)
        self.assertEqual(intervals["libMBExpMobile.so"], (0x1000_0000, 0x1400_0000))
        self.assertEqual(intervals["libfmodex.so"], (0x1400_0000, 0x1600_0000))
        self.assertEqual(intervals["sr_guest_support"], (0x1600_0000, 0x1800_0000))
        game = profile["images"][0]
        game["guest_base"] += SR_WINDOW_GRANULE
        self.assertNotEqual(product_image_ranges(profile), intervals)
        self.assertEqual(get_sr_contract(), contract)
        self.assertNotIn("guest_images", contract["window"])
        self.assertNotIn("output_layout", contract)

    def test_product_layout_checks_spans_and_reservation_boundaries(self) -> None:
        profile = load_product_profile()
        game = profile["images"][0]
        game.update(reserved_end=0x1300_0000, measured_span=0x0278_D8CC)
        self.assertEqual(product_image_ranges(profile)[game["name"]], (0x1000_0000, 0x1300_0000))
        game["measured_span"] = 0x0300_0001
        with self.assertRaisesRegex(InputError, "measured image span"):
            product_image_ranges(profile)
        game.update(reserved_end=0x1401_0000, measured_span=None)
        with self.assertRaisesRegex(InputError, "overlapping image reservation"):
            product_image_ranges(profile)

    def test_legacy_contract_serializes_and_validates_only_by_explicit_version(self) -> None:
        legacy = get_sr_contract(version=1)
        self.assertEqual(validate_sr_contract(legacy, version=1), legacy)
        snapshot = Path(contract_module.__file__)
        self.assertEqual(serialize_sr_contract(version=1), snapshot.with_name("sr_contract_v1.json").read_bytes())
        with self.assertRaises(InputError):
            validate_sr_contract(legacy)
        legacy["initial_fpscr"] ^= 1
        legacy["sr_contract_id"] = stable_digest({key: value for key, value in legacy.items()
                                                  if key != "sr_contract_id"})
        with self.assertRaisesRegex(InputError, "differs from frozen v1"):
            validate_sr_contract(legacy, version=1)

    def test_register_alias_near_miss_is_rejected(self) -> None:
        body = _body()
        body["register_map"]["guest_core"]["r0"] = "w4"
        with self.assertRaisesRegex(InputError, "pinned and scratch"):
            validate_sr_contract_body(body)

    def test_x18_assignment_near_miss_is_rejected(self) -> None:
        body = _body()
        body["register_map"]["integer_scratch"][0] = "x18"
        with self.assertRaisesRegex(InputError, "forbid x18"):
            validate_sr_contract_body(body)

    def test_unaligned_window_near_miss_is_rejected(self) -> None:
        body = _body()
        body["window"]["regions"][1]["end"] += 1
        with self.assertRaisesRegex(InputError, "64 KiB-aligned"):
            validate_sr_contract_body(body)

    def test_changed_content_requires_a_new_contract_version(self) -> None:
        changed = get_sr_contract()
        changed["initial_fpscr"] ^= 1
        body = {key: value for key, value in changed.items() if key != "sr_contract_id"}
        changed["sr_contract_id"] = stable_digest(body)
        validate_sr_contract(changed, require_frozen=False)
        with self.assertRaisesRegex(InputError, "differs from the frozen contract"):
            validate_sr_contract(changed)

    def test_sr_0_1_inputs_bind_to_initial_fpscr_and_device_ranges(self) -> None:
        report = _ready_environment_report()
        require_sr_environment_contract_inputs(report)
        report["contract_inputs"]["initial_fpscr"] ^= 1
        with self.assertRaisesRegex(InputError, "initial FPSCR"):
            require_sr_environment_contract_inputs(report)

    def test_verified_hint_is_supported_but_partial_range_is_not(self) -> None:
        report = _ready_environment_report()
        report["contract_inputs"]["device_reproducible_range"][
            "mapping_mode"
        ] = "verified_hint"
        require_sr_environment_contract_inputs(report)
        report["contract_inputs"]["device_reproducible_range"][
            "regions_checked"
        ] -= 1
        with self.assertRaisesRegex(InputError, "device ranges differ"):
            require_sr_environment_contract_inputs(report)


def _body() -> dict:
    contract = get_sr_contract()
    contract.pop("sr_contract_id")
    return contract


def _physical(register: str) -> str:
    if register == "sp":
        return register
    return "x" + register[1:]


def _nested_keys(value: object):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _nested_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _nested_keys(item)


def _ready_environment_report() -> dict:
    return {
        "status": "ready",
        "gate": {"decision": "READY_FOR_SR_0_2"},
        "contract_inputs": {
            "initial_fpscr": SR_INITIAL_FPSCR,
            "device_reproducible_range": {
                "status": "fully_mappable",
                "granule": SR_WINDOW_GRANULE,
                "mapping_mode": "fixed_noreplace",
                "regions_checked": 7423,
                "reservation_errno": 0,
                "unmappable_region_count": 0,
                "unmappable_region_samples": [],
                "segments": [
                    {"start": 0x0001_0000, "end": 0x0100_0000},
                    {"start": 0x1000_0000, "end": 0x2C00_0000},
                ],
            },
        },
    }
