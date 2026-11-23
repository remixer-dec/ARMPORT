from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.io import write_jsonl
from armport.sr_qualify import SrQualificationCase
from armport.sr_qualify_ctl import (
    DATA_PAGES,
    LANDING_PAGE,
    MAX_SHARD_VECTORS,
    ControlQualificationPlan,
    _canonical_control_censuses,
    _instruction_crosses_page,
    _load_profile,
    _remaining_execution_seconds,
    _self_loop,
    _unconditional,
    control_host_pages,
    control_pages,
    shard_control_cases,
)
from armport.sr_device_oracle import (
    SR_ORACLE_PAGE_EXECUTE,
    SR_VECTOR_ISA_A32,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
)
from armport.sr_template_core import TemplateInstance
from armport.sr_decode import decode
from armport.sr_vectors import NativeVectorGenerator, SrVectorInstance, build_native_vector_generator


def _case(identifier: int) -> SrQualificationCase:
    instance = TemplateInstance(
        "A32", bytes.fromhex("000000ea"), None,
        {"base_mnemonic": "b"}, "lib.so",
    )
    return SrQualificationCase(
        identifier, 0x10000, identifier, 80, instance, instance.form_key, 1, 0,
    )


class SrControlQualificationTests(unittest.TestCase):
    def test_eta_projects_only_execution_time_by_vector_weight(self) -> None:
        self.assertEqual(_remaining_execution_seconds(20.0, 20, 100), 80.0)
        self.assertEqual(_remaining_execution_seconds(20.0, 100, 100), 0.0)
        self.assertEqual(_remaining_execution_seconds(20.0, 0, 100), 0.0)

    def test_indexed_pc_load_keeps_effective_addresses_aligned(self):
        # ldr pc,[r0,-r1,asr #1]
        encoding = bytes.fromhex("c1f010e7")
        profile = _load_profile(decode("A32", encoding, 0x10000))
        self.assertTrue(profile.indexed_axis)
        with tempfile.TemporaryDirectory() as raw:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(raw) / "vectors.so"))
            states = generator.generate(SrVectorInstance(SR_VECTOR_ISA_A32, encoding), 17, 0, 8,
                                        memory_profile=profile)
        indexes = {s.core[1] for s in states}
        self.assertIn(0x80000000, indexes)
        self.assertIn(0xffffffff, indexes)
        for index, state in enumerate(states):
            signed_index = int.from_bytes(state.core[1].to_bytes(4, "little"), "little", signed=True)
            address = (state.core[0] - (signed_index >> 1)) & 0xffffffff
            self.assertEqual(address % 4, 0)
            if index == 7:
                self.assertNotIn(address & ~0xfff, DATA_PAGES)
            else:
                self.assertIn(address & ~0xfff, DATA_PAGES)

    def test_control_shards_leave_device_timeout_margin(self) -> None:
        cases = tuple(_case(index + 1) for index in range(1_126))
        plan = ControlQualificationPlan(
            cases=cases,
            shapes={case.instance_id: "static_direct_a32" for case in cases},
            extra_pages={case.instance_id: frozenset() for case in cases},
            trap_instances=(), unsupported_fallback_only=0,
            held_out_fallback_pc=0, routed_families={},
        )
        shards = shard_control_cases(cases, plan)
        self.assertEqual(len(shards), 2)
        self.assertEqual(sum(map(len, shards)), len(cases))
        self.assertTrue(all(
            sum(case.vector_count for case in shard) <= MAX_SHARD_VECTORS
            for shard in shards
        ))

    def test_control_image_pages_are_immutable_but_data_pages_are_writable(self) -> None:
        case = _case(1)
        target_page = 0x20000
        plan = ControlQualificationPlan(
            cases=(case,), shapes={1: "static_direct_a32"},
            extra_pages={1: frozenset({target_page})}, trap_instances=(),
            unsupported_fallback_only=0, held_out_fallback_pc=0,
            routed_families={},
        )

        class Image:
            @staticmethod
            def page(address: int) -> bytes:
                return bytes([address >> 12 & 0xFF]) * 4096

        pages = {page.guest_address: page for page in control_pages((case,), plan, Image())}
        immutable = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_EXECUTE
        self.assertEqual(pages[case.guest_pc & ~0xFFF].permissions, immutable)
        self.assertEqual(pages[target_page].permissions, immutable)
        self.assertEqual(pages[LANDING_PAGE].permissions, immutable)
        self.assertTrue(all(
            pages[address].permissions == SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE
            for address in DATA_PAGES
        ))

    def test_t32_instruction_patch_crosses_contiguous_image_pages(self) -> None:
        encoding = bytes.fromhex("13f5b4ef")
        instance = TemplateInstance(
            "T32", encoding, None, {"base_mnemonic": "blx"}, "lib.so",
        )
        case = SrQualificationCase(
            1, 0x10FFE, 1, 80, instance, instance.form_key, 1, 0,
        )
        plan = ControlQualificationPlan(
            cases=(case,), shapes={1: "static_direct_call_t32_interworking"},
            extra_pages={1: frozenset()}, trap_instances=(),
            unsupported_fallback_only=0, held_out_fallback_pc=0,
            routed_families={},
        )

        class Image:
            @staticmethod
            def page(address: int) -> bytes:
                return bytes(4096)

        device_pages = control_pages((case,), plan, Image())
        device_by_address = {page.guest_address: page for page in device_pages}
        host_pages = {
            page.guest_address: page
            for page in control_host_pages(case, device_pages, device_by_address)
        }
        self.assertEqual(host_pages[0x10000].contents[-2:], encoding[:2])
        self.assertEqual(host_pages[0x11000].contents[:2], encoding[2:])
        self.assertEqual(host_pages[0x11000].contents[2:4], bytes.fromhex("00de"))
        self.assertTrue(all(
            host_pages[address].contents is device_by_address[address].contents
            for address in DATA_PAGES
        ))
        self.assertTrue(_instruction_crosses_page(case))
        self.assertFalse(_instruction_crosses_page(_case(2)))

    def test_self_loops_are_detected_and_only_unconditional_ones_are_static(self) -> None:
        from armport.sr_template_core import TemplateContext
        from armport.sr_templates_ctl import control_template

        def classify(isa: str, encoding: str, pc: int = 0x10000000) -> tuple[bool, bool]:
            instance = TemplateInstance(isa, bytes.fromhex(encoding), None,
                                        {"base_mnemonic": "b"}, "lib.so")
            template = control_template(instance, TemplateContext.create(1, guest_pc=pc))
            return _self_loop(template, pc), _unconditional(instance)

        self.assertEqual(classify("A32", "feffffea"), (True, True))     # b .
        self.assertEqual(classify("A32", "feffff1a"), (True, False))    # bne . fails closed
        self.assertEqual(classify("A32", "000000ea"), (False, True))    # b .+8
        self.assertEqual(classify("T16", "fee7"), (True, True))         # b . (Thumb)

    def test_census_order_is_canonical_and_duplicate_library_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fmod = root / "one.jsonl"
            mbexp = root / "two.jsonl"
            write_jsonl(fmod, [{"library": "libfmodex.so"}])
            write_jsonl(mbexp, [{"library": "libMBExpMobile.so"}])
            forward = _canonical_control_censuses((fmod, mbexp))
            reverse = _canonical_control_censuses((mbexp, fmod))
            self.assertEqual(forward, reverse)
            self.assertEqual(
                [library for library, _ in forward],
                sorted(("libfmodex.so", "libMBExpMobile.so")),
            )
            with self.assertRaisesRegex(Exception, "duplicate canonical library"):
                _canonical_control_censuses((fmod, fmod, mbexp))


if __name__ == "__main__":
    unittest.main()
