from __future__ import annotations

import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.analyze import analyze_functions
from armport.extract import scan_elf
from armport.mproj_bridge import (
    MprojTranslationEngine,
    _approved_native_edge_plan,
    _milestone_l_edge_case_plan,
    parse_mproj_cache,
)
from armport.translate import translate_functions
from armport.verify import resolve_assembler, verify_translations

from .helpers import write_arm_elf
from .test_milestone_k import _write_portable_cache


ARM_ATOMIC_INCREMENT = bytes.fromhex(
    "5bf07ff5"  # dmb ish
    "9f1f90e1"  # ldrex r1, [r0]
    "011091e2"  # adds r1, r1, #1
    "912f80e1"  # strex r2, r1, [r0]
    "000052e3"  # cmp r2, #0
    "faffff1a"  # bne back to ldrex
    "0100a0e1"  # mov r0, r1
    "5bf07ff5"  # dmb ish
    "1eff2fe1"  # bx lr
)
AARCH64_ATOMIC_INCREMENT = bytes.fromhex(
    "bf3b03d5"  # dmb ish -- first fragment
    "017c5f88"  # ldxr w1, [x0] -- second fragment
    "21040011"  # add w1, w1, #1
    "017c0288"  # stxr w2, w1, [x0]
    "5f000071"  # cmp w2, #0
    "81ffff54"  # b.ne back to ldxr
    "e003012a"  # mov w0, w1
    "bf3b03d5"  # dmb ish
    "c0035fd6"  # ret
)


def _write_atomic_cache(path: Path, source: Path) -> None:
    _write_portable_cache(path, source, native_code=AARCH64_ATOMIC_INCREMENT)
    image = bytearray(path.read_bytes())
    fragment_hash_offset = struct.unpack_from("<I", image, 0x60)[0]
    fragments_offset = struct.unpack_from("<I", image, 0x68)[0]
    metadata_offset = struct.unpack_from("<I", image, 0x80)[0]
    struct.pack_into("<I", image, fragment_hash_offset + 4, 1)
    struct.pack_into("<II", image, 0x68, fragments_offset, 2)
    struct.pack_into("<II", image, 0x80, metadata_offset, 2)
    struct.pack_into("<I", image, fragments_offset + 12, 0)
    # Guest offset 4 begins the LDREX loop. Code-image instruction 2 follows
    # the prefix word and first-fragment DMB.
    struct.pack_into(
        "<IIII",
        image,
        fragments_offset + 16,
        4,
        0,
        (1 << 24) | 2,
        0xFFFF_FFFF,
    )
    image[metadata_offset:metadata_offset + 2] = b"\0\0"
    path.write_bytes(image)


class MilestoneLTests(unittest.TestCase):
    def test_approved_lm_edge_plans_are_exact_and_emit_native_code(self) -> None:
        def reg(name: str) -> dict[str, object]:
            return {"type": "register", "name": name}

        def imm(value: int) -> dict[str, object]:
            return {"type": "immediate", "value": value}

        def target(label: str) -> dict[str, object]:
            return {"type": "target", "label": label}

        cases = {
            "indirect": (
                {
                    "symbol": "callback",
                    "instructions": [
                        {"mnemonic": "blx", "operands": [reg("r3")]},
                        {"mnemonic": "bx", "operands": [reg("lr")]},
                    ],
                },
                {"kind": "indirect_call", "register": "r3", "signature": "u32 (*)(u32)"},
                "MPROJ_NATIVE_BOUNDED_INDIRECT_CALL",
                "blr x3",
                [],
            ),
            "jump_table": (
                {
                    "symbol": "dispatch",
                    "instructions": [
                        {"offset": 10, "mnemonic": "b", "operands": [target("case_zero")]},
                        {"offset": 14, "mnemonic": "b", "operands": [target("case_one")]},
                        {"offset": 18, "mnemonic": "b", "operands": [target("case_default")]},
                    ],
                    "extraction_evidence": {
                        "jump_tables": [{
                            "entry_count": 2,
                            "index_register": "r0",
                            "bounds_proof": "immediate_unsigned_guard_on_same_index_register",
                            "table_address": 8,
                            "table_offset": 8,
                            "target_offsets": [10, 14],
                            "default_target": 18,
                        }]
                    },
                },
                {
                    "kind": "jump_table_dispatch",
                    "index_register": "r0",
                    "targets": ["case_zero", "case_one"],
                    "default_target": "case_default",
                    "signature": "void (u32)",
                },
                "MPROJ_NATIVE_BOUNDED_JUMP_TABLE",
                ".word .Lmproj_switch_case_0-.Lmproj_switch_table",
                [],
            ),
            "tls": (
                {
                    "symbol": "read_tp",
                    "instructions": [
                        {
                            "mnemonic": "mrc",
                            "operands": [
                                {"type": "system", "name": "p15"}, imm(0), reg("r0"),
                                {"type": "system", "name": "c13"},
                                {"type": "system", "name": "c0"}, imm(3),
                            ],
                        },
                        {"mnemonic": "bx", "operands": [reg("lr")]},
                    ],
                },
                {"kind": "native_tls_pointer", "destination_register": "r0", "signature": "void *(void)"},
                "MPROJ_NATIVE_TLS_ADAPTER",
                "mrs x0, tpidr_el0",
                [],
            ),
            "syscall": (
                {
                    "symbol": "raw_getpid",
                    "instructions": [
                        {"mnemonic": "mov", "operands": [reg("r7"), imm(20)]},
                        {"mnemonic": "svc", "operands": [imm(0)]},
                        {"mnemonic": "bx", "operands": [reg("lr")]},
                    ],
                },
                {
                    "kind": "reviewed_syscall", "source_number": 20,
                    "target_number": 172, "argument_registers": [],
                    "signature": "pid_t (void)",
                },
                "MPROJ_NATIVE_REVIEWED_SYSCALL",
                "mov x8, #172",
                [],
            ),
            "helper": (
                {
                    "symbol": "barrier_wrapper", "calls": ["ARM_memory_barrier"],
                    "instructions": [
                        {"mnemonic": "bl", "operands": [target("ARM_memory_barrier")]},
                        {"mnemonic": "bx", "operands": [reg("lr")]},
                    ],
                },
                {
                    "kind": "arm_helper_memory_barrier",
                    "source_helper": "ARM_memory_barrier", "source_address": 0xFFFF0FA0,
                    "signature": "void (void)",
                },
                "MPROJ_NATIVE_REVIEWED_ARM_HELPER",
                "dmb ish",
                [{"fixed_address_audit": {"addresses": [{
                    "target_kind": "arm_kernel_helper_page",
                    "target_guest_address": 0xFFFF0FA0,
                }]}}],
            ),
            "frame": (
                {
                    "symbol": "frame_identity",
                    "instructions": [
                        {"mnemonic": "push", "operands": [reg("lr")]},
                        {"mnemonic": "pop", "operands": [reg("pc")]},
                    ],
                },
                {"kind": "native_aapcs_frame", "signature": "void (void)"},
                "MPROJ_NATIVE_FAULT_SAFE_AAPCS_FRAME",
                ".cfi_offset x30, -8",
                [],
            ),
        }
        for name, (packet, adapter, reason, fragment, inspections) in cases.items():
            with self.subTest(name=name):
                body, plan, errors = _approved_native_edge_plan(
                    packet, inspections, adapter
                )
                self.assertEqual(errors, [])
                self.assertEqual(plan["reason_code"], reason)
                self.assertIn(fragment, body)
                changed = dict(adapter)
                changed["signature"] = ""
                _, _, near_miss = _approved_native_edge_plan(
                    packet, inspections, changed
                )
                self.assertEqual(near_miss, ["MPROJ_LM_ADAPTER_SIGNATURE_REQUIRED"])

    def test_target_approved_indirect_call_emits_cfi_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "callback.o"
            cache_path = root / "callback.mproj"
            write_arm_elf(source, text=bytes.fromhex("33ff2fe11eff2fe1"))
            _write_portable_cache(cache_path, source)
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            packets[0]["exported"] = True
            engine = MprojTranslationEngine(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
                packets=packets,
                target_profile={
                    "name": "test",
                    "profile_id": "test-profile",
                    "approved_adapter_shims": {
                        "add_one": {
                            "kind": "indirect_call",
                            "register": "r3",
                            "signature": "u32 (*)(u32)",
                        }
                    },
                },
            )
            evidence = next(iter(engine.functions.values()))
            self.assertEqual(evidence["status"], "native")
            self.assertEqual(
                evidence["reason_code"], "MPROJ_NATIVE_BOUNDED_INDIRECT_CALL"
            )

            analyzed, context, candidates = analyze_functions(packets)
            manifests, failures = translate_functions(
                analyzed,
                provider=None,
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["mproj"],
                artifact_dir=root / "artifacts",
                engines={"mproj": engine},
            )
            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"]).read_text()
            self.assertIn(".cfi_startproc", assembly)
            self.assertIn(".cfi_endproc", assembly)
            self.assertIn("blr x3", assembly)
            verified, verification_failures = verify_translations(
                analyzed,
                manifests,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=root / "objects",
                manifest_dir=root / "manifests",
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(verification_failures, [])
            self.assertEqual(verified[0]["status"], "verified")
            object_file = next((root / "objects").glob("*.o"))
            sections = subprocess.run(
                ["readelf", "-S", str(object_file)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(sections.returncode, 0, sections.stderr)
            self.assertIn(".eh_frame", sections.stdout)

    def test_conditional_retry_branch_is_not_reported_as_indirect(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "atomic.o"
            write_arm_elf(source, text=ARM_ATOMIC_INCREMENT)

            packets, rejected = scan_elf(source)

            self.assertEqual(rejected, [])
            self.assertEqual(len(packets), 1)
            self.assertEqual(packets[0]["basic_blocks"], 3)
            self.assertFalse(packets[0]["has_indirect_control_flow"])

    def test_unresolved_l_families_have_specific_fail_closed_results(self) -> None:
        packet = {
            "has_indirect_control_flow": True,
            "has_switch": True,
            "calls": ["ARM_cacheflush"],
            "instructions": [
                {"mnemonic": "tbb", "operands": []},
                {"mnemonic": "svc", "operands": [{"type": "immediate", "value": 0}]},
                {
                    "mnemonic": "mrc",
                    "operands": [{"type": "system", "name": "c13"}],
                },
                {"mnemonic": "ldrexb", "operands": []},
                {"mnemonic": "push", "operands": []},
            ],
        }

        plan = _milestone_l_edge_case_plan(packet, [])

        expected = {
            "jump_table": "MPROJ_L_JUMP_TABLE_BOUNDS_UNPROVEN",
            "raw_syscall": "MPROJ_L_RAW_SYSCALL_LOWERING_REQUIRED",
            "tls": "MPROJ_L_TLS_RELOCATION_REQUIRED",
            "exclusive_atomic_sequence": "MPROJ_L_ATOMIC_WIDTH_OR_ORDER_UNPROVEN",
            "fault_sensitive_multi_access": "MPROJ_L_FAULT_PARTIAL_EFFECT_HELPER_REQUIRED",
            "self_modifying_code": "MPROJ_L_SELF_MODIFYING_CODE_UNSUPPORTED",
        }
        for category, reason in expected.items():
            with self.subTest(category=category):
                self.assertTrue(plan["categories"][category]["observed"])
                self.assertEqual(
                    plan["categories"][category]["reason_code"], reason
                )
        # A bounded jump-table proof supersedes the generic indirect category;
        # the table-specific stop result is the actionable one.
        self.assertFalse(plan["categories"]["indirect_control_flow"]["observed"])

    def test_exact_two_fragment_atomic_sequence_is_native_and_runs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "atomic.o"
            cache_path = root / "atomic.mproj"
            write_arm_elf(source, text=ARM_ATOMIC_INCREMENT)
            _write_atomic_cache(cache_path, source)
            raw_packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            raw_packets[0]["exported"] = True
            packets, context, candidates = analyze_functions(raw_packets)
            engine = MprojTranslationEngine(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
                packets=packets,
            )

            evidence = next(iter(engine.functions.values()))
            self.assertEqual(evidence["status"], "native")
            self.assertEqual(
                evidence["reason_code"], "MPROJ_NATIVE_EXCLUSIVE_SEQUENCE"
            )
            self.assertEqual(
                evidence["fragment_composition"]["kind"],
                "linear_exact_fragment_chain",
            )
            self.assertIn("b.ne .Lmproj_", evidence["assembly_body"])
            atomic_plan = evidence["milestone_l_plan"]["categories"][
                "exclusive_atomic_sequence"
            ]
            self.assertEqual(
                atomic_plan["resolution"], "native_aarch64_exclusive_sequence"
            )
            self.assertEqual(
                engine.report["milestone_l"]["native_exclusive_atomic_functions"],
                1,
            )

            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            manifests, failures = translate_functions(
                packets,
                provider=None,
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["mproj"],
                artifact_dir=root / "artifacts",
                engines={"mproj": engine},
            )
            self.assertEqual(failures, [])
            verified, verification_failures = verify_translations(
                packets,
                manifests,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=root / "objects",
                manifest_dir=root / "manifests",
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(verification_failures, [])
            self.assertEqual(verified[0]["status"], "verified")

            harness = root / "main.c"
            harness.write_text(
                "extern unsigned add_one(unsigned *);\n"
                "int main(void) { unsigned value = 41; "
                "return add_one(&value) == 42 && value == 42 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = root / "atomic-check"
            linked = subprocess.run(
                [
                    "cc",
                    str(harness),
                    str(verified[0]["output_file"]),
                    "-o",
                    str(executable),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(linked.returncode, 0, linked.stderr)
            self.assertEqual(
                subprocess.run([str(executable)], check=False).returncode, 0
            )


if __name__ == "__main__":
    unittest.main()
