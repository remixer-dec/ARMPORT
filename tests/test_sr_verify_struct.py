from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from armport.sr_verify_struct import (
    _Violations,
    _audit_object,
    _expected_product_control_lines,
    _audit_transfer_rules,
    _direct_branch_target,
    _instruction_map_contract,
    _load_f_tier,
    _missing_f_tier_disposition,
    _qualified_bytes_match,
    _s_tier_exact_records,
)
from armport.io import write_gzip_jsonl


class SrStructuralVerifierTests(unittest.TestCase):
    def _assemble(self, root: Path, *, patch: str = "nop", external: str = "") -> Path:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        source = root / "sr_f_10000100.s"
        source.write_text(f""".arch armv8-a
.text
.p2align 2
.globl sr_f_10000100
.type sr_f_10000100, %function
sr_f_10000100:
{patch}
stp x29, x30, [sp, #-32]!
mov x29, sp
str w10, [x29, #16]
b .Lg_00000100
.Lg_00000100:
mov w0, w0
{external}
.Lge_00000100:
brk #5
.word 0x10000100
.size sr_f_10000100, .-sr_f_10000100
.section .sr_map,"a",%progbits
.word 0x10000100
.byte 1, 4, 0, 0
.word .Lg_00000100 - sr_f_10000100
.word .Lge_00000100 - sr_f_10000100
.word 0x12345678
.section .note.GNU-stack,"",%progbits
""", encoding="utf-8")
        output = source.with_suffix(".o")
        subprocess.run(
            [assembler, "-march=armv8-a", "-o", output, source],
            check=True, capture_output=True,
        )
        return output

    def _record(self, end: int = 24):
        return {
            "function": "fixture:function",
            "symbol": "sr_f_10000100",
            "rva": 0x100,
            "guest_pc": 0x10000100,
            "isa": "A32",
            "size": 4,
            "host_start": 20,
            "host_end": end,
            "template_hash": "12345678" + "0" * 56,
            "transfer": "template",
        }

    def _entry(self):
        return {
            "symbol": "sr_f_10000100",
            "function": "fixture:function",
            "rva": 0x100,
        }

    def test_object_map_entry_branch_and_trailer_are_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary))
            violations = _Violations()
            text, spans = _audit_object(
                obj, (self._record(),), (self._entry(),), violations,
                "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        self.assertEqual(spans, ((20, 24),))
        self.assertGreater(len(text), 24)

    def test_declared_stripped_object_uses_canonical_sidecar_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            obj = self._assemble(root)
            objcopy = shutil.which("aarch64-linux-gnu-objcopy")
            if objcopy is None:
                self.skipTest("AArch64 objcopy is unavailable")
            subprocess.run(
                [objcopy, "--remove-section=.sr_map", str(obj)],
                check=True, capture_output=True,
            )
            violations = _Violations()
            text, spans = _audit_object(
                obj, (self._record(),), (self._entry(),), violations,
                "fixture:function", instruction_map_product="stripped",
            )
            wrong_policy = _Violations()
            _audit_object(
                obj, (self._record(),), (self._entry(),), wrong_policy,
                "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        self.assertEqual(spans, ((20, 24),))
        self.assertGreater(len(text), 24)
        self.assertEqual(wrong_policy.counts["instruction_map_contract"], 1)

    def test_stripped_policy_requires_complete_passing_emit_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            summary = root / "emit-summary.json"
            summary.write_text(
                '{"assembly":{"assembled":1,"failures":0},'
                '"coverage":{"status":"passed"},"decision":"PASS",'
                '"functions":1,"instruction_map":{"objects_stripped":1,'
                '"product":"stripped"},"library":"lib.so","mapped_pcs":1}',
                encoding="utf-8",
            )
            contract = _instruction_map_contract(root, "lib.so", 1)
            self.assertEqual(contract.product, "stripped")
            summary.write_text(
                summary.read_text(encoding="utf-8").replace(
                    '"objects_stripped":1', '"objects_stripped":0',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(Exception, "instruction-map contract"):
                _instruction_map_contract(root, "lib.so", 1)
        with tempfile.TemporaryDirectory() as temporary:
            legacy = _instruction_map_contract(Path(temporary), "lib.so", 1)
        self.assertEqual(legacy.product, "embedded")

    def test_changed_entry_patch_and_unknown_external_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(
                Path(temporary), patch="mov w0, w0", external="bl unknown_boundary",
            )
            record = self._record(end=28)
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertIn("entry_frame", violations.counts)
        self.assertIn("external_branch", violations.counts)

    def test_product_dispatch_relocation_requires_call_opcode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary), external="bl sr_dispatch_call")
            record = {**self._record(end=28), "transfer": "dispatch_call"}
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary), external="b sr_dispatch_call")
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertEqual(violations.counts["product_transfer_relocation"], 1)

    def test_transfer_bindings_require_return_tail_continuation_and_exact_table(self) -> None:
        function = SimpleNamespace(
            function_id="fixture:function",
            returns={0x100},
            tail_edges={0x104: "function_entry", 0x108: "cold_or_shared_fragment"},
            jump_tables={0x10C: (0x120, 0x124)},
        )
        records = (
            {"rva": 0x100, "transfer": "return"},
            {"rva": 0x104, "transfer": "tail"},
            {"rva": 0x108, "transfer": "continuation"},
            {"rva": 0x10C, "transfer": "jump_table"},
        )
        source = """.Lg_00000100:
ldr w17, [x29, #16]
eor w17, w17, w16
cbnz w17, .Lbad
ldp x29, x30, [sp], #32
ret
.Lge_00000100:
.Lg_00000104:
ldp x29, x30, [sp], #32
b sr_f_10000200
.Lge_00000104:
.Lg_00000108:
b sr_fc_10000204
.Lge_00000108:
.Lg_0000010c:
b .Lg_00000120
b .Lg_00000124
.Lge_0000010c:
"""
        violations = _Violations()
        _audit_transfer_rules(function, records, source, violations)
        self.assertEqual(violations.total, 0)
        broken = _Violations()
        _audit_transfer_rules(
            function, records, source.replace("b .Lg_00000124", "b .Lg_00000128"), broken,
        )
        self.assertEqual(broken.counts["jump_table_binding"], 1)

    def test_masked_qualified_bytes_bind_full_template_identity(self) -> None:
        record = {"template_hash": "identity"}
        qualified = {
            "qualified_bytes": "11223344",
            "byte_mask": "ffff00ff",
            "template_hash": "identity",
        }
        self.assertTrue(_qualified_bytes_match(bytes.fromhex("1122aa44"), qualified, record))
        self.assertFalse(_qualified_bytes_match(bytes.fromhex("1022aa44"), qualified, record))
        self.assertFalse(_qualified_bytes_match(
            bytes.fromhex("1122aa44"), {**qualified, "template_hash": "other"}, record,
        ))

    def test_prefix_only_product_binding_requires_semantic_audit(self) -> None:
        record = {"template_hash": "identity", "transfer": "dispatch_call"}
        qualified = {
            "qualified_bytes": "1122334402000014",
            "byte_mask": "ffffffff000000fc",
            "binding_prefix_bytes": "11223344",
            "binding_prefix_mask": "ffffffff",
            "template_hash": "identity",
        }
        product = bytes.fromhex("1122334400000094")
        self.assertFalse(_qualified_bytes_match(product, qualified, record))
        self.assertTrue(_qualified_bytes_match(
            product, qualified, record, product_binding_verified=True,
        ))
        self.assertFalse(_qualified_bytes_match(
            bytes.fromhex("1022334400000094"), qualified, record,
            product_binding_verified=True,
        ))

    def test_product_control_binding_is_regenerated_from_packet_facts(self) -> None:
        pc = SimpleNamespace(
            rva=0x100, isa="A32", size=4,
            encoding=bytes.fromhex("13ff2fe1"), it_cond=None,
        )
        function = SimpleNamespace(
            function_id="fixture:function", pcs=[pc], call_branches=set(),
            indirect_call_idioms={0x100}, returns=set(), jump_tables={},
            terminal_indirect={}, tail_edges={}, catch_owner=False,
        )
        record = {
            "rva": 0x100, "guest_pc": 0x10000100, "transfer": "dispatch_call",
        }
        self.assertEqual(
            _expected_product_control_lines(function, record, frozenset()),
            ("mov w16, w3", "bl sr_dispatch_call"),
        )
        source = """.Lg_00000100:
.globl sr_fc_10000100
sr_fc_10000100:
mov w16, w3
bl sr_dispatch_call
.Lge_00000100:
"""
        violations = _Violations()
        verified = _audit_transfer_rules(
            function, (record,), source, violations, require_product_bindings=True,
        )
        self.assertEqual(violations.total, 0)
        self.assertEqual(verified, frozenset({0x100}))
        near_miss = _Violations()
        rejected = _audit_transfer_rules(
            function, (record,), source.replace("bl sr_dispatch_call", "b sr_dispatch_call"),
            near_miss, require_product_bindings=True,
        )
        self.assertEqual(rejected, frozenset())
        self.assertEqual(near_miss.counts["product_transfer_binding"], 1)

    def test_direct_call_idiom_binds_decoded_target_with_call26(self) -> None:
        pc = SimpleNamespace(
            rva=0x100, isa="A32", size=4,
            encoding=bytes.fromhex("010000ea"), it_cond=None,
        )
        function = SimpleNamespace(
            function_id="fixture:function", pcs=[pc], call_branches={0x100},
            indirect_call_idioms=set(), returns=set(), jump_tables={},
            terminal_indirect={}, tail_edges={}, catch_owner=False,
        )
        record = {"rva": 0x100, "guest_pc": 0x10000100, "transfer": "call"}
        entries = frozenset({"sr_f_1000010c"})
        self.assertEqual(
            _expected_product_control_lines(function, record, entries),
            ("bl sr_f_1000010c",),
        )
        self.assertIsNone(_expected_product_control_lines(
            function, record, frozenset({"sr_f_10000110"}),
        ))

    def test_branch_decoder_handles_forward_and_backward_forms(self) -> None:
        self.assertEqual(_direct_branch_target(0x14000002, 0x10), 0x18)
        self.assertEqual(_direct_branch_target(0x17FFFFFF, 0x10), 0x0C)
        self.assertEqual(_direct_branch_target(0x54000040, 0x10), 0x18)

    def test_only_declared_fallback_may_lack_f_tier_bytes(self) -> None:
        self.assertEqual(
            _missing_f_tier_disposition({"ownership": "fallback_lookup_qualified"}),
            "held_out_fallback",
        )
        self.assertEqual(
            _missing_f_tier_disposition({"ownership": "fallback_lookup_qualifie"}),
            "missing_required",
        )
        self.assertEqual(_missing_f_tier_disposition({}), "missing_required")

    def test_exact_pc_promotion_requires_every_shared_owner(self) -> None:
        shared = {
            "rva": 0x100, "guest_pc": 0x10000100, "isa": "A32", "size": 4,
        }
        records = {
            "one": (shared, {
                "rva": 0x104, "guest_pc": 0x10000104, "isa": "A32", "size": 4,
            }),
            "two": (shared, {
                "rva": 0x108, "guest_pc": 0x10000108, "isa": "A32", "size": 4,
            }),
        }
        promoted, denominator = _s_tier_exact_records("lib.so", records, {"one"})
        self.assertEqual(denominator, 3)
        self.assertEqual([item["rva"] for item in promoted], [0x104])
        all_promoted, _ = _s_tier_exact_records("lib.so", records, {"one", "two"})
        self.assertEqual([item["rva"] for item in all_promoted], [0x100, 0x104, 0x108])
        self.assertEqual(all_promoted[0]["owners"], ["one", "two"])

    def test_f_tier_requires_complete_qualified_byte_evidence(self) -> None:
        base = {
            "library": "lib.so",
            "rva": 0x100,
            "instance": {"isa": "A32", "encoding": "00000000", "it_cond": None},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stale = root / "stale.jsonl.gz"
            write_gzip_jsonl(stale, (base,))
            with self.assertRaisesRegex(Exception, "qualified byte evidence"):
                _load_f_tier(stale, "lib.so")
            current = root / "current.jsonl.gz"
            write_gzip_jsonl(current, ({
                **base,
                "qualified_bytes": "01020304",
                "byte_mask": "ffffffff",
                "binding_prefix_bytes": "",
                "binding_prefix_mask": "",
            },))
            self.assertEqual(set(_load_f_tier(current, "lib.so")), {0x100})


if __name__ == "__main__":
    unittest.main()
