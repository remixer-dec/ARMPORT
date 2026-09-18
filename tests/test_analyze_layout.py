from __future__ import annotations

import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from armport.analyze import analyze_functions
from armport.context import build_signature_context, parse_jni_symbol
from armport.errors import ProviderError
from armport.layout import (
    layouts_for_function,
    plan_layouts,
    validate_and_freeze_layouts,
)
from armport.provenance import trace_function_provenance
from armport.models import FunctionPacket

from .helpers import packet
from .wide_pilot_fixture import (
    pilot_artifacts, pilot_packets, pilot_prototypes,
    _imm as _pilot_imm, _store as _pilot_store,
)


class AnalyzeAndLayoutTests(unittest.TestCase):
    def test_w20_freezes_data_pointer_only_pilot_and_revalidates(self) -> None:
        _, _, candidates, frozen = pilot_artifacts()
        self.assertEqual(frozen["ledger_version"], 3)
        families = {item["object_family"]: item for item in frozen["object_families"]}
        record = families["mixed_record"]
        self.assertEqual(record["outcome"], "wide_data64")
        self.assertEqual(
            [(field["armv7_width"], field["aarch64_width"],
              field["aarch64_offset"]) for field in record["fields"]],
            [(4, 4, 0), (4, 8, 8)],
        )
        self.assertEqual((record["armv7_size"], record["aarch64_size"]), (8, 16))
        self.assertEqual((record["armv7_alignment"], record["aarch64_alignment"]),
                         (4, 8))
        self.assertEqual(families["pointer_table"]["aarch64_size"], 24)
        self.assertEqual(
            {item["aarch64_stride"] for item in families["pointer_table"]["stride_facts"]},
            {8},
        )
        self.assertEqual(
            validate_and_freeze_layouts(frozen, candidates), frozen
        )

    def test_w20_record_array_and_copy_count_are_derived(self) -> None:
        source_size = {"kind": "constant", "value": 24, "expression": "24"}
        candidate = {
            "candidate_id": "record_candidate", "function_id": "m:f",
            "origin": {"origin_id": "m:f:object", "kind": "allocation"},
            "fields": [
                {"armv7_offset": 0, "observed_widths": [4],
                 "suggested_role": "signed_integer", "confidence": 0.9},
                {"armv7_offset": 4, "observed_widths": [4],
                 "suggested_role": "pointer", "confidence": 0.9},
                {"armv7_offset": 8, "observed_widths": [4],
                 "suggested_role": "size", "confidence": 0.9},
            ],
            "allocation_sites": [{"site_id": "alloc", "armv7_size": source_size}],
            "copy_sites": [{"site_id": "copy", "armv7_size": source_size,
                            "source": {"origin_id": "m:f:object"},
                            "destination": {"origin_id": "m:f:object"}}],
            "stride_sites": [{"site_id": "stride", "armv7_stride": 12,
                              "access_width": 4, "record_evidence": True}],
        }
        candidates = {"object_candidates": [candidate]}
        family = {
            "object_family": "record", "source_candidates": ["record_candidate"],
            "outcome": "wide_data64", "armv7_size": 12,
            "fields": [
                {"armv7_offset": 0, "aarch64_offset": 0,
                 "role": "signed_integer", "confidence": 1.0},
                {"armv7_offset": 4, "aarch64_offset": 8,
                 "role": "pointer", "confidence": 1.0},
                {"armv7_offset": 8, "aarch64_offset": 16,
                 "role": "size", "confidence": 1.0},
            ],
            "allocation_facts": [{"site_id": "alloc"}],
            "copy_facts": [{"site_id": "copy"}],
            "stride_facts": [{"site_id": "stride", "role": "record_array"}],
        }
        document = {"ledger_version": 3,
                    "selected_families": [family["object_family"]],
                    "object_families": [family],
                    "unresolved_candidates": []}
        frozen = validate_and_freeze_layouts(document, candidates)
        result = frozen["object_families"][0]
        self.assertEqual((result["armv7_size"], result["aarch64_size"]), (12, 24))
        self.assertEqual(result["stride_facts"][0]["aarch64_stride"], 24)
        for kind in ("allocation_facts", "copy_facts"):
            fact = result[kind][0]
            self.assertEqual(fact["aarch64_size"], 48)
            self.assertEqual(fact["target_size_expression"]["element_count"], 2)
            self.assertEqual(fact["element_count_provenance"]["source_element_size"], 12)
        self.assertEqual(result["copy_facts"][0]["source_family"], "record")
        self.assertEqual(validate_and_freeze_layouts(frozen, candidates), frozen)

        mutations = {
            "old_offset": lambda value: value["fields"][1].__setitem__("aarch64_offset", 4),
            "scalar_widened": lambda value: value["fields"][2].__setitem__("aarch64_width", 8),
            "old_size": lambda value: value.__setitem__("aarch64_size", 12),
            "old_stride": lambda value: value["stride_facts"][0].__setitem__("aarch64_stride", 12),
            "old_allocation": lambda value: value["allocation_facts"][0].__setitem__("aarch64_size", 24),
            "stale_copy_family": lambda value: value["copy_facts"][0].__setitem__("destination_family", "other"),
            "missing_copy": lambda value: value.__setitem__("copy_facts", []),
            "partial_copy": lambda value: candidate["copy_sites"][0].__setitem__(
                "armv7_size", {"kind": "constant", "value": 4}),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                changed = deepcopy(frozen)
                changed_family = changed["object_families"][0]
                source_candidates = deepcopy(candidates)
                if label == "partial_copy":
                    source_candidates["object_candidates"][0]["copy_sites"][0]["armv7_size"] = {
                        "kind": "constant", "value": 4,
                    }
                else:
                    mutate(changed_family)
                with self.assertRaises(ProviderError):
                    validate_and_freeze_layouts(changed, source_candidates)

    def test_w12_union_and_bitfield_overlay_cannot_freeze_pilot_pointer(self) -> None:
        _, _, candidates, layouts = pilot_artifacts()
        for name, overlay in {
            "union": {
                "armv7_offset": 4, "aarch64_offset": 8,
                "role": "unsigned_integer", "confidence": 1.0,
            },
            "bitfield": {
                "armv7_offset": 5, "aarch64_offset": 9,
                "role": "unsigned_integer", "confidence": 1.0,
            },
        }.items():
            with self.subTest(name=name):
                families = deepcopy(layouts["object_families"])
                record = next(
                    item for item in families
                    if item["object_family"] == "mixed_record"
                )
                record["fields"].append(overlay)
                with self.assertRaises(ProviderError):
                    validate_and_freeze_layouts(
                        {"object_families": families, "unresolved_candidates": []},
                        candidates,
                    )

    def test_w12_pilot_exact_alias_clusters_generalize_and_fail_closed(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        self.assertEqual(len(functions), 11)
        self.assertEqual(len(candidates["object_clusters"]), 3)
        self.assertEqual(len(layouts["object_families"]), 3)
        self.assertTrue(any(
            edge["kind"] == "wide_exact_pointer_transfer"
            for edge in candidates["evidence_edges"]
        ))

        shifted = pilot_packets()
        record = next(item for item in shifted if item["symbol"] == "forward_record")
        for instruction in record["instructions"]:
            instruction["offset"] += 4
        record["instructions"].insert(0, _pilot_imm(0, "r3", 0))
        _, shifted_context, shifted_candidates, shifted_layouts = pilot_artifacts(
            packets=shifted
        )
        self.assertEqual(len(shifted_candidates["object_clusters"]), 3)
        self.assertEqual(len(shifted_layouts["object_families"]), 3)
        self.assertEqual(
            sorted(shifted_context["known_prototypes"]),
            sorted(context["known_prototypes"]),
        )

        # A second reachable writer removes the unique store/reload proof.
        ambiguous = pilot_packets()
        record = next(item for item in ambiguous if item["symbol"] == "forward_record")
        for instruction in record["instructions"][1:]:
            instruction["offset"] += 4
        record["instructions"].insert(1, _pilot_store(4, "r1", "r0", 4))
        _, _, ambiguous_candidates = analyze_functions(
            ambiguous, prototypes=pilot_prototypes(),
            address_profile="wide_data64",
        )
        self.assertGreater(len(ambiguous_candidates["object_clusters"]), 3)

        # A generic deallocator called with several families is a valid call
        # shape, but its one formal parameter cannot merge those families.
        shared_callee = pilot_packets()
        entry = next(item for item in shared_callee if item["symbol"] == "entry")
        for instruction in entry["instructions"]:
            if instruction["mnemonic"] == "bl" and instruction["operands"][0][
                "label"
            ] in {"release_record", "release_table"}:
                instruction["operands"][0]["label"] = "release_payload"
        _, _, shared_candidates = analyze_functions(
            shared_callee, prototypes=pilot_prototypes(),
            address_profile="wide_data64",
        )
        self.assertEqual(len(shared_candidates["object_clusters"]), 3)

    def test_wide_nullable_internal_return_keeps_every_path_fact(self) -> None:
        caller = packet(
            function_id="m:nullable_caller", symbol="nullable_caller",
            calls=["nullable_helper"],
            instructions=[_call_instruction(0, "nullable_helper"),
                          _return_instruction(4)],
        )
        helper = packet(
            function_id="m:nullable_helper", symbol="nullable_helper",
            instructions=[
                {"offset": 0, "mnemonic": "cmp", "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 0},
                ], "registers_read": ["r1"], "registers_written": []},
                {"offset": 4, "mnemonic": "beq",
                 "operands": [{"type": "target", "label": ".Lsrc_000c"}],
                 "registers_read": [], "registers_written": []},
                _return_instruction(8),
                _immediate_instruction(12, "mov", "r0", 0),
                _return_instruction(16),
            ],
        )
        _, _, document = analyze_functions(
            [caller, helper], prototypes={"functions": {
                "nullable_helper": {
                    "arguments": [{"role": "pointer"},
                                  {"role": "signed_integer"}],
                    "return_role": "pointer",
                    "provenance": "user_prototype",
                },
            }}, address_profile="wide_data64",
        )
        caller_trace = next(item for item in document["provenance"]
                            if item["function_id"] == "m:nullable_caller")
        returned = caller_trace["wide_call_returns"][0]
        self.assertEqual(len(returned["return_site_facts"]), 2)
        self.assertEqual(returned["reason_code"], "LAYOUT_FAMILY_INCOMPLETE")

    def test_wide_pointer_masking_is_typed_unresolved_arithmetic(self) -> None:
        source = packet(
            function_id="m:mask", symbol="mask",
            instructions=[{
                "offset": 0, "mnemonic": "and",
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 255},
                ],
                "registers_read": ["r0"], "registers_written": ["r2"],
            }, _return_instruction(4)],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"mask": {"arguments": [{"role": "pointer"}]}},
            capture_wide_uses=True,
        )
        self.assertEqual(trace["wide_comparisons"][0]["reason_code"],
                         "POINTER_MASKING_UNRESOLVED")
        self.assertTrue(any(item["destination_kind"] == "integer"
                            for item in trace["wide_storage_escapes"]))

    def test_wide_conflicting_join_reaches_later_use_as_unresolved(self) -> None:
        source = packet(
            function_id="m:join_conflict", symbol="join_conflict",
            instructions=[
                {"offset": 0, "mnemonic": "cmp", "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ], "registers_read": ["r2"], "registers_written": []},
                {"offset": 4, "mnemonic": "beq",
                 "operands": [{"type": "target", "label": ".Lsrc_0010"}],
                 "registers_read": [], "registers_written": []},
                _register_instruction(8, "mov", "r4", "r0"),
                {"offset": 12, "mnemonic": "b",
                 "operands": [{"type": "target", "label": ".Lsrc_0014"}],
                 "registers_read": [], "registers_written": ["pc"]},
                _immediate_instruction(16, "mov", "r4", 7),
                _load_instruction(20, "r1", "r4", 0),
                _return_instruction(24),
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"join_conflict": {"arguments": [{"role": "pointer"}]}},
            capture_wide_uses=True,
        )
        self.assertTrue(any(item["reason_code"] == "POINTER_ROLE_CONFLICT"
                            for item in trace["wide_join_sites"]))
        self.assertTrue(any(
            item["instruction_offset"] == 20
            and item["reason_code"] == "POINTER_ROLE_CONFLICT"
            for item in trace["wide_use_sites"]
        ))

    def test_wide_pointer_array_index_is_rejected(self) -> None:
        source = packet(
            function_id="m:index_role", symbol="index_role",
            instructions=[{
                "offset": 0, "mnemonic": "ldr",
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "memory", "base": "r0", "index": "r1",
                     "displacement": 8, "shift_value": 2},
                ],
                "registers_read": ["r0", "r1"],
                "registers_written": ["r2"],
            }, _return_instruction(4)],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"index_role": {"arguments": [
                {"role": "pointer"}, {"role": "pointer"},
            ]}}, capture_wide_uses=True,
        )
        self.assertEqual(trace["wide_array_accesses"][0]["source_stride"], 4)
        self.assertTrue(any(item["register"] == "r1"
                            and item["kind"] == "array_index"
                            and item["reason_code"] == "POINTER_ROLE_CONFLICT"
                            for item in trace["wide_use_sites"]))

    def test_wide_first_memory_base_requires_pointer_proof(self) -> None:
        source = packet(
            function_id="m:first_base", symbol="first_base",
            instructions=[
                _load_instruction(0, "r2", "r0", 4),
                _return_instruction(4),
            ],
        )
        for role, reason in (
            (None, "UNRESOLVED_POINTER_PRODUCER"),
            ("signed_integer", "POINTER_ROLE_CONFLICT"),
            ("pointer", None),
        ):
            with self.subTest(role=role):
                prototype = {"arguments": [{"role": role}]} if role else {}
                trace = trace_function_provenance(
                    FunctionPacket.from_dict(source),
                    {"first_base": prototype}, capture_wide_uses=True,
                )
                use = next(item for item in trace["wide_use_sites"]
                           if item["instruction_offset"] == 0)
                self.assertEqual(use.get("reason_code"), reason)

    def test_wide_copy_rejects_missing_and_pointer_byte_counts(self) -> None:
        memcpy = {"arguments": [
            {"role": "pointer"}, {"role": "pointer"}, {"role": "size"},
        ], "arguments_complete": True, "return_role": "pointer",
            "provenance": "builtin_android_bionic"}
        cases = (
            ("missing", [
                _register_instruction(0, "mov", "r2", "r6"),
                _call_instruction(4, "memcpy"),
            ], ["pointer", "pointer"], "COPY_SIZE_UNRESOLVED"),
            ("pointer", [_call_instruction(0, "memcpy")],
             ["pointer", "pointer", "pointer"], "POINTER_ROLE_CONFLICT"),
        )
        for name, instructions, roles, expected in cases:
            with self.subTest(name=name):
                source = packet(
                    function_id=f"m:copy_{name}", symbol=f"copy_{name}",
                    calls=["memcpy"], instructions=instructions,
                )
                trace = trace_function_provenance(
                    FunctionPacket.from_dict(source),
                    {f"copy_{name}": {"arguments": [
                        {"role": role} for role in roles
                    ]}, "memcpy": memcpy}, capture_wide_uses=True,
                )
                self.assertEqual(trace["wide_copy_uses"][0]["reason_code"],
                                 expected)

    def test_wide_branch_local_transfers_are_conditional_after_join_is_not(self) -> None:
        source = packet(
            function_id="m:branch_roles", symbol="branch_roles", calls=["free"],
            instructions=[
                {"offset": 0, "mnemonic": "cmp", "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ], "registers_read": ["r0"], "registers_written": []},
                {"offset": 4, "mnemonic": "beq",
                 "operands": [{"type": "target", "label": ".Lsrc_0010"}],
                 "registers_read": [], "registers_written": []},
                _register_instruction(8, "mov", "r4", "r0"),
                {"offset": 12, "mnemonic": "b",
                 "operands": [{"type": "target", "label": ".Lsrc_0014"}],
                 "registers_read": [], "registers_written": ["pc"]},
                _register_instruction(16, "mov", "r4", "r0"),
                _register_instruction(20, "mov", "r0", "r4"),
                _call_instruction(24, "free"), _return_instruction(28),
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"branch_roles": {"arguments": [{"role": "pointer"}]},
             "free": {"arguments": [{"role": "pointer"}],
                      "arguments_complete": True}},
            capture_wide_uses=True,
        )
        by_offset = {item["instruction_offset"]: item
                     for item in trace["wide_alias_transfers"]}
        self.assertTrue(by_offset[8]["conditional"])
        self.assertTrue(by_offset[16]["conditional"])
        self.assertFalse(by_offset[20]["conditional"])
        self.assertFalse(trace["wide_lifecycle_sites"][0]["conditional"])

    def test_wide_realloc_interior_pointer_and_indirect_escape(self) -> None:
        source = packet(
            function_id="m:resize", symbol="resize", calls=["realloc"],
            instructions=[
                _register_instruction(0, "mov", "r4", "r0"),
                {
                    "offset": 4, "mnemonic": "add",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "register", "name": "r4"},
                        {"type": "immediate", "value": 12},
                    ],
                    "registers_read": ["r4"], "registers_written": ["r4"],
                },
                _register_instruction(8, "mov", "r0", "r4"),
                _immediate_instruction(12, "mov", "r1", 64),
                _call_instruction(16, "realloc"),
                _register_instruction(20, "mov", "r5", "r0"),
                {
                    "offset": 24, "mnemonic": "eor",
                    "operands": [
                        {"type": "register", "name": "r6"},
                        {"type": "register", "name": "r5"},
                        {"type": "register", "name": "r1"},
                    ],
                    "registers_read": ["r5", "r1"],
                    "registers_written": ["r6"],
                },
                _register_instruction(28, "mov", "r0", "r6"),
                {
                    "offset": 32, "mnemonic": "blx",
                    "operands": [{"type": "register", "name": "r7"}],
                    "registers_read": ["r7"],
                    "registers_written": ["lr", "pc"],
                },
                _return_instruction(36),
            ],
        )
        prototypes = {
            "resize": {"arguments": [{"role": "pointer"}],
                       "provenance": "user_prototype"},
            "realloc": {"arguments": [
                {"role": "pointer"}, {"role": "size"},
            ], "arguments_complete": True, "return_role": "pointer",
                "provenance": "builtin_android_bionic"},
        }
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source), prototypes, capture_wide_uses=True
        )
        lifecycle = trace["wide_lifecycle_sites"][0]
        self.assertEqual(lifecycle["operation"], "resize")
        self.assertEqual(lifecycle["old_object"]["bias"], 12)
        self.assertEqual(lifecycle["source_size_arguments"][0]["value"], 64)
        self.assertEqual(lifecycle["failure_null_path"], "may_return_null")
        self.assertEqual(
            next(item for item in trace["wide_alias_transfers"]
                 if item["instruction_offset"] == 4)["constant_bias"], 12
        )
        uses = {item["instruction_offset"]: item for item in trace["wide_use_sites"]
                if item["register"] in {"r5", "r6", "r0"}}
        self.assertEqual(uses[24]["reason_code"], "UNRESOLVED_POINTER_USE")
        self.assertEqual(uses[28]["reason_code"], "UNRESOLVED_POINTER_PRODUCER")
        self.assertEqual(uses[32]["reason_code"], "INDIRECT_CALL_TARGET_UNRESOLVED")
        self.assertTrue(any(item["kind"] == "unresolved"
                            for item in trace["wide_producers"]))

    def test_wide_conditional_producer_field_store_and_ordering_reject(self) -> None:
        source = packet(
            function_id="m:conditional", symbol="conditional",
            instructions=[
                _register_instruction(0, "mov", "r4", "r0"),
                _register_instruction(4, "moveq", "r5", "r4"),
                _load_instruction(8, "r2", "r5", 0),
                {
                    "offset": 12, "mnemonic": "str",
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "memory", "base": "r1", "index": None,
                         "displacement": 4},
                    ],
                    "registers_read": ["r0", "r1"], "registers_written": [],
                },
                {
                    "offset": 16, "mnemonic": "cmp",
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0},
                    ],
                    "registers_read": ["r0"], "registers_written": [],
                },
                {"offset": 20, "mnemonic": "bgt",
                 "operands": [{"type": "target", "label": ".Lsrc_001c"}],
                 "registers_read": [], "registers_written": []},
                _return_instruction(24), _return_instruction(28),
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"conditional": {"arguments": [
                {"role": "pointer"}, {"role": "pointer"},
            ], "provenance": "user_prototype"}},
            capture_wide_uses=True,
        )
        self.assertTrue(any(
            item["instruction_offset"] == 8
            and item["reason_code"] == "UNRESOLVED_POINTER_PRODUCER"
            for item in trace["wide_use_sites"]
        ))
        self.assertTrue(any(
            item["destination_kind"] == "known_field"
            and item["reason_code"] == "LAYOUT_FAMILY_INCOMPLETE"
            for item in trace["wide_storage_escapes"]
        ))
        self.assertEqual(trace["wide_comparisons"][0]["reason_code"],
                         "POINTER_ORDERING_UNRESOLVED")

    def test_wide_direct_call_inference_uses_instruction_index(self) -> None:
        caller = packet(
            function_id="m:caller", symbol="caller", calls=[],
            instructions=[
                _call_instruction(0, "helper"),
                _load_instruction(4, "r2", "r0", 0),
                _return_instruction(8),
            ],
        )
        helper = packet(
            function_id="m:helper", symbol="helper",
            instructions=[_return_instruction(0)],
        )
        _, _, document = analyze_functions(
            [caller, helper],
            prototypes={"functions": {"helper": {
                "arguments": [{"role": "pointer"}],
                "provenance": "user_prototype",
            }}},
            address_profile="wide_data64",
        )
        traces = {item["function_id"]: item for item in document["provenance"]}
        self.assertEqual(traces["m:caller"]["wide_field_accesses"][0][
            "object_origin_id"], "m:caller:call_return:0")
        self.assertEqual(traces["m:caller"]["wide_call_returns"][0][
            "target_function_id"], "m:helper")

    def test_wide_pointer_comparison_and_subtraction_are_fail_closed(self) -> None:
        source = packet(
            function_id="m:compare", symbol="compare",
            instructions=[
                {"offset": 0, "mnemonic": "cmp", "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ], "registers_read": ["r0", "r1"], "registers_written": []},
                {"offset": 4, "mnemonic": "beq",
                 "operands": [{"type": "target", "label": ".Lsrc_000c"}],
                 "registers_read": [], "registers_written": []},
                {"offset": 8, "mnemonic": "sub", "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ], "registers_read": ["r0", "r1"],
                 "registers_written": ["r2"]},
                _return_instruction(12),
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"compare": {"arguments": [
                {"role": "pointer"}, {"role": "pointer"},
            ]}}, capture_wide_uses=True,
        )
        self.assertTrue(all(item.get("reason_code") is None
                            for item in trace["wide_comparisons"]
                            if item["instruction_offset"] == 0))
        self.assertTrue(all(item["reason_code"] == "UNRESOLVED_POINTER_USE"
                            for item in trace["wide_comparisons"]
                            if item["instruction_offset"] == 8))
        self.assertFalse(any(item["value"].get("kind") == "size"
                             for item in trace["return_values"]
                             if isinstance(item["value"], dict)))

    def test_wide_indexed_records_cover_field_copy_stack_and_calls(self) -> None:
        source = packet(
            function_id="m:indexed",
            symbol="indexed",
            calls=["memcpy"],
            instructions=[
                _register_instruction(0, "mov", "r4", "r0"),
                _load_instruction(4, "r2", "r4", 4),
                _load_instruction(8, "r3", "r2", 0),
                {
                    "offset": 12, "mnemonic": "cmp",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "immediate", "value": 0},
                    ],
                    "registers_read": ["r4"], "registers_written": [],
                },
                {
                    "offset": 16, "mnemonic": "str",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "memory", "base": "sp", "index": None,
                         "displacement": 8},
                    ],
                    "registers_read": ["r4", "sp"], "registers_written": [],
                },
                _register_instruction(20, "mov", "r0", "r4"),
                _register_instruction(24, "mov", "r1", "r4"),
                _immediate_instruction(28, "mov", "r2", 8),
                _call_instruction(32, "memcpy"),
                _return_instruction(36),
            ],
        )
        prototypes = {
            "indexed": {
                "arguments": [{"role": "pointer"}],
                "arguments_complete": True,
                "provenance": "user_prototype",
            },
            "memcpy": {
                "arguments": [
                    {"role": "pointer"}, {"role": "pointer"},
                    {"role": "size"},
                ],
                "arguments_complete": True,
                "return_role": "pointer",
                "provenance": "builtin",
            },
        }
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source), prototypes,
            capture_wide_uses=True,
        )
        loaded = next(item for item in trace["wide_producers"]
                      if item["kind"] == "loaded_pointer_field_candidate")
        self.assertEqual(loaded["role"], "unresolved")
        self.assertEqual(loaded["inferred_role"], "pointer")
        self.assertEqual(loaded["reason_code"], "LAYOUT_FAMILY_INCOMPLETE")
        self.assertEqual(trace["wide_alias_transfers"][0]["constant_bias"], 0)
        self.assertEqual(trace["wide_field_accesses"][0]["source_offset"], 4)
        self.assertEqual(trace["wide_comparisons"][0]["kind"], "null_comparison")
        self.assertEqual(trace["wide_stack_sites"][0]["reason_code"],
                         "SOURCE_STACK_SLOT_UNRESOLVED")
        self.assertEqual(trace["wide_copy_uses"][0]["byte_count"]["value"], 8)
        pointer_arguments = [
            item for item in trace["wide_call_arguments"]
            if item["value_role"] == "pointer"
        ]
        self.assertEqual(len(pointer_arguments), 2)
        self.assertTrue(all(item["reason_code"] is None for item in pointer_arguments))
        self.assertTrue(any(item["destination_kind"] == "source_stack_slot"
                            for item in trace["wide_storage_escapes"]))
        reversed_source = dict(source)
        reversed_source["instructions"] = list(reversed(source["instructions"]))
        self.assertEqual(
            trace,
            trace_function_provenance(
                FunctionPacket.from_dict(reversed_source), prototypes,
                capture_wide_uses=True,
            ),
        )

    def test_wide_role_conflict_null_join_and_unknown_use_are_recorded(self) -> None:
        source = packet(
            function_id="m:wide_conflicts",
            symbol="wide_conflicts",
            instructions=[
                {
                    "offset": 0, "mnemonic": "cmp",
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r1"},
                    ],
                    "registers_read": ["r0", "r1"], "registers_written": [],
                },
                {
                    "offset": 4, "mnemonic": "beq",
                    "operands": [{"type": "target", "label": ".Lsrc_0010"}],
                    "registers_read": [], "registers_written": [],
                },
                _register_instruction(8, "mov", "r4", "r0"),
                {
                    "offset": 12, "mnemonic": "b",
                    "operands": [{"type": "target", "label": ".Lsrc_0014"}],
                    "registers_read": [], "registers_written": ["pc"],
                },
                _immediate_instruction(16, "mov", "r4", 0),
                _load_instruction(20, "r2", "r4", 0),
                {
                    "offset": 24, "mnemonic": "eor",
                    "operands": [
                        {"type": "register", "name": "r5"},
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r1"},
                    ],
                    "registers_read": ["r0", "r1"],
                    "registers_written": ["r5"],
                },
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"wide_conflicts": {
                "arguments": [{"role": "pointer"}, {"role": "signed_integer"}],
                "provenance": "user_prototype",
            }},
            capture_wide_uses=True,
        )
        self.assertTrue(any(item["reason_code"] == "POINTER_ROLE_CONFLICT"
                            for item in trace["wide_comparisons"]))
        self.assertTrue(any(item["kind"] == "nullable_pointer_candidate"
                            for item in trace["wide_join_sites"]))
        self.assertTrue(any(item["instruction_offset"] == 24
                            and item["reason_code"] == "UNRESOLVED_POINTER_USE"
                            for item in trace["wide_use_sites"]))
        mixed = packet(
            function_id="m:mixed_roles",
            symbol="mixed_roles",
            calls=["invoke"],
            instructions=[
                _load_instruction(0, "r2", "r1", 4),
                _call_instruction(4, "invoke"),
            ],
        )
        mixed_trace = trace_function_provenance(
            FunctionPacket.from_dict(mixed),
            {
                "mixed_roles": {"arguments": [
                    {"role": "pointer"}, {"role": "code_pointer"},
                ]},
                "invoke": {
                    "arguments": [{"role": "code_pointer"}],
                    "arguments_complete": True,
                },
            },
            capture_wide_uses=True,
        )
        self.assertTrue(any(
            item.get("reason_code") == "MIXED_CODE_DATA_POINTER"
            for item in mixed_trace["wide_use_sites"]
        ))
        self.assertEqual(
            mixed_trace["wide_call_arguments"][0]["reason_code"],
            "MIXED_CODE_DATA_POINTER",
        )

    def test_wide_relocation_slots_remain_unresolved_until_use_closure(self) -> None:
        source = packet(
            function_id="m:global", symbol="global",
            instructions=[{
                "offset": 0, "mnemonic": "str", "relocation": "payload",
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "memory", "base": "r1", "index": None,
                     "displacement": 0},
                ],
                "registers_read": ["r0", "r1"], "registers_written": [],
            }, _return_instruction(4)],
        )
        source["global_references"] = ["payload"]
        inventory = {
            "symbols": {"defined": [
                {"name": "payload", "type": "STT_OBJECT"},
            ]},
            "relocations": [{"entries": [{
                "type": "R_ARM_ABS32", "symbol": "payload",
                "section_offset": 4,
                "target": {
                    "section": ".data", "section_index": 3,
                    "writable": True, "executable": False,
                },
            }]}],
        }
        _, _, document = analyze_functions(
            [source], inventory=inventory,
            prototypes={"functions": {"global": {
                "arguments": [{"role": "pointer"}],
            }}}, address_profile="wide_data64"
        )
        site = document["wide_relocation_sites"][0]
        self.assertEqual(site["target_role"], "data_pointer_candidate")
        self.assertEqual(site["referencing_function_ids"], ["m:global"])
        self.assertEqual(site["producer"]["kind"], "relocated_global")
        self.assertEqual(site["source_width"], 4)
        self.assertEqual(site["reader_writer_closure"], "unresolved")
        self.assertEqual(site["referencing_instruction_ids"],
                         ["m:global:instruction:0"])
        self.assertEqual(site["reason_code"],
                         "GLOBAL_POINTER_RELOCATION_UNRESOLVED")
        trace = document["provenance"][0]
        self.assertTrue(any(item["kind"] == "address_of_global_candidate"
                            and item["instruction_offset"] == 0
                            for item in trace["wide_producers"]))
        self.assertTrue(any(item["destination_kind"] == "known_global"
                            and item["reason_code"]
                            == "GLOBAL_POINTER_RELOCATION_UNRESOLVED"
                            for item in trace["wide_storage_escapes"]))

    def test_wide_indexed_array_and_internal_return_vary_registers_and_offsets(self) -> None:
        for base_register, index_register, displacement in (
            ("r4", "r1", 0), ("r5", "r2", 12),
        ):
            with self.subTest(base=base_register, displacement=displacement):
                caller = packet(
                    function_id=f"m:array_{base_register}",
                    symbol=f"array_{base_register}",
                    calls=["return_pointer"],
                    instructions=[
                        _call_instruction(0, "return_pointer"),
                        _register_instruction(4, "mov", base_register, "r0"),
                        {
                            "offset": 8, "mnemonic": "ldr",
                            "operands": [
                                {"type": "register", "name": "r3"},
                                {"type": "memory", "base": base_register,
                                 "index": index_register,
                                 "displacement": displacement,
                                 "shift_value": 2},
                            ],
                            "registers_read": [base_register, index_register],
                            "registers_written": ["r3"],
                        },
                        _load_instruction(12, "r3", "r3", 0),
                        _return_instruction(16),
                    ],
                )
                helper = packet(
                    function_id="m:return_pointer",
                    symbol="return_pointer",
                    instructions=[_return_instruction(0)],
                )
                _, _, document = analyze_functions(
                    [caller, helper],
                    prototypes={"functions": {
                        "return_pointer": {
                            "arguments": [{"role": "pointer"}],
                            "arguments_complete": True,
                            "return_role": "pointer",
                            "provenance": "user_prototype",
                        },
                    }},
                    address_profile="wide_data64",
                )
                traces = {
                    item["function_id"]: item
                    for item in document["provenance"]
                }
                trace = traces[caller["function_id"]]
                self.assertEqual(
                    trace["wide_array_accesses"][0]["source_stride"], 4
                )
                self.assertEqual(
                    trace["wide_array_accesses"][0]["source_offset"],
                    displacement,
                )
                result = trace["wide_call_returns"][0]
                self.assertEqual(result["target_function_id"], "m:return_pointer")
                self.assertEqual(len(result["return_site_facts"]), 1)
                self.assertEqual(result["prototype_provenance"], "user_prototype")

    def test_wide_stack_arguments_and_return_conflicts_are_explicit(self) -> None:
        caller = packet(
            function_id="m:call_five",
            symbol="call_five",
            calls=["five_args"],
            instructions=[_call_instruction(0, "five_args")],
        )
        callee = packet(
            function_id="m:five_args",
            symbol="five_args",
            instructions=[
                _immediate_instruction(0, "mov", "r0", 7),
                _return_instruction(4),
            ],
        )
        _, _, document = analyze_functions(
            [caller, callee],
            prototypes={"functions": {"five_args": {
                "arguments": [{"role": "signed_integer"}] * 4
                + [{"role": "pointer"}],
                "arguments_complete": True,
                "return_role": "pointer",
                "provenance": "user_prototype",
            }}},
            address_profile="wide_data64",
        )
        trace = next(item for item in document["provenance"]
                     if item["function_id"] == "m:call_five")
        self.assertEqual(
            trace["wide_call_arguments"][-1]["reason_code"],
            "SOURCE_STACK_SLOT_UNRESOLVED",
        )
        self.assertEqual(
            trace["wide_call_returns"][0]["reason_code"],
            "POINTER_ROLE_CONFLICT",
        )
        callee_trace = next(item for item in document["provenance"]
                            if item["function_id"] == "m:five_args")
        self.assertEqual(
            callee_trace["wide_storage_escapes"][0]["reason_code"],
            "POINTER_ROLE_CONFLICT",
        )

    def test_wide_provenance_records_reachable_uses_and_near_misses(self) -> None:
        source = packet(
            function_id="m:wide_uses",
            symbol="wide_uses",
            calls=["consume"],
            instructions=[
                _register_instruction(0, "mov", "r4", "r0"),
                {
                    "offset": 4,
                    "mnemonic": "add",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "register", "name": "r4"},
                        {"type": "immediate", "value": 8},
                    ],
                    "registers_read": ["r4"],
                    "registers_written": ["r4"],
                },
                _load_instruction(8, "r2", "r4", 4),
                {
                    "offset": 12,
                    "mnemonic": "str",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "memory", "base": "r1", "index": None, "displacement": 0},
                    ],
                    "registers_read": ["r4", "r1"],
                    "registers_written": [],
                },
                {
                    "offset": 16,
                    "mnemonic": "lsl",
                    "operands": [
                        {"type": "register", "name": "r5"},
                        {"type": "register", "name": "r4"},
                        {"type": "immediate", "value": 1},
                    ],
                    "registers_read": ["r4"],
                    "registers_written": ["r5"],
                },
                _call_instruction(20, "consume"),
                _return_instruction(24),
            ],
        )
        prototypes = {
            "wide_uses": {
                "arguments": [{"role": "pointer"}, {"role": "signed_integer"}],
                "arguments_complete": True,
            },
            "consume": {
                "arguments": [{"role": "pointer"}],
                "arguments_complete": True,
                "provenance": "user_prototype",
            },
        }
        baseline = trace_function_provenance(FunctionPacket.from_dict(source), prototypes)
        self.assertNotIn("wide_use_sites", baseline)
        wide = trace_function_provenance(
            FunctionPacket.from_dict(source), prototypes, capture_wide_uses=True
        )
        sites = {item["instruction_offset"]: item for item in wide["wide_use_sites"]}
        self.assertEqual(sites[0]["kind"], "alias_transfer")
        self.assertEqual(sites[4]["bias"], 8)
        self.assertEqual(sites[8]["kind"], "field_access")
        self.assertEqual(sites[12]["reason_code"], "POINTER_ESCAPE_OPAQUE")
        self.assertEqual(sites[16]["reason_code"], "POINTER_TRUNCATION_OBSERVABLE")
        self.assertEqual(sites[20]["prototype_provenance"], "user_prototype")
        self.assertEqual(
            [item["site_id"] for item in wide["wide_use_sites"]],
            [item["site_id"] for item in trace_function_provenance(
                FunctionPacket.from_dict(source), prototypes,
                capture_wide_uses=True,
            )["wide_use_sites"]],
        )

    def test_wide_analysis_retains_direct_function_provenance(self) -> None:
        source = packet(function_id="m:plain", symbol="plain")
        _, _, legacy = analyze_functions([source])
        _, context, wide = analyze_functions(
            [source], address_profile="wide_data64"
        )
        self.assertEqual(legacy["provenance"], [])
        self.assertEqual(len(wide["provenance"]), 1)
        self.assertEqual(wide["provenance"][0]["wide_use_sites"], [])
        self.assertEqual(context["address_profile"], "wide_data64")

    def test_wide_lifecycle_includes_sized_delete_without_changing_legacy_registry(
        self,
    ) -> None:
        source = packet(
            function_id="m:lifecycle",
            symbol="lifecycle",
            calls=["malloc", "_ZdlPvj"],
            instructions=[
                _immediate_instruction(0, "mov", "r0", 24),
                _call_instruction(4, "malloc"),
                _register_instruction(8, "mov", "r4", "r0"),
                _register_instruction(12, "mov", "r0", "r4"),
                _immediate_instruction(16, "mov", "r1", 24),
                _call_instruction(20, "_ZdlPvj"),
            ],
        )
        legacy, _ = build_signature_context(
            [source], inventory=None, user_prototypes=None
        )
        wide, _ = build_signature_context(
            [source], inventory=None, user_prototypes=None,
            address_profile="wide_data64",
        )
        self.assertNotIn("_ZdlPvj", legacy)
        self.assertEqual(wide["_ZdlPvj"]["arguments"][0]["role"], "pointer")
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source), wide, capture_wide_uses=True
        )
        self.assertEqual(
            [item["operation"] for item in trace["wide_lifecycle_sites"]],
            ["allocate", "deallocate"],
        )
        self.assertEqual(
            trace["wide_lifecycle_sites"][1]["source_pointer"]["kind"],
            "allocation",
        )

    def test_wide_trace_includes_reachable_unsupported_branch(self) -> None:
        source = packet(
            function_id="m:branch",
            symbol="branch",
            instructions=[
                {
                    "offset": 0, "mnemonic": "cmp",
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0},
                    ],
                    "registers_read": ["r0"], "registers_written": [],
                },
                {
                    "offset": 4, "mnemonic": "beq",
                    "operands": [{"type": "target", "label": ".Lsrc_0010"}],
                    "registers_read": [], "registers_written": [],
                },
                _return_instruction(8),
                {
                    "offset": 12, "mnemonic": "lsl",
                    "operands": [
                        {"type": "register", "name": "r5"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 1},
                    ],
                    "registers_read": ["r0"], "registers_written": ["r5"],
                },
                {
                    "offset": 16, "mnemonic": "lsl",
                    "operands": [
                        {"type": "register", "name": "r6"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 2},
                    ],
                    "registers_read": ["r0"], "registers_written": ["r6"],
                },
                _return_instruction(20),
            ],
        )
        trace = trace_function_provenance(
            FunctionPacket.from_dict(source),
            {"branch": {"arguments": [{"role": "pointer"}]}},
            capture_wide_uses=True,
        )
        offsets = {item["instruction_offset"] for item in trace["wide_use_sites"]}
        self.assertIn(16, offsets)
        self.assertNotIn(12, offsets)
        self.assertEqual(
            next(item for item in trace["wide_use_sites"]
                 if item["instruction_offset"] == 16)["reason_code"],
            "POINTER_TRUNCATION_OBSERVABLE",
        )

    def test_wide_analysis_is_independent_of_packet_order(self) -> None:
        first = packet(
            function_id="m:first", symbol="first",
            instructions=[
                _register_instruction(0, "mov", "r4", "r0"),
                _load_instruction(4, "r2", "r4", 0),
                _return_instruction(8),
            ],
        )
        second = packet(function_id="m:second", symbol="second")
        prototypes = {"functions": {"first": {
            "arguments": [{"role": "pointer"}],
            "provenance": "user_prototype",
        }}}
        _, _, forward = analyze_functions(
            [first, second], prototypes=prototypes, address_profile="wide_data64"
        )
        reversed_first = dict(first)
        reversed_first["instructions"] = list(reversed(first["instructions"]))
        _, _, reversed_document = analyze_functions(
            [second, reversed_first], prototypes=prototypes,
            address_profile="wide_data64",
        )
        def normalized(document: dict) -> bytes:
            return json.dumps(
                {item["function_id"]: {
                    key: value for key, value in item.items()
                    if key.startswith("wide_")
                } for item in document["provenance"]},
                sort_keys=True, separators=(",", ":"),
            ).encode()
        self.assertEqual(
            normalized(forward), normalized(reversed_document),
        )

    def test_tampered_decoder_contract_is_never_classified_as_direct(self) -> None:
        source = packet(function_id="m:decode", symbol="decode")
        source["extraction_evidence"] = {
            "entry_mode_proof": {
                "method": "independent_isa_state_evidence_v3",
                "selected_mode": "arm",
                "decoder_used_to_choose_mode": False,
            },
            "decoder_contract": {
                "schema_version": 3,
                "backend": "capstone",
                "operand_serialization": "stable_structural_v1",
                "architecture": {
                    "machine": "EM_ARM",
                    "elf_class": 32,
                    "endianness": "little",
                },
                "isa_state": "thumb",
                "endianness": "little",
                "required_entry_alignment": 2,
                "control_flow_policy": "recursive_descent_from_proven_entries_v3",
                "linear_sweep": False,
                "skipdata": False,
                "successful_decode_is_not_state_evidence": True,
                "admitted": True,
            },
        }

        analyzed, _, _ = analyze_functions(
            [source], build_layout_graph=False
        )

        self.assertEqual(analyzed[0]["classification"]["lane"], "unsupported")
        self.assertIn(
            "decoder assumptions are missing, inconsistent, or unproved",
            analyzed[0]["classification"]["reasons"],
        )

    def test_coverage_scope_skips_unused_layout_graph_without_changing_lanes(
        self,
    ) -> None:
        direct = packet(function_id="m:direct", symbol="direct")
        unsupported = packet(
            function_id="m:indirect", symbol="indirect", indirect=True
        )

        with (
            patch(
                "armport.analyze._build_layout_candidates"
            ) as build_candidates,
            patch(
                "armport.analyze._cluster_object_candidates"
            ) as cluster_candidates,
        ):
            analyzed, context, document = analyze_functions(
                [direct, unsupported], build_layout_graph=False
            )

        self.assertFalse(build_candidates.called)
        self.assertFalse(cluster_candidates.called)
        self.assertFalse(context["layout_graph_generated"])
        self.assertFalse(document["layout_graph_generated"])
        self.assertEqual(document["object_candidates"], [])
        self.assertEqual(document["object_clusters"], [])
        self.assertEqual(
            {
                item["function_id"]: item["classification"]["lane"]
                for item in analyzed
            },
            {"m:direct": "direct", "m:indirect": "unsupported"},
        )

    def test_pointer_return_inference_retraces_only_affected_callers(
        self,
    ) -> None:
        factory = packet(
            function_id="m:factory",
            symbol="factory",
            calls=["malloc"],
            instructions=[
                _immediate_instruction(0, "mov", "r0", 16),
                _call_instruction(4, "malloc"),
                _return_instruction(8),
            ],
        )
        caller = packet(
            function_id="m:caller",
            symbol="caller",
            calls=["factory"],
            instructions=[
                _call_instruction(0, "factory"),
                _return_instruction(4),
            ],
        )
        unrelated = [
            packet(function_id=f"m:unrelated-{index}", symbol=f"u{index}")
            for index in range(40)
        ]

        with patch(
            "armport.provenance.trace_function_provenance",
            wraps=trace_function_provenance,
        ) as traced:
            _, context, _ = analyze_functions(
                [factory, caller, *unrelated], build_layout_graph=False
            )

        self.assertEqual(
            context["known_prototypes"]["factory"]["return_role"], "pointer"
        )
        self.assertEqual(
            context["known_prototypes"]["caller"]["return_role"], "pointer"
        )
        # One initial pass plus the caller affected by the factory's inferred
        # return role.  Unrelated functions are not retraced.
        self.assertEqual(traced.call_count, len(unrelated) + 3)

    def test_adds_builtin_and_conventional_jni_signatures_without_sources(
        self,
    ) -> None:
        native = packet(
            function_id="m:jni",
            symbol="Java_com_example_Foo_nativeDo__J_3I",
            calls=["malloc"],
        )
        known, evidence = build_signature_context(
            [native], inventory=None, user_prototypes=None
        )

        self.assertEqual(known["malloc"]["return_role"], "pointer")
        self.assertEqual(
            known["malloc"]["provenance"], "builtin_android_bionic"
        )
        native_signature = known[native["symbol"]]
        self.assertTrue(native_signature["arguments_complete"])
        self.assertEqual(
            [item["role"] for item in native_signature["arguments"]],
            ["pointer", "pointer", "signed_integer_64", "pointer"],
        )
        self.assertEqual(
            evidence["jni_exports"][0]["method_name"], "nativeDo"
        )

        on_load = parse_jni_symbol("JNI_OnLoad")
        self.assertIsNotNone(on_load)
        self.assertEqual(on_load[0]["return_role"], "signed_integer")

    def test_jni_name_parser_does_not_treat_escaped_underscore_as_boundary(
        self,
    ) -> None:
        parsed = parse_jni_symbol(
            "Java_com_example_Foo_native_1method__ZC"
        )

        self.assertIsNotNone(parsed)
        prototype, metadata = parsed
        self.assertEqual(metadata["class_name"], "com/example/Foo")
        self.assertEqual(metadata["method_name"], "native_method")
        self.assertEqual(
            [item["role"] for item in prototype["arguments"][2:]],
            ["unsigned_integer", "unsigned_integer"],
        )

    def test_user_prototype_overrides_builtin_evidence(self) -> None:
        source = packet(calls=["malloc"])
        known, evidence = build_signature_context(
            [source],
            inventory=None,
            user_prototypes={
                "functions": {
                    "malloc": {
                        "arguments": [{"role": "unsigned_integer"}],
                        "return_role": "unsigned_integer",
                    }
                }
            },
        )

        self.assertEqual(known["malloc"]["return_role"], "unsigned_integer")
        self.assertEqual(known["malloc"]["provenance"], "user_prototype")
        self.assertEqual(evidence["user_overrides"], ["malloc"])

    def test_classifies_direct_context_and_unsupported_lanes(self) -> None:
        direct = packet(function_id="m:direct", symbol="direct")
        context = packet(
            function_id="m:object",
            symbol="object",
            instructions=[
                {
                    "offset": 0,
                    "mnemonic": "ldr",
                    "operands": [
                        {"type": "register", "name": "r3"},
                        {
                            "type": "memory",
                            "base": "r0",
                            "index": None,
                            "displacement": 4,
                        },
                    ],
                    "registers_read": ["r0"],
                    "registers_written": ["r3"],
                },
                {
                    "offset": 4,
                    "mnemonic": "ldr",
                    "operands": [
                        {"type": "register", "name": "r1"},
                        {
                            "type": "memory",
                            "base": "r3",
                            "index": None,
                            "displacement": 0,
                        },
                    ],
                    "registers_read": ["r3"],
                    "registers_written": ["r1"],
                },
            ],
            memory_accesses=[
                {
                    "instruction_offset": 0,
                    "mnemonic": "ldr",
                    "base": "r0",
                    "index": None,
                    "offset": 4,
                    "width": 4,
                    "direction": "read",
                    "writeback": False,
                    "index_shift": 0,
                }
            ],
        )
        unsupported = packet(
            function_id="m:indirect", symbol="indirect", indirect=True
        )
        analyzed, context_doc, candidates = analyze_functions(
            [direct, context, unsupported]
        )
        lanes = {
            item["function_id"]: item["classification"]["lane"]
            for item in analyzed
        }

        self.assertEqual(lanes["m:direct"], "direct")
        self.assertEqual(lanes["m:object"], "context_sensitive")
        self.assertEqual(lanes["m:indirect"], "unsupported")
        self.assertEqual(context_doc["lane_counts"]["direct"], 1)
        pointer_field = candidates["object_candidates"][0]["fields"][0]
        self.assertEqual(pointer_field["suggested_role"], "pointer")
        self.assertGreater(pointer_field["confidence"], 0.8)

    def test_known_pointer_call_argument_proves_loaded_pointer_field(
        self,
    ) -> None:
        source = packet(
            function_id="m:release",
            symbol="release",
            calls=["free"],
            instructions=[
                _load_instruction(0, "r0", "r1", 4),
                _call_instruction(4, "free"),
            ],
        )

        _, _, document = analyze_functions([source])

        field = document["object_candidates"][0]["fields"][0]
        self.assertEqual(field["suggested_role"], "pointer")
        self.assertEqual(
            field["evidence"][0]["detail"], "passed_to_pointer_argument"
        )

    def test_freezes_complete_layout_and_routes_it_to_function(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "c1",
                    "function_id": "m:f",
                    "fields": [
                        {"armv7_offset": 4, "observed_widths": [4]}
                    ],
                }
            ]
        }
        response = {
            "object_families": [
                {
                    "object_family": "obj_1",
                    "source_candidates": ["c1"],
                    "outcome": "native_lp64",
                    "fields": [
                        {
                            "armv7_offset": 4,
                            "aarch64_offset": 8,
                            "role": "pointer",
                            "confidence": 0.95,
                        }
                    ],
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        }
        frozen = validate_and_freeze_layouts(response, candidates)
        facts, unresolved = layouts_for_function("m:f", candidates, frozen)

        self.assertEqual(unresolved, [])
        self.assertEqual(facts[0]["fields"][0]["aarch64_offset"], 8)

    def test_rejects_layout_response_that_omits_candidate(self) -> None:
        with self.assertRaises(ProviderError):
            validate_and_freeze_layouts(
                {"object_families": [], "unresolved_candidates": []},
                {
                    "object_candidates": [
                        {"candidate_id": "missing", "function_id": "m:f"}
                    ]
                },
            )

    def test_no_provider_freezes_layout_candidates_as_unresolved(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "candidate_1",
                    "function_id": "m:f",
                    "cluster_id": "cluster_1",
                }
            ]
        }

        frozen = plan_layouts(
            provider=None,
            candidates=candidates,
            module_context={},
            functions=[],
        )

        self.assertEqual(frozen["status"], "frozen")
        self.assertEqual(frozen["object_families"], [])
        self.assertEqual(
            frozen["unresolved_candidates"], ["candidate_1"]
        )

    def test_rejects_assigned_family_that_omits_observed_field(self) -> None:
        with self.assertRaisesRegex(ProviderError, "omit observed"):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "obj",
                            "source_candidates": ["c1"],
                            "outcome": "native_lp64",
                            "fields": [],
                        }
                    ],
                    "unresolved_candidates": [],
                },
                {
                    "object_candidates": [
                        {
                            "candidate_id": "c1",
                            "function_id": "m:f",
                            "fields": [
                                {
                                    "armv7_offset": 4,
                                    "observed_widths": [4],
                                }
                            ],
                        }
                    ]
                },
            )

    def test_rejects_moved_field_in_legacy_layout(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot move"):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "obj",
                            "source_candidates": ["c1"],
                            "outcome": "legacy_layout",
                            "fields": [
                                {
                                    "armv7_offset": 4,
                                    "aarch64_offset": 8,
                                    "role": "pointer",
                                    "confidence": 0.9,
                                }
                            ],
                        }
                    ],
                    "unresolved_candidates": [],
                },
                {
                    "object_candidates": [
                        {
                            "candidate_id": "c1",
                            "function_id": "m:f",
                            "fields": [
                                {
                                    "armv7_offset": 4,
                                    "observed_widths": [4],
                                }
                            ],
                        }
                    ]
                },
            )

    def test_traces_argument_moved_to_callee_saved_register(self) -> None:
        moved = packet(
            function_id="m:moved",
            symbol="moved",
            instructions=[
                {
                    "offset": 0,
                    "mnemonic": "mov",
                    "operands": [
                        {"type": "register", "name": "r4"},
                        {"type": "register", "name": "r0"},
                    ],
                    "registers_read": ["r0"],
                    "registers_written": ["r4"],
                },
                {
                    "offset": 4,
                    "mnemonic": "ldr",
                    "operands": [
                        {"type": "register", "name": "r1"},
                        {
                            "type": "memory",
                            "base": "r4",
                            "index": None,
                            "displacement": 12,
                        },
                    ],
                    "registers_read": ["r4"],
                    "registers_written": ["r1"],
                },
            ],
            memory_accesses=[
                {
                    "instruction_offset": 4,
                    "mnemonic": "ldr",
                    "base": "r4",
                    "index": None,
                    "offset": 12,
                    "width": 4,
                    "direction": "read",
                    "writeback": False,
                    "index_shift": 0,
                }
            ],
        )
        analyzed, _, candidates = analyze_functions([moved])

        self.assertEqual(
            analyzed[0]["classification"]["lane"], "context_sensitive"
        )
        self.assertEqual(candidates["object_candidates"][0]["base_register"], "r0")
        self.assertEqual(
            candidates["object_candidates"][0]["fields"][0]["armv7_offset"], 12
        )

    def test_unsupported_register_operation_kills_pointer_origin(self) -> None:
        source = FunctionPacket.from_dict(
            packet(
                function_id="m:killed",
                symbol="killed",
                instructions=[
                    _register_instruction(0, "mov", "r4", "r0"),
                    {
                        **_register_instruction(4, "eor", "r4", "r4"),
                        "operands": [
                            {"type": "register", "name": "r4"},
                            {"type": "register", "name": "r4"},
                            {"type": "register", "name": "r1"},
                        ],
                    },
                    _load_instruction(8, "r2", "r4", 4),
                ],
                memory_accesses=[],
            )
        )

        trace = trace_function_provenance(source, {})

        self.assertEqual(trace["object_accesses"], [])

    def test_conditional_load_does_not_create_unconditional_pointer_fact(
        self,
    ) -> None:
        conditional = _load_instruction(0, "r3", "r0", 4)
        conditional["mnemonic"] = "ldreq"
        source = packet(
            function_id="m:conditional",
            symbol="conditional",
            instructions=[
                conditional,
                _load_instruction(4, "r2", "r3", 0),
            ],
        )

        _, _, candidates = analyze_functions([source])

        field = candidates["object_candidates"][0]["fields"][0]
        self.assertEqual(field["suggested_role"], "unknown")

    def test_conditional_call_does_not_create_unconditional_return_origin(
        self,
    ) -> None:
        source = FunctionPacket.from_dict(
            packet(
                function_id="m:conditional_call",
                symbol="conditional_call",
                instructions=[
                    {
                        **_call_instruction(0, "make_pointer"),
                        "mnemonic": "bleq",
                    },
                    _load_instruction(4, "r2", "r0", 4),
                ],
            )
        )

        trace = trace_function_provenance(
            source,
            {
                "make_pointer": {
                    "arguments": [],
                    "return_role": "pointer",
                }
            },
        )

        self.assertEqual(trace["object_accesses"], [])

    def test_shifted_register_move_kills_pointer_alias(self) -> None:
        shifted = _register_instruction(0, "mov", "r4", "r0")
        shifted["operands"][1]["shift_type"] = 2
        shifted["operands"][1]["shift_value"] = 2
        source = FunctionPacket.from_dict(
            packet(
                function_id="m:shifted",
                symbol="shifted",
                instructions=[
                    shifted,
                    _load_instruction(4, "r2", "r4", 4),
                ],
            )
        )

        trace = trace_function_provenance(source, {})

        self.assertEqual(trace["object_accesses"], [])

    def test_compare_and_store_do_not_kill_unwritten_pointer_registers(
        self,
    ) -> None:
        source = FunctionPacket.from_dict(
            packet(
                function_id="m:preserved",
                symbol="preserved",
                instructions=[
                    _register_instruction(0, "mov", "r4", "r0"),
                    {
                        "offset": 4,
                        "mnemonic": "cmp",
                        "operands": [
                            {"type": "register", "name": "r4"},
                            {"type": "immediate", "value": 0},
                        ],
                        "registers_read": ["r4"],
                        "registers_written": [],
                    },
                    {
                        "offset": 8,
                        "mnemonic": "str",
                        "operands": [
                            {"type": "register", "name": "r4"},
                            {
                                "type": "memory",
                                "base": "r1",
                                "index": None,
                                "displacement": 0,
                            },
                        ],
                        "registers_read": ["r4", "r1"],
                        "registers_written": [],
                    },
                    _load_instruction(12, "r2", "r4", 4),
                ],
            )
        )

        trace = trace_function_provenance(source, {})

        origins = {
            item["object_origin"]["origin_id"]
            for item in trace["object_accesses"]
        }
        self.assertIn("m:preserved:arg:r0", origins)

    def test_layout_candidates_include_allocation_and_copy_only_origins(
        self,
    ) -> None:
        allocation = packet(
            function_id="m:make",
            symbol="make",
            calls=["malloc"],
            instructions=[
                _immediate_instruction(0, "mov", "r0", 16),
                _call_instruction(4, "malloc"),
            ],
        )
        copy = packet(
            function_id="m:copy",
            symbol="copy",
            calls=["memcpy"],
            instructions=[
                _immediate_instruction(0, "mov", "r2", 16),
                _call_instruction(4, "memcpy"),
            ],
        )

        _, _, document = analyze_functions([allocation, copy])
        candidates = document["object_candidates"]

        self.assertEqual(len(candidates), 3)
        self.assertTrue(
            any(item["allocation_sites"] for item in candidates)
        )
        copy_candidates = [
            item for item in candidates if item["function_id"] == "m:copy"
        ]
        self.assertEqual(len(copy_candidates), 2)
        self.assertTrue(all(item["copy_sites"] for item in copy_candidates))

    def test_reallocation_source_and_result_share_one_cluster(self) -> None:
        source = packet(
            function_id="m:resize",
            symbol="resize",
            calls=["realloc"],
            instructions=[
                _immediate_instruction(0, "mov", "r1", 32),
                _call_instruction(4, "realloc"),
            ],
        )

        _, _, document = analyze_functions([source])

        self.assertEqual(len(document["object_candidates"]), 2)
        self.assertEqual(len(document["object_clusters"]), 1)
        linking = [
            item
            for item in document["evidence_edges"]
            if item["kind"] == "reallocation_preserves_object_family"
        ]
        self.assertEqual(len(linking), 1)
        self.assertTrue(linking[0]["links_family"])

    def test_internal_pointer_return_links_factory_to_caller_layout(self) -> None:
        factory = packet(
            function_id="m:factory",
            symbol="factory",
            calls=["malloc"],
            instructions=[
                _immediate_instruction(0, "mov", "r0", 16),
                _call_instruction(4, "malloc"),
                _return_instruction(8),
            ],
        )
        caller = packet(
            function_id="m:consumer",
            symbol="consumer",
            calls=["factory"],
            instructions=[
                _call_instruction(0, "factory"),
                _load_instruction(4, "r2", "r0", 4),
                _return_instruction(8),
            ],
        )

        analyzed, context, document = analyze_functions([factory, caller])

        lanes = {
            item["function_id"]: item["classification"]["lane"]
            for item in analyzed
        }
        self.assertEqual(lanes["m:factory"], "context_sensitive")
        self.assertEqual(lanes["m:consumer"], "context_sensitive")
        self.assertEqual(
            context["known_prototypes"]["factory"]["return_role"], "pointer"
        )
        self.assertEqual(len(document["object_clusters"]), 1)
        linking = [
            item
            for item in document["evidence_edges"]
            if item["kind"] == "value_returned_to_caller"
        ]
        self.assertEqual(len(linking), 1)
        self.assertTrue(linking[0]["links_family"])

    def test_freezes_allocation_copy_and_pointer_stride_as_one_ledger(
        self,
    ) -> None:
        candidates = _ledger_candidates()
        response = {
            "object_families": [
                {
                    "object_family": "obj",
                    "source_candidates": ["c1"],
                    "outcome": "native_lp64",
                    "fields": [
                        {
                            "armv7_offset": 4,
                            "aarch64_offset": 8,
                            "role": "pointer",
                            "confidence": 0.95,
                        }
                    ],
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "allocation_facts": [
                        {"site_id": "alloc", "aarch64_size": 16}
                    ],
                    "copy_facts": [
                        {"site_id": "copy", "aarch64_size": 16}
                    ],
                    "stride_facts": [
                        {
                            "site_id": "stride",
                            "role": "pointer_array",
                            "aarch64_stride": 8,
                        }
                    ],
                }
            ],
            "unresolved_candidates": [],
        }

        frozen = validate_and_freeze_layouts(response, candidates)
        family = frozen["object_families"][0]

        self.assertEqual(frozen["ledger_version"], 2)
        self.assertEqual(family["armv7_alignment"], 4)
        self.assertEqual(family["aarch64_alignment"], 8)
        self.assertEqual(family["allocation_facts"][0]["aarch64_size"], 16)
        self.assertEqual(family["copy_facts"][0]["aarch64_size"], 16)
        self.assertEqual(family["stride_facts"][0]["aarch64_stride"], 8)

    def test_native_layout_cannot_omit_a_size_site(self) -> None:
        candidates = _ledger_candidates()
        with self.assertRaisesRegex(ProviderError, "omits allocation"):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "obj",
                            "source_candidates": ["c1"],
                            "outcome": "native_lp64",
                            "fields": [
                                {
                                    "armv7_offset": 4,
                                    "aarch64_offset": 8,
                                    "role": "pointer",
                                    "confidence": 0.95,
                                }
                            ],
                            "armv7_size": 8,
                            "aarch64_size": 16,
                        }
                    ],
                    "unresolved_candidates": [],
                },
                candidates,
            )

    def test_related_candidates_cannot_freeze_as_different_families(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "c1",
                    "cluster_id": "cluster_1",
                    "function_id": "m:a",
                    "fields": [],
                },
                {
                    "candidate_id": "c2",
                    "cluster_id": "cluster_1",
                    "function_id": "m:b",
                    "fields": [],
                },
            ],
            "object_clusters": [
                {
                    "cluster_id": "cluster_1",
                    "candidate_ids": ["c1", "c2"],
                }
            ],
        }
        with self.assertRaisesRegex(ProviderError, "one family"):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "left",
                            "source_candidates": ["c1"],
                            "outcome": "legacy_layout",
                            "fields": [],
                        },
                        {
                            "object_family": "right",
                            "source_candidates": ["c2"],
                            "outcome": "legacy_layout",
                            "fields": [],
                        },
                    ],
                    "unresolved_candidates": [],
                },
                candidates,
            )

    def test_opaque_family_blocks_direct_layout_consumers(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "c1",
                    "function_id": "m:f",
                    "fields": [{"armv7_offset": 0, "observed_widths": [4]}],
                }
            ]
        }
        frozen = validate_and_freeze_layouts(
            {
                "object_families": [
                    {
                        "object_family": "opaque_object",
                        "source_candidates": ["c1"],
                        "outcome": "opaque",
                        "fields": [],
                    }
                ],
                "unresolved_candidates": [],
            },
            candidates,
        )

        _, unresolved = layouts_for_function("m:f", candidates, frozen)

        self.assertEqual(unresolved, ["c1"])

    def test_legacy_pointer_family_requires_unimplemented_low_arena(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "c1",
                    "function_id": "m:f",
                    "fields": [
                        {
                            "armv7_offset": 0,
                            "observed_widths": [4],
                            "suggested_role": "pointer",
                            "confidence": 0.9,
                        }
                    ],
                }
            ]
        }
        frozen = validate_and_freeze_layouts(
            {
                "object_families": [
                    {
                        "object_family": "legacy_pointer",
                        "source_candidates": ["c1"],
                        "outcome": "legacy_layout",
                        "fields": [
                            {
                                "armv7_offset": 0,
                                "aarch64_offset": 0,
                                "role": "pointer",
                                "confidence": 0.9,
                            }
                        ],
                    }
                ],
                "unresolved_candidates": [],
            },
            candidates,
        )

        self.assertTrue(
            frozen["object_families"][0]["requires_low_address_arena"]
        )
        _, unresolved = layouts_for_function("m:f", candidates, frozen)
        self.assertEqual(unresolved, ["c1"])

    def test_shared_copy_site_cannot_have_two_target_sizes(self) -> None:
        constant = {"kind": "constant", "value": 8}
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": candidate,
                    "cluster_id": f"cluster_{candidate}",
                    "function_id": "m:copy",
                    "fields": [],
                    "copy_sites": [
                        {
                            "site_id": "copy",
                            "function_id": "m:copy",
                            "callee": "memcpy",
                            "armv7_size": constant,
                        }
                    ],
                }
                for candidate in ("source", "destination")
            ]
        }
        with self.assertRaisesRegex(ProviderError, "conflicting target sizes"):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "source_family",
                            "source_candidates": ["source"],
                            "outcome": "native_lp64",
                            "fields": [],
                            "armv7_size": 8,
                            "aarch64_size": 16,
                            "armv7_alignment": 4,
                            "aarch64_alignment": 8,
                            "copy_facts": [
                                {"site_id": "copy", "aarch64_size": 16}
                            ],
                        },
                        {
                            "object_family": "destination_family",
                            "source_candidates": ["destination"],
                            "outcome": "native_lp64",
                            "fields": [],
                            "armv7_size": 8,
                            "aarch64_size": 24,
                            "armv7_alignment": 4,
                            "aarch64_alignment": 8,
                            "copy_facts": [
                                {"site_id": "copy", "aarch64_size": 24}
                            ],
                        },
                    ],
                    "unresolved_candidates": [],
                },
                candidates,
            )

    def test_layout_response_rejects_non_integer_offsets_and_sizes(self) -> None:
        candidates = {
            "object_candidates": [
                {
                    "candidate_id": "c1",
                    "function_id": "m:f",
                    "fields": [
                        {"armv7_offset": 0, "observed_widths": [4]}
                    ],
                    "allocation_sites": [
                        {
                            "site_id": "alloc",
                            "function_id": "m:f",
                            "allocator": "malloc",
                            "armv7_size": {"kind": "constant", "value": 8},
                        }
                    ],
                }
            ]
        }
        with self.assertRaises(ProviderError):
            validate_and_freeze_layouts(
                {
                    "object_families": [
                        {
                            "object_family": "obj",
                            "source_candidates": ["c1"],
                            "outcome": "native_lp64",
                            "fields": [
                                {
                                    "armv7_offset": 0.5,
                                    "aarch64_offset": 0,
                                    "role": "pointer",
                                    "confidence": 0.9,
                                }
                            ],
                            "armv7_size": 8,
                            "aarch64_size": 16,
                            "allocation_facts": [
                                {
                                    "site_id": "alloc",
                                    "aarch64_size": "16",
                                }
                            ],
                        }
                    ],
                    "unresolved_candidates": [],
                },
                candidates,
            )

    def test_offset_similarity_alone_does_not_merge_object_families(self) -> None:
        first = packet(
            function_id="m:first",
            symbol="first",
            instructions=[_load_instruction(0, "r2", "r0", 4)],
        )
        second = packet(
            function_id="m:second",
            symbol="second",
            instructions=[_load_instruction(0, "r2", "r0", 4)],
        )

        _, _, candidates = analyze_functions([first, second])

        cluster_ids = {
            item["cluster_id"] for item in candidates["object_candidates"]
        }
        self.assertEqual(len(cluster_ids), 2)
        self.assertTrue(
            all(
                not edge["links_family"]
                for edge in candidates["evidence_edges"]
            )
        )

    def test_shared_fact_similarity_edges_use_a_linear_spanning_star(self) -> None:
        sources = []
        for index in range(5):
            source = packet(
                function_id=f"m:shared-{index}",
                symbol=f"shared_{index}",
                instructions=[_load_instruction(0, "r2", "r0", 4)],
            )
            source["global_references"] = ["shared_state"]
            sources.append(source)

        _, _, document = analyze_functions(sources)

        shared_edges = [
            edge
            for edge in document["evidence_edges"]
            if edge["kind"] == "shared_global_and_offsets"
        ]
        self.assertEqual(len(shared_edges), 4)
        self.assertTrue(all(not edge["links_family"] for edge in shared_edges))
        self.assertEqual(len(document["object_clusters"]), 5)

    def test_exact_call_argument_transfer_merges_object_family(self) -> None:
        caller = packet(
            function_id="m:caller",
            symbol="caller",
            calls=["callee"],
            instructions=[
                _load_instruction(0, "r2", "r0", 4),
                {
                    "offset": 4,
                    "mnemonic": "bl",
                    "operands": [{"type": "target", "label": "callee"}],
                    "registers_read": ["r0"],
                    "registers_written": ["lr", "pc"],
                },
            ],
        )
        callee = packet(
            function_id="m:callee",
            symbol="callee",
            instructions=[_load_instruction(0, "r2", "r0", 4)],
        )

        _, _, candidates = analyze_functions([caller, callee])

        cluster_ids = {
            item["cluster_id"] for item in candidates["object_candidates"]
        }
        self.assertEqual(len(cluster_ids), 1)
        linking = [
            edge
            for edge in candidates["evidence_edges"]
            if edge["links_family"]
        ]
        self.assertEqual(linking[0]["kind"], "value_passed_to_argument")

    def test_interior_pointer_transfer_does_not_merge_unshifted_layouts(
        self,
    ) -> None:
        caller = packet(
            function_id="m:caller",
            symbol="caller",
            calls=["callee"],
            instructions=[
                _load_instruction(0, "r2", "r0", 4),
                {
                    "offset": 4,
                    "mnemonic": "add",
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 4},
                    ],
                    "registers_read": ["r0"],
                    "registers_written": ["r0"],
                },
                _call_instruction(8, "callee"),
            ],
        )
        callee = packet(
            function_id="m:callee",
            symbol="callee",
            instructions=[_load_instruction(0, "r2", "r0", 4)],
        )

        _, _, document = analyze_functions([caller, callee])

        self.assertEqual(len(document["object_clusters"]), 2)
        edge = next(
            item
            for item in document["evidence_edges"]
            if item["kind"] == "interior_pointer_passed_to_argument"
        )
        self.assertFalse(edge["links_family"])
        self.assertEqual(edge["evidence"]["source_bias"], 4)

    def test_provenance_ties_allocator_copy_and_pointer_array_sites(
        self,
    ) -> None:
        source = packet(
            function_id="m:build",
            symbol="build",
            calls=["malloc", "memcpy"],
            instructions=[
                _immediate_instruction(0, "mov", "r0", 16),
                _call_instruction(4, "malloc"),
                _register_instruction(8, "mov", "r4", "r0"),
                {
                    "offset": 12,
                    "mnemonic": "ldr",
                    "operands": [
                        {"type": "register", "name": "r2"},
                        {
                            "type": "memory",
                            "base": "r4",
                            "index": "r1",
                            "displacement": 0,
                            "shift_value": 2,
                        },
                    ],
                    "registers_read": ["r4", "r1"],
                    "registers_written": ["r2"],
                },
                _load_instruction(16, "r3", "r2", 0),
                _register_instruction(20, "mov", "r0", "r4"),
                _register_instruction(24, "mov", "r1", "r4"),
                _immediate_instruction(28, "mov", "r2", 16),
                _call_instruction(32, "memcpy"),
            ],
        )

        _, _, document = analyze_functions([source])
        allocated = next(
            item
            for item in document["object_candidates"]
            if item["origin"]["kind"] == "allocation"
        )

        self.assertEqual(
            allocated["allocation_sites"][0]["armv7_size"]["value"], 16
        )
        self.assertEqual(
            allocated["copy_sites"][0]["armv7_size"]["value"], 16
        )
        self.assertTrue(allocated["stride_sites"][0]["pointer_evidence"])
        self.assertEqual(
            allocated["stride_sites"][0]["suggested_role"], "pointer_array"
        )


def _register_instruction(
    offset: int, mnemonic: str, destination: str, source: str
) -> dict:
    return {
        "offset": offset,
        "mnemonic": mnemonic,
        "operands": [
            {"type": "register", "name": destination},
            {"type": "register", "name": source},
        ],
        "registers_read": [source],
        "registers_written": [destination],
    }


def _load_instruction(
    offset: int, destination: str, base: str, displacement: int
) -> dict:
    return {
        "offset": offset,
        "mnemonic": "ldr",
        "operands": [
            {"type": "register", "name": destination},
            {
                "type": "memory",
                "base": base,
                "index": None,
                "displacement": displacement,
                "shift_value": 0,
            },
        ],
        "registers_read": [base],
        "registers_written": [destination],
    }


def _immediate_instruction(
    offset: int, mnemonic: str, destination: str, value: int
) -> dict:
    return {
        "offset": offset,
        "mnemonic": mnemonic,
        "operands": [
            {"type": "register", "name": destination},
            {"type": "immediate", "value": value},
        ],
        "registers_read": [],
        "registers_written": [destination],
    }


def _call_instruction(offset: int, target: str) -> dict:
    return {
        "offset": offset,
        "mnemonic": "bl",
        "operands": [{"type": "target", "label": target}],
        "registers_read": ["r0", "r1", "r2", "r3"],
        "registers_written": ["lr", "pc"],
    }


def _return_instruction(offset: int) -> dict:
    return {
        "offset": offset,
        "mnemonic": "bx",
        "operands": [{"type": "register", "name": "lr"}],
        "registers_read": ["lr"],
        "registers_written": ["pc"],
    }


def _ledger_candidates() -> dict:
    constant_eight = {"kind": "constant", "value": 8, "expression": "8"}
    return {
        "object_candidates": [
            {
                "candidate_id": "c1",
                "cluster_id": "cluster_1",
                "function_id": "m:f",
                "consumers": ["m:f"],
                "fields": [
                    {
                        "armv7_offset": 4,
                        "observed_widths": [4],
                        "observed_directions": ["read"],
                        "suggested_role": "pointer",
                        "confidence": 0.9,
                        "evidence": [{"kind": "loaded_value_use"}],
                        "consumers": ["m:f"],
                    }
                ],
                "allocation_sites": [
                    {
                        "site_id": "alloc",
                        "function_id": "m:f",
                        "instruction_offset": 0,
                        "allocator": "malloc",
                        "armv7_size": constant_eight,
                        "result_origin_id": "alloc",
                    }
                ],
                "copy_sites": [
                    {
                        "site_id": "copy",
                        "function_id": "m:f",
                        "instruction_offset": 4,
                        "callee": "memcpy",
                        "armv7_size": constant_eight,
                    }
                ],
                "stride_sites": [
                    {
                        "site_id": "stride",
                        "function_id": "m:f",
                        "instruction_offset": 8,
                        "armv7_stride": 4,
                        "access_width": 4,
                        "pointer_evidence": True,
                        "confidence": 0.9,
                    }
                ],
            }
        ],
        "object_clusters": [
            {"cluster_id": "cluster_1", "candidate_ids": ["c1"]}
        ],
    }


if __name__ == "__main__":
    unittest.main()
