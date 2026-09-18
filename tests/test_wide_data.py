from __future__ import annotations

from copy import deepcopy
import unittest

from armport.analyze import analyze_functions
from armport.compatibility import build_wide_capability_report
from armport.errors import ProviderError
from armport.layout import validate_and_freeze_layouts
from armport.wide_data import (
    WideDataContractError,
    _call_edge_reason,
    build_wide_data_plan,
    validate_wide_data_plan,
    wide_plan_for_function,
)

from .helpers import packet
from .wide_adapter_fixture import reviewed_byte_adapter, reviewed_record_adapter
from .wide_pilot_fixture import (
    PILOT_DECLARATION,
    pilot_artifacts,
    pilot_packets,
    pilot_packets_with_entry_use,
    pilot_packets_with_byte_observe,
    pilot_byte_prototypes,
    pilot_prototypes,
    _call as _pilot_call,
    _load as _pilot_load,
    _shift as _pilot_shift,
    _store as _pilot_store,
)


class WideDataPlanTests(unittest.TestCase):
    def test_w50_report_uses_the_frozen_w11_boundary_only(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        report = build_wide_capability_report(
            wide_plan=plan,
            layouts=layouts,
            runtime_report={"status": "passed"},
            producer="rules",
        )

        self.assertEqual(report["status"], "NOT_SUPPLIED")
        self.assertEqual(report["selection"]["address_profile"], "wide_data64")
        self.assertEqual(report["closure"]["admitted_families"], 3)
        self.assertEqual(report["closure"]["admitted_functions"], 11)
        self.assertEqual(report["closure"]["admitted_calls"], 24)
        self.assertEqual(report["closure"]["unresolved_reason_counts"], {})
        self.assertEqual(
            report["representation"],
            {
                "pointer_fields_widened": 1,
                "pointer_arrays_widened": 2,
                "scalar_fields_retained": 1,
                "allocations_transformed": 2,
                "copies_transformed": 0,
                "relocations_transformed": 0,
            },
        )
        self.assertEqual(
            report["runtime"]["cases"],
            {"allocation": 3, "resize": 1, "free": 3},
        )
        self.assertEqual(report["runtime"]["high_address_result"], "not_supplied")
        self.assertTrue(report["handoff"]["task_9"])
        self.assertTrue(report["handoff"]["task_10"])
        self.assertEqual(
            sum(
                item["count"]
                for queue in report["handoff"].values()
                for item in queue
            ),
            16,
        )

        forbidden = (
            "sha256", "digest", "contract_id", "target_identity",
            "object_id", "placements", "addresses",
        )

        def assert_compact(value: object) -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    self.assertFalse(
                        any(name in str(key).lower() for name in forbidden), key
                    )
                    assert_compact(item)
            elif isinstance(value, list):
                for item in value:
                    assert_compact(item)

        assert_compact(report)

    def test_w50_rejected_shapes_route_by_use_kind_and_reason(self) -> None:
        cases = (
            (
                "pointer_shift",
                _pilot_shift(24, "r7", "r6", 1),
                "POINTER_TRUNCATION_OBSERVABLE",
                "task_9",
            ),
            (
                "external_call",
                _pilot_call(24, "external_consumer"),
                "CALL_LAYOUT_CONTRACT_MISSING",
                "task_10",
            ),
        )
        for name, instruction, reason, owner in cases:
            with self.subTest(name=name):
                packets = pilot_packets_with_entry_use(instruction)
                if instruction["mnemonic"] == "bl":
                    next(item for item in packets if item["symbol"] == "entry")[
                        "calls"
                    ].append(instruction["operands"][0]["label"])
                functions, context, candidates, layouts = pilot_artifacts(
                    packets=packets
                )
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates,
                    approved_layouts=layouts,
                    module_context=context,
                    functions=functions,
                )
                report = build_wide_capability_report(
                    wide_plan=plan,
                    layouts=layouts,
                    runtime_report={"status": "passed"},
                    producer="rules",
                )

                self.assertEqual(report["status"], "FAILED")
                self.assertIn(
                    reason, report["closure"]["unresolved_reason_counts"]
                )
                self.assertEqual(
                    report["representation"],
                    {
                        "pointer_fields_widened": 0,
                        "pointer_arrays_widened": 0,
                        "scalar_fields_retained": 0,
                        "allocations_transformed": 0,
                        "copies_transformed": 0,
                        "relocations_transformed": 0,
                    },
                )
                entries = report["handoff"][owner]
                self.assertTrue(any(item["reason_code"] == reason for item in entries))
                self.assertTrue(all(
                    not report["handoff"][other]
                    or all(item["reason_code"] != reason
                           for item in report["handoff"][other])
                    for other in ({"task_9", "task_10"} - {owner})
                ))

    def test_w31_malformed_nested_call_role_has_stable_rejection(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        edge = deepcopy(next(item for item in plan["call_edges"]
                             if item["source_symbol"] == "forward_record"))
        edge["source_signature"]["arguments"][0] = []
        self.assertEqual(_call_edge_reason(edge, {
            "prototypes": {"forward_record": {
                "arguments_complete": True, "arguments": [{"role": "pointer"}],
            }},
        }), "CALL_LAYOUT_CONTRACT_MISSING")

    def test_w31_opaque_byte_call_has_exact_family_and_bounded_length(self) -> None:
        adapter = reviewed_byte_adapter()
        for register, count in (("r6", 16), ("r7", 24)):
            with self.subTest(register=register, count=count):
                functions, context, candidates, layouts = pilot_artifacts(
                    packets=pilot_packets_with_byte_observe(
                        pointer_register=register, byte_count=count,
                    ),
                    prototypes=pilot_byte_prototypes(),
                )
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                    call_adapters=[adapter],
                )
                self.assertEqual(plan["admission"]["decision"], "ADMIT",
                                 plan["admission"]["reason_counts"])
                edge = next(item for item in plan["call_edges"]
                            if item["source_symbol"] == "byte_observe")
                self.assertEqual(edge["boundary_class"], "native_pointer_only")
                self.assertEqual(edge["target_symbol"], "adapter_read_bytes")
                self.assertEqual(edge["families"], ["opaque_payload"])
                self.assertEqual(edge["source_byte_count"], count)
                self.assertEqual((edge["size_argument"], edge["max_bytes"]), (1, 64))
                self.assertEqual(edge["argument_rules"][1]["conversion"],
                                 "zero_extend32")

        variants = {}
        variants["oversized"] = pilot_packets_with_byte_observe(byte_count=65)
        unknown = pilot_packets_with_byte_observe()
        unknown_entry = next(item for item in unknown if item["symbol"] == "entry")
        size_move = next(item for item in unknown_entry["instructions"]
                         if item["mnemonic"] == "mov"
                         and item["operands"][0].get("name") == "r1"
                         and item["operands"][1].get("value") == 16)
        size_move["operands"][1] = {"type": "register", "name": "r2"}
        size_move["registers_read"] = ["r2"]
        variants["unknown_length"] = unknown
        neighbor = pilot_packets_with_byte_observe()
        neighbor_entry = next(item for item in neighbor if item["symbol"] == "entry")
        pointer_move = next(item for item in neighbor_entry["instructions"]
                            if item["mnemonic"] == "mov"
                            and item["operands"][0].get("name") == "r0"
                            and item["operands"][1].get("name") == "r6")
        pointer_move["operands"][1]["name"] = "r4"
        pointer_move["registers_read"] = ["r4"]
        variants["neighbor_family"] = neighbor
        for name, packets in variants.items():
            with self.subTest(name=name):
                functions, context, candidates, layouts = pilot_artifacts(
                    packets=packets, prototypes=pilot_byte_prototypes(),
                )
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                    call_adapters=[adapter],
                )
                self.assertEqual(plan["admission"]["decision"], "REJECT")
                self.assertIn(
                    "CALL_LAYOUT_CONTRACT_MISSING" if name != "neighbor_family"
                    else "LAYOUT_FAMILY_INCOMPLETE",
                    plan["admission"]["reason_counts"],
                )

        functions, context, candidates, layouts = pilot_artifacts(
            packets=pilot_packets_with_byte_observe(),
            prototypes=pilot_byte_prototypes(),
        )
        unreviewed = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(unreviewed["admission"]["decision"], "REJECT")
        wrong_context = deepcopy(context)
        wrong_context["known_prototypes"]["byte_observe"]["arguments"][1]["role"] = "unsigned_integer"
        with self.assertRaises(WideDataContractError):
            build_wide_data_plan(
                selected_families=PILOT_DECLARATION["families"],
                layout_candidates=candidates, approved_layouts=layouts,
                module_context=wrong_context, functions=functions,
                call_adapters=[adapter],
            )

    def test_w31_pilot_call_graph_has_one_typed_class_per_direct_edge(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        source_count = sum(
            instruction["mnemonic"] == "bl"
            for function in functions for instruction in function["instructions"]
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        self.assertEqual(len(plan["call_edges"]), source_count)
        self.assertEqual(len({edge["site_id"] for edge in plan["call_edges"]}), source_count)
        self.assertEqual(
            {edge["boundary_class"] for edge in plan["call_edges"]},
            {"translated_wide_internal", "native_pointer_only"},
        )
        for edge in plan["call_edges"]:
            with self.subTest(site=edge["site_id"]):
                self.assertNotIn("source_byte_count", edge)
                self.assertIsNotNone(edge["source_provenance"])
                self.assertEqual(len(edge["argument_rules"]),
                                 len(edge["source_signature"]["arguments"]))
                self.assertIsNotNone(edge["target_signature"])
                self.assertIsNotNone(edge["failure"])
                self.assertTrue(edge["logical_effects"])
                self.assertFalse(edge["may_retain_pointer"])
                self.assertFalse(edge["may_invoke_callback"])

    def test_w31_layout_adapter_rejects_neighbor_and_contract_mutations(self) -> None:
        functions, context, candidates, layouts = _external_call_contract()
        adapter = reviewed_record_adapter()
        mutations = {
            "low_width": lambda item: item["argument_rules"][0].__setitem__("target_width", 32),
            "missing_conversion": lambda item: item["argument_rules"][0].__setitem__("conversion", "none"),
            "wrong_direction": lambda item: item.__setitem__("direction", "none"),
            "retained_pointer": lambda item: item.__setitem__("may_retain_pointer", True),
            "callback": lambda item: item.__setitem__("may_invoke_callback", True),
            "wrong_length": lambda item: item.__setitem__("max_bytes", 16),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                changed = deepcopy(adapter)
                mutate(changed)
                if name == "wrong_length":
                    plan = build_wide_data_plan(
                        selected_families=["record"], layout_candidates=candidates,
                        approved_layouts=layouts, module_context=context,
                        functions=functions, call_adapters=[changed],
                    )
                    self.assertEqual(plan["admission"]["decision"], "REJECT")
                else:
                    with self.assertRaises(WideDataContractError):
                        build_wide_data_plan(
                            selected_families=["record"], layout_candidates=candidates,
                            approved_layouts=layouts, module_context=context,
                            functions=functions, call_adapters=[changed],
                        )
        neighbor = reviewed_record_adapter(family="neighbor")
        rejected = build_wide_data_plan(
            selected_families=["record"], layout_candidates=candidates,
            approved_layouts=layouts, module_context=context,
            functions=functions, call_adapters=[neighbor],
        )
        self.assertEqual(rejected["admission"]["decision"], "REJECT")
        wrong_context = deepcopy(context)
        wrong_context["known_prototypes"]["consume"]["arguments"][0]["role"] = "size"
        with self.assertRaises(WideDataContractError):
            build_wide_data_plan(
                selected_families=["record"], layout_candidates=candidates,
                approved_layouts=layouts, module_context=wrong_context,
                functions=functions, call_adapters=[adapter],
            )

    def test_w12_pilot_admits_the_complete_mixed_record_array_graph(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )

        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        self.assertEqual(plan["admission"]["reason_counts"], {})
        self.assertEqual(plan["admission"]["counts"]["families"], 3)
        self.assertEqual(
            {item["function_id"] for item in plan["functions"]},
            set(PILOT_DECLARATION["functions"]),
        )
        self.assertTrue(all(item["status"] == "admitted" for item in plan["functions"]))
        self.assertTrue(all(item["status"] == "admitted" for item in plan["sites"]))
        self.assertTrue({
            "stored_loaded_pointer_identity", "direct_call_argument",
            "direct_call_return", "allocation_lifecycle",
        }.issubset({item["kind"] for item in plan["dependency_edges"]}))
        self.assertTrue({
            "field_access", "array_access", "null_comparison",
            "pointer_equality", "allocation_lifecycle",
        }.issubset({item["use_kind"] for item in plan["sites"]}))
        self.assertFalse(any(
            item["use_kind"] == "copy_byte_use" for item in plan["sites"]
        ))
        self.assertTrue(all(
            wide_plan_for_function(item["function_id"], plan) is not None
            for item in plan["functions"]
        ))
        self.assertEqual(
            {item["target"] for item in plan["call_adapters"]},
            set(PILOT_DECLARATION["allocators"]),
        )
        self.assertEqual(candidates["wide_relocation_sites"], PILOT_DECLARATION["relocations"])
        self.assertEqual(
            set(PILOT_DECLARATION["direct_calls"]),
            {
                instruction["operands"][0]["label"]
                for function in functions for instruction in function["instructions"]
                if instruction["mnemonic"] == "bl"
                and instruction["operands"][0]["label"]
                not in PILOT_DECLARATION["allocators"]
            },
        )
        self.assertEqual(len(layouts["object_families"]), 3)
        families = {item["object_family"]: item for item in layouts["object_families"]}
        record = families["mixed_record"]
        self.assertEqual(
            [(field["armv7_offset"], field["aarch64_offset"], field["role"])
             for field in record["fields"]],
            [(0, 0, "signed_integer"), (4, 8, "pointer")],
        )
        self.assertEqual((record["armv7_size"], record["aarch64_size"]), (8, 16))
        self.assertEqual(
            {item["object_family"] for item in plan["family_references"]},
            set(PILOT_DECLARATION["families"]),
        )
        table = families["pointer_table"]
        self.assertEqual((table["armv7_size"], table["aarch64_size"]), (12, 24))
        self.assertEqual(
            {(item["armv7_stride"], item["aarch64_stride"], item["role"])
             for item in table["stride_facts"]},
            {(4, 8, "pointer_array")},
        )
        self.assertEqual(families["opaque_payload"]["outcome"], "opaque")
        entry = next(item for item in functions if item["function_id"] == "pilot:entry")
        call_sites = [
            (instruction["offset"], instruction["operands"][0]["label"])
            for instruction in entry["instructions"]
            if instruction["mnemonic"] == "bl"
        ]
        payload_allocations = [
            offset for offset, target in call_sites if target == "make_payload"
        ]
        payload_array_stores = [
            offset for offset, target in call_sites if target == "forward_table"
        ]
        payload_frees = [
            offset for offset, target in call_sites if target == "release_payload"
        ]
        self.assertEqual(
            (len(payload_allocations), len(payload_array_stores), len(payload_frees)),
            (3, 3, 3),
        )
        by_offset = {item["offset"]: item for item in entry["instructions"]}
        self.assertEqual(
            {by_offset[offset - 4]["operands"][1]["value"]
             for offset in payload_array_stores},
            {0, 1, 2},
        )
        self.assertLess(max(payload_allocations), min(payload_array_stores))
        self.assertLess(max(payload_array_stores), min(payload_frees))
        self.assertTrue(all(
            0 < size <= 0xffffffff for size in PILOT_DECLARATION["opaque_reservations"]
        ))
        self.assertGreater(sum(PILOT_DECLARATION["opaque_reservations"]), 1 << 32)
        self.assertEqual(
            validate_wide_data_plan(plan, candidates, layouts, context, functions), plan
        )

        reversed_functions, reversed_context, reversed_candidates, reversed_layouts = (
            pilot_artifacts(packets=list(reversed(pilot_packets())))
        )
        reversed_plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=reversed_candidates, approved_layouts=reversed_layouts,
            module_context=reversed_context, functions=reversed_functions,
        )
        self.assertEqual(reversed_plan, plan)

    def test_w12_reachable_unobserved_branch_rejects_whole_graph(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts(
            unsupported_branch=True
        )
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(plan["admission"]["decision"], "REJECT")
        self.assertIn(
            "POINTER_TRUNCATION_OBSERVABLE", plan["admission"]["reason_counts"]
        )
        self.assertTrue(all(
            wide_plan_for_function(item["function_id"], plan) is None
            for item in plan["functions"]
        ))

    def test_w12_near_misses_reject_before_emission(self) -> None:
        variants = {
            "pointer_shift": (_pilot_shift(24, "r7", "r6", 1), "POINTER_TRUNCATION_OBSERVABLE"),
            "opaque_store": (_pilot_store(24, "r6", "r10", 0), "POINTER_ESCAPE_OPAQUE"),
            "source_stack": (_pilot_store(24, "r6", "sp", 0), "SOURCE_STACK_SLOT_UNRESOLVED"),
            "external_call": (_pilot_call(24, "external_consumer"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "variadic_call": (_pilot_call(24, "printf"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "layout_copy": (_pilot_call(24, "memcpy"), "LAYOUT_FAMILY_INCOMPLETE"),
            "jni_call": (_pilot_call(24, "JNIEnv_call"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "callback": (_pilot_call(24, "callback_register"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "thread_shared_allocator": (_pilot_call(24, "pthread_create"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "serialization": (_pilot_call(24, "serialize_blob"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "pointer_hash": (_pilot_call(24, "hash_pointer"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "mproj_boundary": (_pilot_call(24, "mproj_bridge"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "dynarmic_boundary": (_pilot_call(24, "dynarmic_dispatch"), "CALL_LAYOUT_CONTRACT_MISSING"),
            "recursion": (_pilot_call(24, "entry"), "UNRESOLVED_POINTER_USE"),
            "atomic_load": ({**_pilot_load(24, "r7", "r4", 4), "mnemonic": "ldrex"}, "UNRESOLVED_POINTER_USE"),
            "global_escape": ({
                **_pilot_store(24, "r6", "r10", 0),
                "symbolic_reference": "code_slot",
            }, "GLOBAL_POINTER_RELOCATION_UNRESOLVED"),
            "pointer_mask": ({
                "offset": 24, "mnemonic": "and",
                "operands": [
                    {"type": "register", "name": "r7"},
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 255},
                ],
                "registers_read": ["r6"], "registers_written": ["r7"],
            }, "POINTER_TRUNCATION_OBSERVABLE"),
            "indirect_call": ({
                "offset": 24, "mnemonic": "blx",
                "operands": [{"type": "register", "name": "r6"}],
                "registers_read": ["r6"],
                "registers_written": ["r0", "r1", "r2", "r3", "lr"],
            }, "INDIRECT_CALL_TARGET_UNRESOLVED"),
        }
        for name, (instruction, reason) in variants.items():
            with self.subTest(name=name):
                packets = pilot_packets_with_entry_use(instruction)
                if instruction["mnemonic"] == "bl":
                    next(item for item in packets if item["symbol"] == "entry")[
                        "calls"
                    ].append(instruction["operands"][0]["label"])
                if name == "layout_copy":
                    with self.assertRaisesRegex(ProviderError, "omits copy sites"):
                        pilot_artifacts(packets=packets)
                    continue
                functions, context, candidates, layouts = pilot_artifacts(packets=packets)
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                )
                self.assertEqual(plan["admission"]["decision"], "REJECT")
                self.assertIn(reason, plan["admission"]["reason_counts"])
                self.assertNotIn("contract_id", plan)

    def test_w12_pointer_index_ordering_and_writeback_near_misses(self) -> None:
        variants = {}
        pointer_index = pilot_packets()
        table = next(item for item in pointer_index if item["symbol"] == "forward_table")
        for instruction in table["instructions"][:2]:
            instruction["operands"][1]["index"] = "r1"
            instruction["registers_read"] = [
                "r1" if register == "r2" else register
                for register in instruction["registers_read"]
            ]
        variants["pointer_index"] = (pointer_index, "POINTER_ROLE_CONFLICT")

        ordering = pilot_packets()
        helper = next(item for item in ordering if item["symbol"] == "helper")
        helper["instructions"][1]["mnemonic"] = "bhi"
        variants["pointer_ordering"] = (ordering, "UNRESOLVED_POINTER_USE")
        for name, (packets, reason) in variants.items():
            with self.subTest(name=name):
                functions, context, candidates, layouts = pilot_artifacts(packets=packets)
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                )
                self.assertEqual(plan["admission"]["decision"], "REJECT")
                self.assertIn(reason, plan["admission"]["reason_counts"])

        writeback = pilot_packets()
        record = next(item for item in writeback if item["symbol"] == "forward_record")
        record["instructions"][2]["writeback"] = True
        with self.assertRaisesRegex(WideDataContractError, "LAYOUT_FAMILY_INCOMPLETE"):
            pilot_artifacts(packets=writeback)

    def test_w12_closure_reaches_scalar_helper_external_boundary(self) -> None:
        packets = pilot_packets_with_entry_use(_pilot_call(24, "scalar_helper"))
        entry = next(item for item in packets if item["symbol"] == "entry")
        entry["calls"].append("scalar_helper")
        packets.append(packet(
            function_id="pilot:scalar_helper", symbol="scalar_helper",
            calls=["external_scalar"],
            instructions=[
                _immediate(0, "r0", 1), _call(4, "external_scalar"),
                _return(8),
            ],
        ))
        prototypes = pilot_prototypes()
        prototypes["functions"]["scalar_helper"] = {
            "arguments": [], "arguments_complete": True,
            "return_role": None, "provenance": "user_prototype",
        }
        functions, context, candidates, layouts = pilot_artifacts(
            packets=packets, prototypes=prototypes
        )
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(plan["admission"]["decision"], "REJECT")
        scalar = next(
            item for item in plan["functions"]
            if item["function_id"] == "pilot:scalar_helper"
        )
        self.assertEqual(scalar["status"], "rejected")
        self.assertIn("CALL_LAYOUT_CONTRACT_MISSING", scalar["reason_codes"])

    def test_freezes_mixed_record_allocation_return_and_deallocation_closure(
        self,
    ) -> None:
        functions, context, candidates, layouts = _factory_contract()

        plan = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        self.assertEqual(plan["status"], "frozen")
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        self.assertEqual(plan["admission"]["reason_counts"], {})
        self.assertEqual(
            {item["status"] for item in plan["functions"]}, {"admitted"}
        )
        self.assertTrue(plan["contract_id"].startswith("wide-data-"))
        self.assertEqual(
            [item["role"] for item in plan["family_references"][0]["field_references"]],
            ["signed_integer", "pointer"],
        )
        self.assertIn(
            "direct_call_return",
            {item["kind"] for item in plan["dependency_edges"]},
        )
        self.assertEqual(
            {item["target"] for item in plan["call_adapters"]},
            {"malloc", "free"},
        )
        allocator = next(
            item for item in plan["call_adapters"] if item["target"] == "malloc"
        )
        self.assertEqual(
            allocator["target_signature"]["return_role"], "data_pointer64"
        )
        self.assertEqual(
            validate_wide_data_plan(
                plan, candidates, layouts, context, functions
            ),
            plan,
        )
        caller = wide_plan_for_function("m:caller", plan)
        factory = wide_plan_for_function("m:factory", plan)
        self.assertIsNotNone(caller)
        self.assertIsNotNone(factory)
        self.assertEqual(caller["contract_id"], factory["contract_id"])

        reordered = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=list(reversed(functions)),
        )
        self.assertEqual(reordered, plan)

    def test_user_prototype_needs_named_external_adapter(self) -> None:
        functions, context, candidates, layouts = _external_call_contract()

        rejected = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        self.assertEqual(rejected["admission"]["decision"], "REJECT")
        self.assertIn(
            "CALL_LAYOUT_CONTRACT_MISSING",
            rejected["admission"]["reason_counts"],
        )
        self.assertNotIn("contract_id", rejected)

        adapter = reviewed_record_adapter()
        admitted = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
            call_adapters=[adapter],
        )

        self.assertEqual(admitted["admission"]["decision"], "ADMIT")
        self.assertEqual(
            [item["adapter_id"] for item in admitted["call_adapters"]],
            ["pilot.record_roundtrip"],
        )
        validate_wide_data_plan(
            admitted,
            candidates,
            layouts,
            context,
            functions,
            call_adapters=[adapter],
        )

    def test_reachable_pointer_shift_rejects_the_whole_function(self) -> None:
        functions, context, candidates, layouts = _unsupported_branch_contract()

        plan = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        self.assertEqual(plan["status"], "rejected")
        self.assertEqual(plan["admission"]["decision"], "REJECT")
        self.assertIn(
            "POINTER_TRUNCATION_OBSERVABLE",
            plan["admission"]["reason_counts"],
        )
        self.assertNotIn("contract_id", plan)
        bad = next(
            item for item in plan["functions"] if item["function_id"] == "m:caller"
        )
        self.assertEqual(bad["status"], "rejected")
        # Even a clean function in a rejected module closure cannot be handed
        # to translation as an independently successful instruction subset.
        self.assertIsNone(wide_plan_for_function("m:factory", plan))

    def test_pointer_array_stride_closure_admits_scalar_index(self) -> None:
        functions, context, candidates, layouts = _pointer_array_contract(
            index_role="signed_integer"
        )

        plan = build_wide_data_plan(
            selected_families=["pointer_table"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        self.assertEqual(plan["admission"]["reason_counts"], {})
        self.assertEqual(
            plan["family_references"][0]["stride_site_ids"],
            ["m:pointer_lookup:stride:4", "m:pointer_lookup:stride:8"],
        )
        self.assertIn(
            "loaded_pointer_value",
            {item["kind"] for item in plan["dependency_edges"]},
        )
        self.assertIsNotNone(wide_plan_for_function("m:pointer_lookup", plan))

    def test_pointer_array_rejects_pointer_index(self) -> None:
        functions, context, candidates, layouts = _pointer_array_contract(
            index_role="pointer"
        )

        plan = build_wide_data_plan(
            selected_families=["pointer_table"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )

        self.assertEqual(plan["admission"]["decision"], "REJECT")
        self.assertIn("POINTER_ROLE_CONFLICT", plan["admission"]["reason_counts"])
        self.assertNotIn("contract_id", plan)
        self.assertIsNone(wide_plan_for_function("m:pointer_lookup", plan))

    def test_validator_reconstructs_role_site_family_call_and_layout_refs(
        self,
    ) -> None:
        functions, context, candidates, layouts = _factory_contract()
        plan = build_wide_data_plan(
            selected_families=["record"],
            layout_candidates=candidates,
            approved_layouts=layouts,
            module_context=context,
            functions=functions,
        )
        call_edge = next(
            index
            for index, item in enumerate(plan["dependency_edges"])
            if item["kind"] == "direct_call_return"
        )
        mutations = {
            "role": lambda value: value["sites"][0].__setitem__("role", "scalar"),
            "site": lambda value: value["sites"][0].__setitem__("site_id", "stale"),
            "family": lambda value: value["family_references"][0].__setitem__(
                "object_family", "other"
            ),
            "call_edge": lambda value: value["dependency_edges"][call_edge].__setitem__(
                "destination_origin_id", "m:missing:arg:r0"
            ),
            "layout_ref": lambda value: value["family_references"][0][
                "field_references"
            ][1].__setitem__("role", "code_pointer"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                changed = deepcopy(plan)
                mutate(changed)
                with self.assertRaises(WideDataContractError):
                    validate_wide_data_plan(
                        changed, candidates, layouts, context, functions
                    )

        stale_layouts = deepcopy(layouts)
        stale_layouts["object_families"][0]["fields"][1]["role"] = "code_pointer"
        with self.assertRaises(WideDataContractError):
            validate_wide_data_plan(
                plan, candidates, stale_layouts, context, functions
            )


def _factory_contract() -> tuple[
    list[dict], dict, dict, dict
]:
    factory = packet(
        function_id="m:factory",
        symbol="factory",
        calls=["malloc"],
        instructions=[
            _immediate(0, "r0", 8),
            _call(4, "malloc"),
            _return(8),
        ],
    )
    caller = packet(
        function_id="m:caller",
        symbol="caller",
        calls=["factory", "free"],
        instructions=[
            _call(0, "factory"),
            _move(4, "r1", "r0"),
            _move(8, "r3", "r1"),
            _store(12, "r3", "r1", 4),
            _load(16, "r2", "r1", 0),
            _load(20, "r0", "r1", 4),
            _call(24, "free"),
            _return(28),
        ],
    )
    prototypes = {
        "functions": {
            "factory": {
                "arguments": [],
                "arguments_complete": True,
                "return_role": "pointer",
                "provenance": "user_prototype",
            },
            "caller": {
                "arguments": [],
                "arguments_complete": True,
                "provenance": "user_prototype",
            },
        }
    }
    functions, context, candidates = analyze_functions(
        [factory, caller],
        prototypes=prototypes,
        address_profile="wide_data64",
    )
    sources = sorted(
        item["candidate_id"] for item in candidates["object_candidates"]
    )
    layouts = validate_and_freeze_layouts(
        {
            "object_families": [
                {
                    "object_family": "record",
                    "source_candidates": sources,
                    "outcome": "native_lp64",
                    "fields": _mixed_fields(),
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 8,
                    "allocation_facts": [
                        {
                            "site_id": "m:factory:allocation:4",
                            "aarch64_size": 16,
                        }
                    ],
                    "unresolved_contradictions": [],
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        },
        candidates,
    )
    return functions, context, candidates, layouts


def _external_call_contract() -> tuple[list[dict], dict, dict, dict]:
    source = packet(
        function_id="m:external",
        symbol="external",
        calls=["consume"],
        instructions=[
            _move(0, "r2", "r1"),
            _store(4, "r2", "r1", 4),
            _move(8, "r0", "r1"),
            _call(12, "consume"),
            _return(16),
        ],
    )
    prototypes = {
        "functions": {
            "external": {
                "arguments": [
                    {"role": "signed_integer"},
                    {"role": "pointer"},
                ],
                "arguments_complete": True,
                "return_role": "signed_integer",
                "provenance": "user_prototype",
            },
            "consume": {
                "arguments": [{"role": "pointer"}],
                "arguments_complete": True,
                "return_role": "signed_integer",
                "provenance": "user_prototype",
            },
        }
    }
    functions, context, candidates = analyze_functions(
        [source], prototypes=prototypes, address_profile="wide_data64"
    )
    candidate_id = candidates["object_candidates"][0]["candidate_id"]
    layouts = validate_and_freeze_layouts(
        {
            "ledger_version": 3,
            "selected_families": ["record"],
            "object_families": [
                {
                    "object_family": "record",
                    "source_candidates": [candidate_id],
                    "outcome": "wide_data64",
                    "fields": [_mixed_fields()[1]],
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 8,
                    "unresolved_contradictions": [],
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        },
        candidates,
    )
    return functions, context, candidates, layouts


def _unsupported_branch_contract() -> tuple[list[dict], dict, dict, dict]:
    functions, context, candidates, layouts = _factory_contract()
    factory = next(item for item in functions if item["function_id"] == "m:factory")
    caller = packet(
        function_id="m:caller",
        symbol="caller",
        calls=["factory", "free"],
        basic_blocks=3,
        instructions=[
            _call(0, "factory"),
            _move(4, "r1", "r0"),
            {
                "offset": 8,
                "mnemonic": "cmp",
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0},
                ],
                "registers_read": ["r3"],
                "registers_written": [],
            },
            {
                "offset": 12,
                "mnemonic": "beq",
                "operands": [{"type": "target", "label": ".Lsrc_0014"}],
                "registers_read": [],
                "registers_written": [],
            },
            {
                "offset": 16,
                "mnemonic": "lsl",
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
                "registers_read": ["r1"],
                "registers_written": ["r2"],
            },
            _load(20, "r2", "r1", 0),
            _load(24, "r0", "r1", 4),
            _call(28, "free"),
            _return(32),
        ],
    )
    prototypes = {
        "functions": {
            "factory": {
                "arguments": [],
                "arguments_complete": True,
                "return_role": "pointer",
                "provenance": "user_prototype",
            },
            "caller": {
                "arguments": [],
                "arguments_complete": True,
                "provenance": "user_prototype",
            },
        }
    }
    functions, context, candidates = analyze_functions(
        [factory, caller],
        prototypes=prototypes,
        address_profile="wide_data64",
    )
    sources = sorted(
        item["candidate_id"] for item in candidates["object_candidates"]
    )
    layouts = validate_and_freeze_layouts(
        {
            "object_families": [
                {
                    "object_family": "record",
                    "source_candidates": sources,
                    "outcome": "native_lp64",
                    "fields": _mixed_fields(),
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 8,
                    "allocation_facts": [
                        {
                            "site_id": "m:factory:allocation:4",
                            "aarch64_size": 16,
                        }
                    ],
                    "unresolved_contradictions": [],
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        },
        candidates,
    )
    return functions, context, candidates, layouts


def _pointer_array_contract(
    *, index_role: str
) -> tuple[list[dict], dict, dict, dict]:
    source = packet(
        function_id="m:pointer_lookup",
        symbol="pointer_lookup",
        calls=["free"],
        instructions=[
            _move(0, "r3", "r0"),
            {
                "offset": 4,
                "mnemonic": "str",
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory",
                        "base": "r0",
                        "index": "r1",
                        "displacement": 0,
                        "shift_value": 2,
                    },
                ],
                "registers_read": ["r3", "r0", "r1"],
                "registers_written": [],
            },
            {
                "offset": 8,
                "mnemonic": "ldr",
                "operands": [
                    {"type": "register", "name": "r2"},
                    {
                        "type": "memory",
                        "base": "r0",
                        "index": "r1",
                        "displacement": 0,
                        "shift_value": 2,
                    },
                ],
                "registers_read": ["r0", "r1"],
                "registers_written": ["r2"],
            },
            _move(12, "r0", "r2"),
            _call(16, "free"),
            _return(20),
        ],
    )
    prototypes = {
        "functions": {
            "pointer_lookup": {
                "arguments": [
                    {"role": "pointer"},
                    {"role": index_role},
                ],
                "arguments_complete": True,
                "provenance": "user_prototype",
            }
        }
    }
    functions, context, candidates = analyze_functions(
        [source], prototypes=prototypes, address_profile="wide_data64"
    )
    candidate_id = candidates["object_candidates"][0]["candidate_id"]
    layouts = validate_and_freeze_layouts(
        {
            "object_families": [
                {
                    "object_family": "pointer_table",
                    "source_candidates": [candidate_id],
                    "outcome": "native_lp64",
                    "fields": [],
                    "armv7_size": 4,
                    "aarch64_size": 8,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 8,
                    "stride_facts": [
                        {
                            "site_id": "m:pointer_lookup:stride:4",
                            "role": "pointer_array",
                            "aarch64_stride": 8,
                        },
                        {
                            "site_id": "m:pointer_lookup:stride:8",
                            "role": "pointer_array",
                            "aarch64_stride": 8,
                        }
                    ],
                    "unresolved_contradictions": [],
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        },
        candidates,
    )
    return functions, context, candidates, layouts


def _mixed_fields() -> list[dict]:
    return [
        {
            "armv7_offset": 0,
            "aarch64_offset": 0,
            "role": "signed_integer",
            "confidence": 1.0,
        },
        {
            "armv7_offset": 4,
            "aarch64_offset": 8,
            "role": "pointer",
            "confidence": 1.0,
        },
    ]


def _move(offset: int, destination: str, source: str) -> dict:
    return {
        "offset": offset,
        "mnemonic": "mov",
        "operands": [
            {"type": "register", "name": destination},
            {"type": "register", "name": source},
        ],
        "registers_read": [source],
        "registers_written": [destination],
    }


def _immediate(offset: int, destination: str, value: int) -> dict:
    return {
        "offset": offset,
        "mnemonic": "mov",
        "operands": [
            {"type": "register", "name": destination},
            {"type": "immediate", "value": value},
        ],
        "registers_read": [],
        "registers_written": [destination],
    }


def _load(offset: int, destination: str, base: str, displacement: int) -> dict:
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
            },
        ],
        "registers_read": [base],
        "registers_written": [destination],
    }


def _store(offset: int, value: str, base: str, displacement: int) -> dict:
    return {
        "offset": offset,
        "mnemonic": "str",
        "operands": [
            {"type": "register", "name": value},
            {
                "type": "memory",
                "base": base,
                "index": None,
                "displacement": displacement,
            },
        ],
        "registers_read": [value, base],
        "registers_written": [],
    }


def _call(offset: int, target: str) -> dict:
    return {
        "offset": offset,
        "mnemonic": "bl",
        "operands": [{"type": "target", "label": target}],
        "registers_read": ["r0", "r1", "r2", "r3"],
        "registers_written": ["r0", "r1", "r2", "r3", "r12", "lr"],
    }


def _return(offset: int) -> dict:
    return {
        "offset": offset,
        "mnemonic": "bx",
        "operands": [{"type": "register", "name": "lr"}],
        "registers_read": ["lr"],
        "registers_written": ["pc"],
    }


if __name__ == "__main__":
    unittest.main()
