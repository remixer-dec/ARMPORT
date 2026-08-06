from __future__ import annotations

import unittest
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
from armport.provenance import trace_function_provenance

from .helpers import packet


class AnalyzeAndLayoutTests(unittest.TestCase):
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
