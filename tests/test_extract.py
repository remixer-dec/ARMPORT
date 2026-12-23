from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.extract import (
    _DecodeDependencyCache, _merge_discovered_targets, _runtime_layout_for_bounded_size,
    scan_elf,
)
from armport.extract_decode import _decode_reachable
from armport.extract_elf import (
    _collect_relocated_code_pointer_seeds, _executable_sections, _load_dependencies,
    _proven_plt_layout,
)
from armport.extract_function import (
    _admit_aligned_a32_residual_lookup, _admit_reachable_with_deferred_unreachable,
    _function_identity,
)
from armport.extract_models import (
    RuntimeLayoutRegion, _DecodedFunction, _DiscoveredTarget, _Entry, _IsaStateProof, _Mapping,
    _RelocationEvidence, _Seed, _Symbol,
)
from armport.extract_walk import _decode_reachable_known_mode

from .helpers import (
    write_arm_call_elf,
    write_arm_elf,
    write_arm_exidx_elf,
    write_arm_legacy_call_elf,
    write_arm_tail_elf,
)


class ExtractTests(unittest.TestCase):
    def test_runtime_layout_requires_the_exact_assigned_range(self) -> None:
        layout = (
            RuntimeLayoutRegion(0, 8, "arm"),
            RuntimeLayoutRegion(8, 4, "data"),
        )

        self.assertIs(_runtime_layout_for_bounded_size(layout, 12), layout)
        self.assertEqual(_runtime_layout_for_bounded_size(layout, 8), ())
        self.assertIs(_runtime_layout_for_bounded_size(layout, 16), layout)

    def test_decode_cache_invalidates_only_exact_target_dependents(self) -> None:
        cache = _DecodeDependencyCache()
        caller = _DecodedFunction(
            entries=[],
            targets={_DiscoveredTarget(1, 0x100, False, "direct_call")},
            error=None,
            evidence={},
        )
        unrelated = _DecodedFunction(
            entries=[], targets=set(), error=None, evidence={}
        )
        cache.put(("caller",), caller)
        cache.put(("unrelated",), unrelated)

        self.assertEqual(cache.invalidate_targets({0x100}), 1)
        self.assertIsNone(cache.peek(("caller",)))
        self.assertIs(cache.peek(("unrelated",)), unrelated)

    def test_decode_cache_bounds_and_releases_record_and_entry_budgets(self) -> None:
        def decoded(size, *, error=None):
            return _DecodedFunction(
                entries=[_Entry(address=i * 4, size=4, kind="instruction")
                         for i in range(size)],
                targets={_DiscoveredTarget(1, 0x100, False, "direct_call")},
                error=error, evidence={},
            )

        cache = _DecodeDependencyCache(max_entries=2, max_records=2)
        first, second, large = decoded(1), decoded(1), decoded(3)
        cache.put(("first",), first)
        cache.put(("large",), large)
        self.assertIsNone(cache.peek(("large",)))
        cache.put(("second",), second)
        cache.put(("empty",), decoded(0))
        self.assertIsNone(cache.peek(("empty",)))
        self.assertEqual(cache._entry_count, 2)
        self.assertEqual(cache.prune({("second",)}), 1)
        cache.put(("first",), first)
        self.assertEqual(cache.invalidate_targets({0x100}), 2)
        self.assertEqual(cache._entry_count, 0)
        self.assertEqual(cache._dependents, {})
        self.assertEqual(cache._dependencies, {})
        cache.put(("first",), first)
        # Oversized replacement revokes the old value and all reverse edges.
        cache.put(("first",), large)
        self.assertIsNone(cache.peek(("first",)))
        self.assertEqual(cache._entry_count, 0)
        cache.put(("error",), decoded(2, error="retry"))
        self.assertEqual(cache.invalidate_errors({"retry"}), 1)
        self.assertEqual(cache._entry_count, 0)
        for budgets in ({"max_entries": -1}, {"max_records": -1}):
            with self.assertRaises(ValueError):
                _DecodeDependencyCache(**budgets)

    def test_decode_cache_limits_preserve_packets_rejections_and_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "bounded-cache.o"
            for fixture in (write_arm_legacy_call_elf, write_arm_tail_elf,
                            write_arm_exidx_elf,
                            lambda p: write_arm_elf(p, text=bytes.fromhex(
                                "00402de90fe0a0e103f094e70080bde8")),
                            lambda p: write_arm_elf(p, valid=False)):
                fixture(elf)
                expected = scan_elf(elf)
                for budgets in ({"max_entries": 0, "max_records": 0},
                                {"max_entries": 1, "max_records": 1}):
                    with self.subTest(fixture=fixture, budgets=budgets):
                        with patch("armport.extract._DecodeDependencyCache",
                                   side_effect=lambda: _DecodeDependencyCache(**budgets)):
                            actual = scan_elf(elf)
                        self.assertEqual(actual, expected)

    def test_scan_reports_bounded_progress_without_affecting_results(self) -> None:
        events: list[tuple[str, dict[str, object]]] = []
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "progress.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex(
                    "010080e2"  # add r0, r0, #1
                    "1eff2fe1"  # bx lr
                ),
            )
            functions, rejected = scan_elf(
                elf_path,
                progress=lambda stage, detail: events.append((stage, detail)),
            )

        self.assertEqual(len(functions), 1)
        self.assertEqual(rejected, [])
        self.assertTrue(events)
        self.assertTrue(all(stage == "scan" for stage, _ in events))
        self.assertTrue(
            any(
                detail["phase"] == "candidate_discovery_decode"
                for _, detail in events
            )
        )
        self.assertEqual(events[-1][1]["phase"], "complete")
        self.assertEqual(events[-1][1]["progress"], 100.0)
        self.assertEqual(
            [detail["progress"] for _, detail in events],
            sorted(detail["progress"] for _, detail in events),
        )

    def test_scan_ignores_progress_callback_failures(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "progress-failure.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex("1eff2fe1"),
            )
            functions, rejected = scan_elf(
                elf_path,
                progress=lambda _stage, _detail: (_ for _ in ()).throw(
                    RuntimeError("remote unavailable")
                ),
            )

        self.assertEqual(len(functions), 1)
        self.assertEqual(rejected, [])
    def test_coprocessor_operands_are_stable_structural_values(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "wmmx-operands.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex(
                    "0181b0fc"  # ldc2 p1, c8, [r0], #4
                    "1eff2fe1"  # bx lr
                ),
            )
            first, first_rejected = scan_elf(elf_path)
            second, second_rejected = scan_elf(elf_path)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(
            first[0]["instructions"][0]["operands"],
            [
                {"type": "coprocessor", "value": 1},
                {"type": "coprocessor_register", "value": 8},
                {
                    "type": "memory",
                    "base": "r0",
                    "index": None,
                    "displacement": 0,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
                {"type": "immediate", "value": 4},
            ],
        )
        self.assertNotIn("ArmOp object", str(first))

    def test_proven_legacy_call_into_sized_owner_becomes_typed_entry(self) -> None:
        class Section:
            name = ".text"

            def __getitem__(self, key: str) -> int:
                return {"sh_addr": 0x1000, "sh_size": 0x80}[key]

        class Elf:
            @staticmethod
            def get_section(index: int) -> Section:
                self.assertEqual(index, 7)
                return Section()

        owner = _Symbol(
            name="owner",
            section_index=7,
            address=0x1000,
            size=0x40,
            thumb=False,
            exported=False,
        )
        candidates = {(7, 0x1000): owner}
        added, issues = _merge_discovered_targets(
            elf=Elf(),
            candidates=candidates,
            targets={
                _DiscoveredTarget(
                    section_index=7,
                    address=0x1020,
                    thumb=False,
                    source="a32_mov_lr_pc_direct_call",
                    target_kind="legacy_call_candidate",
                )
            },
        )

        self.assertTrue(added)
        self.assertEqual(issues, [])
        self.assertEqual(len(owner.alternate_entries), 1)
        entry = owner.alternate_entries[0]
        self.assertEqual(entry.address, 0x1020)
        self.assertEqual(entry.kind, "legacy_direct_call_entry")
        self.assertEqual(entry.seed_sources, ("a32_mov_lr_pc_direct_call",))

    def test_register_shift_records_architectural_register_not_capstone_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "register-shift.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex(
                    "113283e0"  # add r3, r3, r1, lsl r2
                    "1eff2fe1"  # bx lr
                ),
            )
            functions, rejected = scan_elf(elf_path)

        self.assertEqual(rejected, [])
        shifted = functions[0]["instructions"][0]["operands"][2]
        self.assertEqual(shifted["shift_type"], 7)
        self.assertEqual(shifted["shift_register"], "r2")
        self.assertNotIn("shift_value", shifted)

    def test_unknown_entry_mode_is_rejected_before_capstone(self) -> None:
        capstone, arm_const, elf_types = _load_dependencies()
        ELFFile = elf_types[0]
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "unknown-mode.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex(
                    "010080e2"  # add r0, r0, #1
                    "1eff2fe1"  # bx lr
                ),
            )
            with elf_path.open("rb") as handle, patch(
                "armport.extract_decode._decode_reachable_known_mode"
            ) as decode:
                elf = ELFFile(handle)
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=_Symbol(
                        name="hidden_entry",
                        section_index=1,
                        address=0,
                        size=8,
                        thumb=None,
                        exported=False,
                        identity_source="hidden",
                        boundary_source="next_entry_point",
                        seed_sources=("arm_exidx",),
                    ),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=_executable_sections(elf),
                    symbol_by_address={},
                )

        decode.assert_not_called()
        self.assertIn("successful ARM/Thumb decode", decoded.error or "")
        proof = decoded.evidence["entry_mode_proof"]
        self.assertIsNone(proof["selected_mode"])
        self.assertFalse(proof["decoder_used_to_choose_mode"])
        self.assertFalse(decoded.evidence["decoder_contract"]["admitted"])

    def test_misaligned_arm_entry_is_rejected_before_capstone(self) -> None:
        capstone, arm_const, elf_types = _load_dependencies()
        ELFFile = elf_types[0]
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "misaligned-entry.o"
            write_arm_elf(
                elf_path,
                text=bytes.fromhex("00001eff2fe1"),
            )
            with elf_path.open("rb") as handle, patch(
                "armport.extract_decode._decode_reachable_known_mode"
            ) as decode:
                elf = ELFFile(handle)
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=_Symbol(
                        name="misaligned_entry",
                        section_index=1,
                        address=2,
                        size=4,
                        thumb=False,
                        exported=False,
                    ),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=_executable_sections(elf),
                    symbol_by_address={},
                )

        decode.assert_not_called()
        self.assertIn("not 4-byte aligned", decoded.error or "")

    def test_misaligned_code_mapping_is_not_an_instruction_boundary(self) -> None:
        capstone, arm_const, elf_types = _load_dependencies()
        ELFFile = elf_types[0]
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "misaligned-mapping.o"
            write_arm_elf(elf_path)
            with elf_path.open("rb") as handle:
                elf = ELFFile(handle)
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=_Symbol(
                        name="mapped_entry",
                        section_index=1,
                        address=0,
                        size=8,
                        thumb=False,
                        exported=False,
                    ),
                    mappings=[_Mapping(address=2, kind="a")],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=_executable_sections(elf),
                    symbol_by_address={},
                )

        self.assertIn("mapping symbol", decoded.error or "")

    def test_function_symbol_in_nonexecutable_section_never_reaches_capstone(
        self,
    ) -> None:
        capstone, arm_const, elf_types = _load_dependencies()
        ELFFile = elf_types[0]
        with tempfile.TemporaryDirectory() as temporary:
            elf_path = Path(temporary) / "data-is-not-code.o"
            write_arm_elf(elf_path)
            with elf_path.open("rb") as handle, patch(
                "armport.extract_decode._decode_reachable_known_mode"
            ) as decode:
                elf = ELFFile(handle)
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=_Symbol(
                        name="false_function",
                        section_index=3,
                        address=0,
                        size=4,
                        thumb=False,
                        exported=False,
                    ),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=_executable_sections(elf),
                    symbol_by_address={},
                )

        decode.assert_not_called()
        self.assertIn("not marked executable", decoded.error or "")

    def test_conflicting_entry_state_evidence_never_reaches_decoder(self) -> None:
        symbol = _Symbol(
            name="conflicted_entry",
            section_index=1,
            address=0,
            size=4,
            thumb=False,
            exported=False,
            state_conflicts=("incoming_edge:direct_call",),
        )
        with patch("armport.extract_decode._decode_reachable_known_mode") as decode:
            result = _decode_reachable(
                elf=object(),
                symbol=symbol,
                mappings=[],
                relocations={},
                address_relocations={},
                address_names={},
                capstone=object(),
                arm_const=object(),
                executable_sections=[],
                symbol_by_address={},
            )

        decode.assert_not_called()
        self.assertIn("state evidence conflicts", result.error or "")
        self.assertEqual(result.targets, set())

    def test_relocated_initializer_and_pointer_slots_seed_exact_code(self) -> None:
        class Section:
            def __init__(self, name: str, address: int, size: int, flags: int) -> None:
                self.name = name
                self.values = {
                    "sh_addr": address,
                    "sh_size": size,
                    "sh_flags": flags,
                }

            def __getitem__(self, key: str) -> int:
                return self.values[key]

        class Elf:
            def __init__(self) -> None:
                self.sections = [
                    Section("", 0, 0, 0),
                    Section(".text", 0x1000, 0x100, 0x6),
                ]

            def iter_sections(self):
                return iter(self.sections)

        initializer = _RelocationEvidence(
            address=0x3000,
            type_number=23,
            type_name="R_ARM_RELATIVE",
            symbol=None,
            symbol_value=None,
            symbol_type=None,
            addend=0x1021,
            target_section_index=2,
            target_section=".init_array",
            target_section_offset=0,
        )
        pointer = _RelocationEvidence(
            address=0x4000,
            type_number=23,
            type_name="R_ARM_RELATIVE",
            symbol=None,
            symbol_value=None,
            symbol_type=None,
            addend=0x1040,
            target_section_index=3,
            target_section=".data.rel.ro",
            target_section_offset=0,
        )
        outside = _RelocationEvidence(
            address=0x4004,
            type_number=23,
            type_name="R_ARM_RELATIVE",
            symbol=None,
            symbol_value=None,
            symbol_type=None,
            addend=0x9000,
            target_section_index=3,
            target_section=".data.rel.ro",
            target_section_offset=4,
        )

        slots = {
            initializer.address: initializer,
            pointer.address: pointer,
            outside.address: outside,
        }
        seeds = _collect_relocated_code_pointer_seeds(Elf(), slots, {})

        self.assertEqual(
            [
                (item.section_index, item.address, item.thumb, item.source)
                for item in seeds
            ],
            [
                (1, 0x1020, True, "initializer_relocation:.init_array"),
                (1, 0x1040, False, "relocated_code_pointer:.data.rel.ro"),
            ],
        )
        # The library marks 0x1040 as data, so its pointer names a table.
        marked = _collect_relocated_code_pointer_seeds(
            Elf(), slots, {1: [_Mapping(0x1000, "a"), _Mapping(0x1040, "d")]}
        )
        self.assertEqual([item.address for item in marked], [0x1020])

    def test_scan_reuses_exact_discovery_decode_for_final_extraction(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "input.o"
            write_arm_elf(elf)
            with patch(
                "armport.extract_decode._decode_reachable_known_mode",
                wraps=_decode_reachable_known_mode,
            ) as decode:
                functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(decode.call_count, 1)

    def test_plt_symbols_require_a_proven_arm_layout(self) -> None:
        self.assertEqual(_proven_plt_layout(".plt", 32 + 7 * 16, 7), (32, 16))
        self.assertEqual(_proven_plt_layout(".plt", 20 + 5 * 12, 5), (20, 12))
        self.assertEqual(_proven_plt_layout(".plt.sec", 4 * 16, 4), (0, 16))
        self.assertIsNone(_proven_plt_layout(".plt", 84, 5))

    def test_duplicate_local_symbol_names_get_distinct_packet_identities(
        self,
    ) -> None:
        duplicates = {"helper"}

        self.assertEqual(
            _function_identity("helper", 2, 16, duplicates),
            "helper#section_2_10",
        )
        self.assertEqual(
            _function_identity("helper", 3, 16, duplicates),
            "helper#section_3_10",
        )
        self.assertEqual(_function_identity("unique", 2, 16, duplicates), "unique")

    def test_strictly_extracts_complete_arm_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "input.o"
            write_arm_elf(elf)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertEqual(function["symbol"], "add_one")
        self.assertEqual(function["source_isa"], "arm")
        self.assertEqual(function["decode_confidence"], 1.0)
        self.assertEqual([item["mnemonic"] for item in function["instructions"]],
                         ["add", "bx"])
        self.assertNotIn("0x", function["assembly"])

    def test_rejects_partially_decoded_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "bad.o"
            write_arm_elf(elf, valid=False)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(rejected[0]["status"], "unsupported_decode")
        self.assertIn("consumed", rejected[0]["reason"])

    def test_relocation_backed_call_is_not_mistaken_for_local_branch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "call.o"
            write_arm_call_elf(elf)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(functions[0]["calls"], ["helper"])
        self.assertIn("bl helper", functions[0]["assembly"])

    def test_reachable_literal_pool_is_data_not_garbage_code(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "literal.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "00009fe5"  # ldr r0, [pc]
                    "1eff2fe1"  # bx lr
                    "78563412"  # referenced literal
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertEqual(
            [item["mnemonic"] for item in function["instructions"]],
            ["ldr", "bx"],
        )
        self.assertEqual(function["embedded_data"][0]["offset"], 8)
        self.assertEqual(function["embedded_data"][0]["bytes"], "78563412")
        self.assertEqual(
            function["extraction_evidence"]["regions"][-1]["evidence"],
            "pc_relative_literal",
        )
        self.assertTrue(
            function["extraction_evidence"]["coverage"]["complete"]
        )

    def test_indexed_pc_load_is_not_misclassified_as_literal_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "indexed-pc.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "03309fe7"  # ldr r3, [pc, r3]
                    "010080e2"  # add r0, r0, #1
                    "1eff2fe1"  # bx lr
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertEqual(
            [item["mnemonic"] for item in function["instructions"]],
            ["ldr", "add", "bx"],
        )
        self.assertEqual(function["embedded_data"], [])

    def test_indexed_pc_got_pair_requires_and_records_exact_relocation(self) -> None:
        relocation = _RelocationEvidence(
            address=0x100C,
            type_number=21,
            type_name="R_ARM_GLOB_DAT",
            symbol="global_object",
            symbol_value=0,
            symbol_type="STT_OBJECT",
            addend=0,
            target_section_index=3,
            target_section=".got",
            target_section_offset=12,
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "pic-got.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "04309fe5"  # ldr r3, [pc, #4] -> literal at offset 12
                    "03009fe7"  # ldr r0, [pc, r3] -> slot 0x100c
                    "1eff2fe1"  # bx lr
                    "00100000"  # unsigned PC-relative GOT displacement
                ),
            )
            with patch(
                "armport.extract._collect_address_relocations",
                return_value={relocation.address: relocation},
            ):
                functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(functions[0]["global_references"], ["global_object"])
        reference = functions[0]["extraction_evidence"][
            "pic_global_references"
        ][0]
        self.assertEqual(reference["producer_instruction_offset"], 0)
        self.assertEqual(reference["consumer_instruction_offset"], 4)
        self.assertEqual(reference["literal_offset"], 12)
        self.assertEqual(reference["relocation_type"], "R_ARM_GLOB_DAT")
        self.assertEqual(reference["symbol"], "global_object")
        self.assertEqual(
            functions[0]["instructions"][1]["symbolic_reference"],
            "global_object",
        )
        self.assertEqual(
            functions[0]["extraction_evidence"]["regions"][-1]["evidence"],
            "relocation_backed_got_offset",
        )

    def test_indexed_pc_pair_without_relocation_stays_raw_literal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "unproved-pic.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "04309fe5"
                    "03009fe7"
                    "1eff2fe1"
                    "00100000"
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(
            functions[0]["extraction_evidence"]["pic_global_references"], []
        )
        self.assertEqual(functions[0]["global_references"], [".Ldata_000c"])

    def test_known_linker_trap_fill_is_proven_padding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "padding.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "010080e2"
                    "1eff2fe1"
                    "d4d4d4d4"
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        regions = functions[0]["extraction_evidence"]["regions"]
        self.assertEqual(regions[-1]["kind"], "padding")
        self.assertEqual(regions[-1]["evidence"], "llvm_lld_trap_fill")
        self.assertIn("4 bytes omitted", functions[0]["assembly"])

    def test_exidx_and_direct_call_recover_stable_hidden_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "hidden.o"
            write_arm_exidx_elf(elf)
            first, first_rejected = scan_elf(elf)
            second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        hidden = next(
            item
            for item in first
            if item["extraction_evidence"]["identity"]["kind"] == "hidden"
        )
        self.assertTrue(hidden["symbol"].startswith("hidden_"))
        self.assertEqual(
            hidden["extraction_evidence"]["identity"]["seed_sources"],
            ["arm_exidx_relocated_symbol", "direct_call"],
        )
        self.assertEqual(
            hidden["extraction_evidence"]["unwind"]["kind"], "cantunwind"
        )
        self.assertNotIn(
            "address", str(hidden["extraction_evidence"]).lower()
        )

    def test_abi_transparent_direct_tail_recovers_stable_hidden_function(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "tail.o"
            write_arm_tail_elf(elf)
            first, first_rejected = scan_elf(elf)
            second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        wrapper = next(item for item in first if item["symbol"] == "add_one")
        hidden = next(item for item in first if item["symbol"] != "add_one")
        self.assertEqual(wrapper["calls"], [hidden["symbol"]])
        self.assertEqual(
            wrapper["extraction_evidence"]["direct_tail_edges"],
            [
                {
                    "instruction_offset": 0,
                    "target_section_index": 1,
                    "target_section": ".text",
                    "target_section_offset": 4,
                    "target_symbol": hidden["symbol"],
                    "target_identity_kind": "function_entry",
                    "target_mode": "arm",
                    "status": "function_entry",
                    "proof": "whole_candidate_aapcs_tail_state_transparent_v1",
                    "protected_registers": [
                        "lr", "r10", "r11", "r4", "r5", "r6", "r7", "r8", "r9", "sp"
                    ],
                    "clobbered_protected_registers": [],
                    "observed_protected_register_writes": [],
                    "frame_proof": None,
                }
            ],
        )
        self.assertEqual(
            hidden["extraction_evidence"]["identity"]["seeds"],
            [
                {
                    "source": "abi_transparent_direct_tail",
                    "confidence": "exact_aapcs_tail_edge",
                }
            ],
        )

    def test_direct_tail_with_changed_aapcs_state_remains_fragment_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "stateful-tail.o"
            write_arm_tail_elf(elf, stateful=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(functions[0]["symbol"], "add_one")
        edge = functions[0]["extraction_evidence"]["direct_tail_edges"][0]
        self.assertEqual(edge["status"], "cold_or_shared_fragment")
        self.assertEqual(edge["proof"], "aapcs_tail_state_not_transparent")
        self.assertEqual(edge["target_identity_kind"], "stateful_code_fragment")
        self.assertTrue(edge["target_symbol"].startswith("hidden_"))
        self.assertEqual(functions[0]["calls"], [edge["target_symbol"]])
        self.assertEqual(
            edge["clobbered_protected_registers"], ["sp"]
        )

    def test_balanced_frame_direct_tail_recovers_function_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "balanced-tail.o"
            write_arm_tail_elf(elf, balanced=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 2)
        wrapper = next(item for item in functions if item["symbol"] == "add_one")
        target = next(item for item in functions if item["symbol"] != "add_one")
        self.assertEqual(wrapper["calls"], [target["symbol"]])
        edge = wrapper["extraction_evidence"]["direct_tail_edges"][0]
        self.assertEqual(edge["status"], "function_entry")
        self.assertEqual(
            edge["proof"], "canonical_balanced_aapcs_tail_epilogue_v1"
        )
        self.assertEqual(edge["clobbered_protected_registers"], [])
        self.assertEqual(edge["frame_proof"]["saved_registers"], ["lr"])
        self.assertEqual(
            target["extraction_evidence"]["identity"]["seed_sources"],
            ["balanced_aapcs_direct_tail"],
        )

    def test_a32_mov_lr_pc_branch_pair_recovers_direct_call_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-call.o"
            write_arm_legacy_call_elf(elf)
            first, first_rejected = scan_elf(elf)
            second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        caller = next(item for item in first if item["symbol"] == "add_one")
        callee = next(item for item in first if item["symbol"] != "add_one")
        self.assertEqual(caller["calls"], [callee["symbol"]])
        self.assertEqual(
            caller["extraction_evidence"]["direct_call_idioms"],
            [
                {
                    "kind": "a32_mov_lr_pc_branch_call",
                    "producer_instruction_offset": 4,
                    "branch_instruction_offset": 8,
                    "return_instruction_offset": 12,
                    "target_section": ".text",
                    "target_section_offset": 16,
                    "target_mode": "arm",
                    "proof": "adjacent_unconditional_a32_mov_lr_pc_and_branch",
                }
            ],
        )
        self.assertEqual(
            callee["extraction_evidence"]["identity"]["seeds"],
            [
                {
                    "source": "a32_mov_lr_pc_direct_call",
                    "confidence": "exact_legacy_direct_call_edge",
                }
            ],
        )

    def test_a32_zero_adjusted_pc_links_discover_calls_and_reject_near_misses(self):
        for word in (0xE28FE000, 0xE24FE000, 0xE28FE700):
            with self.subTest(word=word), tempfile.TemporaryDirectory() as temporary:
                elf = Path(temporary)/"link.o"
                write_arm_legacy_call_elf(elf, link_encoding=word.to_bytes(4,"little").hex())
                functions, rejected = scan_elf(elf)
                self.assertEqual(rejected, [])
                self.assertEqual(len(functions), 2)
                caller = next(f for f in functions if f["symbol"] == "add_one")
                self.assertEqual(caller["extraction_evidence"]["direct_call_idioms"][0]["kind"],
                                 "a32_pc_to_lr_branch_call")
        for word in (0x128FE000, 0xE29FE000, 0xE28FC000, 0xE28FE004, 0xE280E000):
            with self.subTest(word=word), tempfile.TemporaryDirectory() as temporary:
                elf = Path(temporary)/"near.o"
                write_arm_legacy_call_elf(elf, link_encoding=word.to_bytes(4,"little").hex())
                functions, _ = scan_elf(elf)
                self.assertTrue(all(not f["extraction_evidence"].get("direct_call_idioms")
                                    for f in functions))

    def test_a32_mov_non_lr_branch_pair_does_not_seed_a_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-call-near-miss.o"
            write_arm_legacy_call_elf(elf, wrong_link_register=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual([item["symbol"] for item in functions], ["add_one"])
        evidence = functions[0]["extraction_evidence"]
        self.assertEqual(evidence["direct_call_idioms"], [])
        self.assertTrue(evidence["aligned_a32_residual_lookup"]["ranges"])

    def test_a32_mov_lr_pc_pair_at_owner_boundary_remains_cold_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-call-boundary.o"
            write_arm_legacy_call_elf(elf, return_at_owner_boundary=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        evidence = functions[0]["extraction_evidence"]
        self.assertEqual(evidence["direct_call_idioms"], [])
        self.assertEqual(
            evidence["direct_tail_edges"][0]["status"],
            "cold_or_shared_fragment",
        )

    def test_a32_mov_lr_pc_pair_with_literal_continuation_is_not_a_call(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-inline-data.o"
            write_arm_legacy_call_elf(elf, return_is_literal=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        evidence = functions[0]["extraction_evidence"]
        self.assertEqual(evidence["direct_call_idioms"], [])
        self.assertEqual(evidence["regions"][1]["kind"], "data")
        self.assertEqual(
            evidence["direct_tail_edges"][0]["status"],
            "cold_or_shared_fragment",
        )

    def test_a32_mov_lr_pc_indirect_load_is_a_proved_call(self) -> None:
        text = bytes.fromhex(
            "00402de9"  # push {lr}
            "0fe0a0e1"  # mov lr, pc
            "04f090e5"  # ldr pc, [r0, #4]
            "0080bde8"  # pop {pc}
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-indirect-call.o"
            write_arm_elf(elf, text=text)
            first, first_rejected = scan_elf(elf)
            second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        self.assertEqual(
            first[0]["extraction_evidence"]["direct_call_idioms"],
            [
                {
                    "kind": "a32_mov_lr_pc_indirect_load_call",
                    "producer_instruction_offset": 4,
                    "branch_instruction_offset": 8,
                    "return_instruction_offset": 12,
                    "target_addressing": "register_immediate_load",
                    "target_base_register": "r0",
                    "target_displacement": 4,
                    "target_pc_write": "load_write_pc_interworking",
                    "proof": (
                        "adjacent_unconditional_a32_mov_lr_pc_and_ldr_pc"
                    ),
                }
            ],
        )

    def test_a32_indirect_load_call_requires_adjacent_mov_lr_pc(self) -> None:
        text = bytes.fromhex(
            "0fe0a0e1"  # mov lr, pc
            "0000a0e1"  # mov r0, r0; adjacency near miss
            "04f091e5"  # ldr pc, [r1, #4]
            "1eff2fe1"  # bx lr
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-indirect-call-near-miss.o"
            write_arm_elf(elf, text=text)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])

    def test_a32_indirect_load_call_accepts_aapcs_alias_base(self) -> None:
        text = bytes.fromhex(
            "00402de9"  # push {lr}
            "0fe0a0e1"  # mov lr, pc
            "58f09ce5"  # ldr pc, [ip, #0x58]
            "0080bde8"  # pop {pc}
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-indirect-call-ip.o"
            write_arm_elf(elf, text=text)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        idiom = functions[0]["extraction_evidence"]["direct_call_idioms"][0]
        self.assertEqual(idiom["target_base_register"], "ip")
        self.assertEqual(idiom["target_displacement"], 0x58)

    def test_a32_indirect_load_call_accepts_constant_index(self) -> None:
        text = bytes.fromhex(
            "00402de9"  # push {lr}
            "50c705e3"  # movw ip, #0x5750
            "0fe0a0e1"  # mov lr, pc
            "0cf094e7"  # ldr pc, [r4, ip]
            "0080bde8"  # pop {pc}
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "legacy-indirect-call-index.o"
            write_arm_elf(elf, text=text)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        idiom = functions[0]["extraction_evidence"]["direct_call_idioms"][0]
        self.assertEqual(idiom["target_addressing"], "register_constant_index_load")
        self.assertEqual(idiom["target_base_register"], "r4")
        self.assertEqual(idiom["target_index_register"], "ip")
        self.assertEqual(idiom["target_index_value"], 0x5750)
        self.assertEqual(idiom["target_index_producer_instruction_offset"], 4)

    def test_a32_indirect_load_call_accepts_literal_and_dynamic_indices(self) -> None:
        for base, index, subtract in ((4,3,False),(12,2,True),(4,4,False)):
            for literal in (False, True):
                with self.subTest(base=base,index=index,subtract=subtract,literal=literal):
                    load=0xe710f000 | base << 16 | index
                    if not subtract: load |= 1 << 23
                    words=[0xe92d4000]
                    if literal: words.append(0xe59f0008 | index << 12)
                    words += [0xe1a0e00f,load,0xe8bd8000]
                    if literal: words.append(28)
                    with tempfile.TemporaryDirectory() as temporary:
                        elf=Path(temporary)/'indexed-call.o'
                        write_arm_elf(elf,text=b''.join(w.to_bytes(4,'little') for w in words))
                        functions,rejected=scan_elf(elf)
                    self.assertEqual(rejected,[])
                    idioms=functions[0]['extraction_evidence']['direct_call_idioms']
                    self.assertEqual(len(idioms),1)
                    self.assertEqual(idioms[0]['target_addressing'],'register_index_load')
                    self.assertEqual(idioms[0]['target_index_subtracted'],subtract)
                    self.assertEqual(idioms[0]['return_instruction_offset'],16 if literal else 12)

    def test_a32_negative_constant_index_keeps_existing_call_facts(self) -> None:
        facts=[]
        for load in (0xe794f00c,0xe714f00c):
            words=[0xe92d4000,0xe305c750,0xe1a0e00f,load,0xe8bd8000]
            with tempfile.TemporaryDirectory() as temporary:
                elf=Path(temporary)/'constant-index.o'
                write_arm_elf(elf,text=b''.join(w.to_bytes(4,'little') for w in words))
                functions,rejected=scan_elf(elf)
            self.assertEqual(rejected,[])
            facts.append(functions[0]['extraction_evidence']['direct_call_idioms'])
        # Index value describes the register. Add/subtract remains encoded by
        # the original instruction; existing packet facts must stay identical.
        self.assertEqual(facts[0],facts[1])
        self.assertEqual(facts[0][0]['target_addressing'],'register_constant_index_load')
        self.assertEqual(facts[0][0]['target_index_value'],0x5750)

    def test_a32_indexed_call_rejects_unsupported_loads_and_control_joins(self) -> None:
        for load in (0x1794f003,0xe794f0a3,0xe7b4f003,0xe694f003,
                     0xe79ff003,0xe794f00d,0xe794f00e,0xe794f00f):
            with self.subTest(load=hex(load)):
                words=[0xe92d4000,0xe1a0e00f,load,0xe8bd8000]
                with tempfile.TemporaryDirectory() as temporary:
                    elf=Path(temporary)/'unsupported-indexed-call.o'
                    write_arm_elf(elf,text=b''.join(w.to_bytes(4,'little') for w in words))
                    functions,rejected=scan_elf(elf)
                self.assertEqual(functions,[])
                self.assertTrue(rejected)
        words=[0xe92d4000,0x1a000000,0xe1a0e00f,0xe794f003,0xe8bd8000]
        with tempfile.TemporaryDirectory() as temporary:
            elf=Path(temporary)/'joined-indexed-call.o'
            write_arm_elf(elf,text=b''.join(w.to_bytes(4,'little') for w in words))
            functions,rejected=scan_elf(elf)
        self.assertEqual(functions,[])
        self.assertIn('alternate entry',rejected[0]['reason'])

    def test_exact_a32_unwinder_restore_is_classified_for_sr_resume(self) -> None:
        text = bytes.fromhex(
            "341080e2"  # add r1, r0, #0x34
            "380091e8"  # ldm r1, {r3, r4, r5}
            "38002de9"  # push {r3, r4, r5}
            "ff0f90e8"  # ldm r0, {r0-r11}
            "00e09de8"  # ldm sp, {sp, lr, pc}
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "unwinder-restore.o"
            write_arm_elf(elf, text=text)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(
            functions[0]["extraction_evidence"]["terminal_indirect_branches"],
            [
                {
                    "kind": "unwinder_register_restore",
                    "instruction_offset": 16,
                    "context_register": "r0",
                    "restored_registers": [
                        *(f"r{index}" for index in range(12)),
                        "sp",
                        "lr",
                        "pc",
                    ],
                    "lowering_class": "sr_resume",
                    "proof": "exact_libgcc_a32_restore_core_regs_v1",
                }
            ],
        )

    def test_a32_unwinder_restore_rejects_changed_context_layout(self) -> None:
        text = bytes.fromhex(
            "301080e2"  # add r1, r0, #0x30: unsupported layout
            "380091e8"
            "38002de9"
            "ff0f90e8"
            "00e09de8"
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "unwinder-restore-near-miss.o"
            write_arm_elf(elf, text=text)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])

    def test_interior_relocation_seed_forms_one_multi_entry_group(self) -> None:
        text = bytes.fromhex(
            "000000ea"  # primary entry branches to offset 8
            "010080e2"  # alternate entry: add r0, r0, #1
            "1eff2fe1"  # shared return
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "multi-entry.o"
            write_arm_elf(elf, text=text)
            with patch(
                "armport.extract._collect_relocated_code_pointer_seeds",
                return_value=[
                    _Seed(
                        section_index=1,
                        address=4,
                        thumb=False,
                        source="relocated_code_pointer:.data.rel.ro",
                    )
                ],
            ):
                first, first_rejected = scan_elf(elf)
                second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        ownership = first[0]["extraction_evidence"]["ownership"]
        self.assertEqual(ownership["contract"], "multi_entry_group")
        self.assertTrue(ownership["translated_once"])
        self.assertEqual(
            [item["offset"] for item in ownership["entries"]], [0, 4]
        )
        self.assertIn(".Lsrc_0004:", first[0]["assembly"])

    def test_multi_entry_seed_with_conflicting_mapping_state_is_rejected(self) -> None:
        text = bytes.fromhex("000000ea010080e21eff2fe1")
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "multi-entry-conflict.o"
            write_arm_elf(elf, text=text)
            with patch(
                "armport.extract._collect_relocated_code_pointer_seeds",
                return_value=[
                    _Seed(
                        section_index=1,
                        address=4,
                        thumb=True,
                        source="relocated_code_pointer:.data.rel.ro",
                    )
                ],
            ):
                functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertTrue(
            any("state evidence conflicts" in item["reason"] for item in rejected)
        )

    def test_unreachable_bytes_that_are_not_data_or_padding_are_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "hole.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "000000ea"  # b to offset 8
                    "010080e2"  # valid instruction, but unreachable
                    "1eff2fe1"  # bx lr
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        lookup = functions[0]["extraction_evidence"]["aligned_a32_residual_lookup"]
        self.assertEqual([(item["offset"], item["size"]) for item in lookup["ranges"]], [(4, 4)])

    def test_hidden_discovery_extent_defers_entryless_unreachable_gap(self) -> None:
        decoded = _DecodedFunction(
            entries=[],
            targets=set(),
            evidence={
                "decode_failures": [
                    "decoder consumed 8 of 12 code bytes; "
                    "unexplained range at offset 4 has 4 bytes"
                ],
                "regions": [
                    {"offset": 0, "size": 4, "kind": "code"},
                    {"offset": 4, "size": 4, "kind": "unexplained"},
                    {"offset": 8, "size": 4, "kind": "code"},
                ],
                "decoder_contract": {"admitted": False},
                "coverage": {"complete": False, "explained_size": 8},
            },
            error=(
                "decoder consumed 8 of 12 code bytes; "
                "unexplained range at offset 4 has 4 bytes"
            ),
        )

        result = _admit_reachable_with_deferred_unreachable(
            symbol=_Symbol(
                "hidden_entry",
                1,
                0,
                12,
                False,
                False,
                identity_source="hidden",
                boundary_source="next_entry_point",
            ),
            decoded=decoded,
            mappings=[],
        )

        self.assertIsNone(result.error)
        self.assertEqual(
            result.evidence["regions"][1],
            {
                "offset": 4,
                "size": 4,
                "kind": "deferred_unreachable",
                "evidence": (
                    "recursive_descent_unreachable_without_entry_evidence"
                ),
            },
        )
        self.assertTrue(result.evidence["coverage"]["reachable_complete"])

        # A named function waits for discovery to finish, then follows the same rule.
        named = _Symbol("named", 1, 0, 12, False, False, boundary_source="sized_symbol")
        for settled in (False, True):
            admitted = _admit_reachable_with_deferred_unreachable(
                symbol=named, decoded=decoded, mappings=[], settled=settled
            )
            self.assertEqual(admitted.error is None, settled)

        observed = _admit_reachable_with_deferred_unreachable(
            symbol=_Symbol(
                "named_game_entry",
                1,
                0,
                12,
                False,
                False,
                isa_state_proofs=(
                    _IsaStateProof(
                        method="hash_bound_mproj_guest_pc_v1",
                        mode="arm",
                        section_index=1,
                        section_offset=0,
                        source_sha256="source",
                        cache_sha256="cache",
                        evidence_id="evidence",
                        entry_digest="entry",
                        guest_ids=("guest",),
                        fragment_indices=(0,),
                        bindings_indices=(0,),
                    ),
                ),
            ),
            decoded=decoded,
            mappings=[],
        )
        self.assertIsNone(observed.error)

    def test_unsized_symbol_admits_only_reachable_prefix_and_preserves_tail(self) -> None:
        import struct
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0

        for suffix in ("020040e21eff2fe1", "030040e2040040e2050040e21eff2fe1"):
            text = bytes.fromhex("010080e21eff2fe1" + suffix)
            with tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / "unsized.o"
                write_arm_elf(source, text=text)
                _, _, elf_types = _load_dependencies()
                with source.open("rb") as handle:
                    symtab = elf_types[0](handle).get_section_by_name(".symtab")
                    size_offset = int(symtab["sh_offset"]) + 2 * int(symtab["sh_entsize"]) + 8
                image = bytearray(source.read_bytes())
                struct.pack_into("<I", image, size_offset, 0)
                source.write_bytes(image)
                functions, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            self.assertEqual(len(functions), 1)
            function = functions[0]
            self.assertEqual([i["mnemonic"] for i in function["instructions"]], ["add", "bx"])
            evidence = function["extraction_evidence"]
            self.assertFalse(evidence["coverage"]["complete"])
            self.assertTrue(evidence["coverage"]["reachable_complete"])
            self.assertEqual(evidence["coverage"]["deferred_unreachable_size"], len(text) - 8)
            self.assertNotIn("aligned_a32_residual_lookup", evidence)
            # Independent source execution returns before the unclaimed suffix.
            for value in (7, 0xffffffff):
                emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                emulator.mem_map(0x1000, 4096)
                emulator.mem_write(0x1000, text)
                emulator.reg_write(UC_ARM_REG_R0, value)
                emulator.reg_write(UC_ARM_REG_LR, 0x1800)
                emulator.emu_start(0x1000, 0x1800, count=10)
                self.assertEqual(emulator.reg_read(UC_ARM_REG_R0), (value + 1) & 0xffffffff)

    def test_unsized_symbol_keeps_interior_holes_and_observed_tails_rejected(self) -> None:
        from armport.extract_models import _EntryPoint
        for regions, mappings, alternate, interior, failures in (
            ([dict(offset=0,size=4,kind="code"), dict(offset=4,size=4,kind="unexplained"),
              dict(offset=8,size=4,kind="code")], [], (), (), ["unexplained range"]),
            ([dict(offset=0,size=8,kind="code"), dict(offset=8,size=4,kind="unexplained")],
             [_Mapping(8, "a")], (), (), ["unexplained range"]),
            ([dict(offset=0,size=8,kind="code"), dict(offset=8,size=4,kind="unexplained")],
             [], (_EntryPoint(8,False,"alias",True,("symbol",),"symbol_alias_entry"),), (),
             ["unexplained range"]),
            ([dict(offset=0,size=8,kind="code"), dict(offset=8,size=4,kind="unexplained")],
             [], (), (_EntryPoint(8,False,"interior",True,("symbol",),"symbol_alias_entry"),),
             ["unexplained range"]),
            ([dict(offset=0,size=8,kind="code"), dict(offset=8,size=4,kind="unexplained")],
             [], (), (), ["unexplained range", "unsupported control flow"]),
        ):
            decoded = _DecodedFunction(entries=[], targets=set(), error="unexplained range",
                evidence=dict(regions=regions, decode_failures=failures))
            symbol = _Symbol("named",1,0,12,False,True,boundary_source="next_entry_point",
                seed_sources=("zero_sized_symbol",),alternate_entries=alternate,interior_entries=interior)
            self.assertIs(_admit_reachable_with_deferred_unreachable(
                symbol=symbol, decoded=decoded, mappings=mappings), decoded)

    def test_aligned_a32_deferred_words_get_exact_lookup_entries(self) -> None:
        decoded = _DecodedFunction(
            entries=[],
            targets=set(),
            evidence={
                "regions": [
                    {"offset": 0, "size": 4, "kind": "code"},
                    {
                        "offset": 4,
                        "size": 4,
                        "kind": "deferred_unreachable",
                    },
                    {"offset": 8, "size": 4, "kind": "code"},
                ],
                "decoder_contract": {
                    "admitted": True,
                    "capstone_mode_features": [],
                },
                "coverage": {
                    "complete": False,
                    "explained_size": 8,
                    "deferred_unreachable_size": 4,
                    "deferred_unreachable_ranges": 1,
                },
            },
            error=None,
        )
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "aligned-residual.o"
            write_arm_elf(
                source,
                text=bytes.fromhex(
                    "010080e2"  # add r0, r0, #1
                    "0000a0e1"  # mov r0, r0: fallback word
                    "1eff2fe1"  # bx lr
                ),
            )
            capstone, _arm_const, elf_types = _load_dependencies()
            with source.open("rb") as handle:
                elf = elf_types[0](handle)
                result = _admit_aligned_a32_residual_lookup(
                    elf=elf,
                    symbol=_Symbol("hidden", 1, 0, 12, False, False),
                    decoded=decoded,
                    mappings=[],
                    capstone=capstone,
                    architecture=None,
                )

        self.assertIsNone(result.error)
        self.assertEqual([(item.address, item.size) for item in result.entries], [(4, 4)])
        self.assertEqual(result.evidence["regions"][1]["kind"], "code")
        self.assertEqual(
            result.evidence["aligned_a32_residual_lookup"]["miss_action"],
            "SR_UNOWNED",
        )
        self.assertTrue(result.evidence["coverage"]["complete"])

        thumb = _admit_aligned_a32_residual_lookup(
            elf=None,
            symbol=_Symbol("thumb", 1, 0, 12, True, False),
            decoded=decoded,
            mappings=[],
            capstone=None,
            architecture=None,
        )
        self.assertIs(thumb, decoded)

    def test_residual_materialization_refreshes_bounded_table_facts(self) -> None:
        from armport.extract_models import _Entry
        for joined in (False,True):
            # The cold table is absent from reachable facts, then materialized.
            prefix = '000000ea' if joined else '1eff2fe1'
            text = bytes.fromhex(prefix+'010050e300f18f90030000ea000000ea000000ea'
                                  '1eff2fe11eff2fe11eff2fe1')
            capstone, _arm_const, elf_types = _load_dependencies()
            decoder=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
            decoder.detail=True
            reachable=next(decoder.disasm(text[:4],0))
            decoded=_DecodedFunction(entries=[_Entry(0,4,'instruction','arm',reachable)],
                targets=set(),error=None,evidence=dict(jump_tables=[],regions=[
                    dict(offset=0,size=4,kind='code'),dict(offset=4,size=len(text)-4,
                    kind='deferred_unreachable')]))
            with tempfile.TemporaryDirectory() as temporary:
                source=Path(temporary)/'residual-switch.o'
                write_arm_elf(source,text=text)
                with source.open('rb') as handle:
                    result=_admit_aligned_a32_residual_lookup(elf=elf_types[0](handle),
                        symbol=_Symbol('hidden',1,0,len(text),False,False),decoded=decoded,
                        mappings=[],capstone=capstone,architecture=None)
            self.assertIsNone(result.error)
            self.assertEqual(decoded.evidence['jump_tables'],[])
            tables=result.evidence['jump_tables']
            self.assertEqual(len(tables),0 if joined else 1)
            if tables:
                self.assertEqual(tables[0]['instruction_offset'],8)
                self.assertEqual(tables[0]['targets'],[16,20])

    def test_aligned_a32_residual_keeps_undecodable_word_as_trap(self) -> None:
        decoded = _DecodedFunction(
            entries=[],
            targets=set(),
            evidence={
                "regions": [
                    {"offset": 0, "size": 4, "kind": "code"},
                    {
                        "offset": 4,
                        "size": 12,
                        "kind": "deferred_unreachable",
                        "evidence": "fixture",
                    },
                    {"offset": 16, "size": 4, "kind": "code"},
                ],
                "decoder_contract": {
                    "admitted": True,
                    "capstone_mode_features": [],
                },
                "coverage": {"complete": False, "explained_size": 8},
            },
            error=None,
        )
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "partial-aligned-residual.o"
            write_arm_elf(
                source,
                text=bytes.fromhex(
                    "010080e2"  # reachable code
                    "0000a0e1"  # decodable residual word
                    "00002041"  # undecodable residual word
                    "0000a0e1"  # decodable residual word
                    "1eff2fe1"  # reachable return
                ),
            )
            capstone, _arm_const, elf_types = _load_dependencies()
            with source.open("rb") as handle:
                elf = elf_types[0](handle)
                result = _admit_aligned_a32_residual_lookup(
                    elf=elf,
                    symbol=_Symbol("hidden", 1, 0, 20, False, False),
                    decoded=decoded,
                    mappings=[],
                    capstone=capstone,
                    architecture=None,
                )

        self.assertEqual([item.address for item in result.entries], [4, 12])
        residual = [
            item
            for item in result.evidence["regions"]
            if item["kind"] == "deferred_unreachable"
        ]
        self.assertEqual([(item["offset"], item["size"]) for item in residual], [(8, 4)])
        self.assertEqual(
            result.evidence["aligned_a32_residual_lookup"]["ranges"],
            [{"offset": 4, "size": 4}, {"offset": 12, "size": 4}],
        )
        self.assertFalse(result.evidence["coverage"]["complete"])

    def test_unreachable_gap_with_mapping_entry_remains_rejected(self) -> None:
        decoded = _DecodedFunction(
            entries=[],
            targets=set(),
            evidence={
                "decode_failures": [
                    "decoder consumed 8 of 12 code bytes; "
                    "unexplained range at offset 4 has 4 bytes"
                ],
                "regions": [
                    {"offset": 0, "size": 4, "kind": "code"},
                    {"offset": 4, "size": 4, "kind": "unexplained"},
                    {"offset": 8, "size": 4, "kind": "code"},
                ],
                "decoder_contract": {"admitted": False},
                "coverage": {"complete": False},
            },
            error=(
                "decoder consumed 8 of 12 code bytes; "
                "unexplained range at offset 4 has 4 bytes"
            ),
        )

        result = _admit_reachable_with_deferred_unreachable(
            symbol=_Symbol(
                "hidden_entry",
                1,
                0,
                12,
                False,
                False,
                identity_source="hidden",
                boundary_source="next_entry_point",
            ),
            decoded=decoded,
            mappings=[_Mapping(address=4, kind="a")],
        )

        self.assertIs(result, decoded)
        self.assertIsNotNone(result.error)

    def test_rejects_branch_into_referenced_literal_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "overlap.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "00009fe5"  # ldr r0, [pc], claims offset 8 as data
                    "ffffffea"  # b to offset 8
                    "78563412"
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("embedded data", rejected[0]["reason"])

    def test_ldm_to_pc_is_not_assumed_to_be_a_stack_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "computed.o"
            write_arm_elf(elf, text=bytes.fromhex("008090e8"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])

    def test_single_slot_writeback_ldm_is_a_proven_stack_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "ldm-stack-return.o"
            write_arm_elf(elf, text=bytes.fromhex("0080bde8"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(
            functions[0]["extraction_evidence"]["stack_returns"],
            [
                {
                    "instruction_offset": 0,
                    "kind": "load_multiple_stack_return",
                    "stack_delta": 4,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                    "registers_restored": ["pc"],
                    "addressing_mode": "increment_after",
                }
            ],
        )

    def test_ldm_stack_return_requires_writeback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "ldm-no-writeback.o"
            write_arm_elf(elf, text=bytes.fromhex("00809de8"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])

    def test_post_indexed_stack_load_is_a_proven_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "stack-return.o"
            write_arm_elf(elf, text=bytes.fromhex("08f09de4"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(
            functions[0]["extraction_evidence"]["stack_returns"],
            [
                {
                    "instruction_offset": 0,
                    "kind": "post_indexed_stack_return",
                    "stack_delta": 8,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                }
            ],
        )

    def test_conditional_post_indexed_stack_return_preserves_fallthrough(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "conditional-stack-return.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "08f09d14"  # ldrne pc, [sp], #8
                    "1eff2fe1"  # bx lr on the fallthrough path
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(
            functions[0]["extraction_evidence"]["stack_returns"],
            [
                {
                    "instruction_offset": 0,
                    "kind": "post_indexed_stack_return",
                    "stack_delta": 8,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                    "condition": "ne",
                    "fallthrough_preserves_stack": True,
                }
            ],
        )

    def test_post_indexed_non_stack_pc_load_remains_indirect(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "computed-return.o"
            write_arm_elf(elf, text=bytes.fromhex("08f090e4"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])

    def test_recovers_only_guarded_bounded_thumb_jump_table(self) -> None:
        # cmp r0,#1; bhi default; tbb [pc,r0]; two table bytes; three
        # return blocks.  TBB targets are relative to its PC value at offset 8.
        bounded = bytes.fromhex(
            "012806d8dfe800f001030a207047142070471e207047"
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "switch.o"
            write_arm_elf(elf, text=bounded, thumb=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertTrue(function["has_switch"])
        table = function["extraction_evidence"]["jump_tables"][0]
        self.assertEqual(table["entry_count"], 2)
        self.assertEqual(table["target_offsets"], [10, 14])
        self.assertEqual(table["default_target"], 18)
        self.assertEqual(table["bounds_proof"],
                         "immediate_unsigned_guard_on_same_index_register")
        self.assertEqual(function["embedded_data"][0]["bytes"], "0103")

    def test_rejects_unguarded_thumb_jump_table(self) -> None:
        unbounded = bytes.fromhex("dfe800f001030a20704714207047")
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "switch.o"
            write_arm_elf(elf, text=unbounded, thumb=True)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertIn("unresolved jump table", rejected[0]["reason"])

    def test_recovers_only_exact_bounded_a32_branch_veneer_table(self) -> None:
        bounded = bytes.fromhex(
            "010050e3"  # cmp r0, #1
            "00f18f90"  # addls pc, pc, r0, lsl #2
            "030000ea"  # b default at offset 28
            "000000ea"  # case 0 veneer -> offset 20
            "000000ea"  # case 1 veneer -> offset 24
            "1eff2fe1"  # case 0: bx lr
            "1eff2fe1"  # case 1: bx lr
            "1eff2fe1"  # default: bx lr
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "a32-switch.o"
            write_arm_elf(elf, text=bounded)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertTrue(function["has_switch"])
        self.assertFalse(function["has_indirect_control_flow"])
        table = function["extraction_evidence"]["jump_tables"][0]
        self.assertEqual(table["kind"], "a32_add_pc_branch_veneers")
        self.assertEqual(table["maximum_index"], 1)
        self.assertEqual(table["target_offsets"], [12, 16])
        self.assertEqual(table["resolved_target_offsets"], [20, 24])
        self.assertEqual(table["default_target"], 8)

    def test_rejects_a32_jump_table_with_out_of_range_veneer(self) -> None:
        unbounded_target = bytes.fromhex(
            "010050e3"
            "00f18f90"
            "030000ea"
            "000000ea"
            "0a0000ea"  # case 1 veneer branches beyond the function
            "1eff2fe1"
            "1eff2fe1"
            "1eff2fe1"
        )
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "a32-switch-near-miss.o"
            write_arm_elf(elf, text=unbounded_target)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertIn("indirect control flow", rejected[0]["reason"])


if __name__ == "__main__":
    unittest.main()
