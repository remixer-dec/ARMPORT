from __future__ import annotations

import unittest
import tempfile
from pathlib import Path

import capstone
from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone import arm_const

from armport.extract_idioms import (
    _pc_literal_entry_has_exact_definition, _pc_relative_thumb_code_pointer_target,
    _prove_local_frame_exit_entries, _prove_local_noreturn_entries,
    _thumb_equivalent_guard_reentry,
)
from armport.extract_instructions import known_noreturn_call
from armport.extract_walk import _padding_evidence
from armport.extract_models import _Entry, _Symbol, _DiscoveredTarget
from armport.extract_models import RuntimeLayoutRegion
from armport.extract_switch import thumb_relative_switch
from armport.extract import (
    _merge_discovered_targets, _recover_a32_pc_relative_literal_tail_states,
    _recover_a32_branch_stub_states, _recover_ehabi_a32_frame_states,
    _recover_ehabi_thumb_frame_states, _recover_pc_relative_control_consensus_states,
    _reachable_control_consensus_hits, _recover_unexplained_tail_entry, scan_elf,
)
from armport.extract_decode import _decode_reachable
from armport.extract_elf import _load_dependencies
from tests.helpers import write_arm_elf


class _RegisterAccessFailure:
    """Instruction proxy for proving metadata failures remain fail-closed."""

    def __init__(self, instruction):
        self._instruction = instruction

    def __getattr__(self, name):
        return getattr(self._instruction, name)

    def regs_access(self):
        raise RuntimeError("register metadata unavailable")


class ExtractDiscoveryEvidenceTests(unittest.TestCase):
    def test_local_frame_exit_requires_owner_lr_save_without_nested_save(self):
        decoder = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True

        def entry(raw: str, address: int) -> _Entry:
            instruction = next(decoder.disasm(bytes.fromhex(raw), address))
            return _Entry(
                address=address,
                size=instruction.size,
                kind="instruction",
                mode="arm",
                instruction=instruction,
            )

        common = [
            entry("10402de9", 0x1000),  # push {r4, lr}
            entry("010000eb", 0x1004),  # bl 0x1010
        ]
        proved = _prove_local_frame_exit_entries(
            entries=[*common, entry("1080bde8", 0x1010)],
            function_start=0x1000,
            function_end=0x1020,
            relocations={},
            symbol_by_address={},
            known_noreturn_addresses=set(),
            capstone=capstone,
            arm_const=arm_const,
        )
        near_miss = _prove_local_frame_exit_entries(
            entries=[
                *common,
                entry("00402de9", 0x1010),  # push {lr}
                entry("0080bde8", 0x1014),  # pop {pc}
            ],
            function_start=0x1000,
            function_end=0x1020,
            relocations={},
            symbol_by_address={},
            known_noreturn_addresses=set(),
            capstone=capstone,
            arm_const=arm_const,
        )

        self.assertEqual(proved, {0x1010})
        self.assertEqual(near_miss, set())

    def test_noop_entry_veneer_falls_through_exact_adjacent_entry(self):
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "noop-entry.o"
            write_arm_elf(path, thumb=True, text=bytes.fromhex("c0467047"))
            with path.open("rb") as handle:
                proved = _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol("prefix", 1, 0, 2, True, False),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, 4, ".text")],
                    symbol_by_address={2: "next_entry"},
                )
            write_arm_elf(path, thumb=True, text=bytes.fromhex("00207047"))
            with path.open("rb") as handle:
                near_miss = _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol("prefix", 1, 0, 2, True, False),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, 4, ".text")],
                    symbol_by_address={2: "next_entry"},
                )

        self.assertIsNone(proved.error)
        self.assertIn(
            0,
            proved.evidence["control_exit_summary"][
                "other_exit_instruction_offsets"
            ],
        )
        self.assertEqual(
            near_miss.error,
            "reachable control flow falls through the function boundary",
        )

    def test_coalesced_tail_requires_repeated_control_consensus(self):
        raw = bytes.fromhex(
            "1eff2fe1"  # bx lr; terminal primary entry
            "050000eb"  # bl 0x20
            "050000eb"  # bl 0x24
            "1eff2fe1"  # bx lr
        )
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "coalesced.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                elf = types[0](handle)
                symbol = _Symbol(
                    "hidden_group",
                    1,
                    0,
                    len(raw),
                    False,
                    False,
                    identity_source="hidden",
                    boundary_source="next_entry_point",
                    seed_sources=("arm_exidx", "direct_call"),
                )
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=symbol,
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                )
                proved = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={0x20: False, 0x24: False},
                    capstone=cs,
                    arm_const=arm,
                )
                near_miss = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={0x20: False},
                    capstone=cs,
                    arm_const=arm,
                )
                runtime_boundary = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=_Symbol(
                        "hidden_group",
                        1,
                        0,
                        len(raw),
                        False,
                        False,
                        identity_source="hidden",
                        boundary_source="next_entry_point",
                        seed_sources=("arm_exidx", "direct_call"),
                        runtime_layout=(
                            RuntimeLayoutRegion(0, 4, "arm"),
                        ),
                    ),
                    decoded=decoded,
                    known_states={0x20: False},
                    capstone=cs,
                    arm_const=arm,
                )
                runtime_boundary_with_consensus = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=_Symbol(
                        "hidden_group",
                        1,
                        0,
                        len(raw),
                        False,
                        False,
                        identity_source="hidden",
                        boundary_source="next_entry_point",
                        seed_sources=("arm_exidx", "direct_call"),
                        runtime_layout=(
                            RuntimeLayoutRegion(0, 4, "arm"),
                        ),
                    ),
                    decoded=decoded,
                    known_states={0x20: False, 0x24: False},
                    capstone=cs,
                    arm_const=arm,
                )
                unstable_owner = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=_Symbol(
                        "hidden_group",
                        1,
                        0,
                        len(raw),
                        False,
                        False,
                        identity_source="hidden",
                        boundary_source="next_entry_point",
                        seed_sources=(
                            "arm_exidx",
                            "pc_relative_control_target_consensus",
                        ),
                        runtime_layout=(
                            RuntimeLayoutRegion(0, 4, "arm"),
                        ),
                    ),
                    decoded=decoded,
                    known_states={0x20: False},
                    capstone=cs,
                    arm_const=arm,
                )

        self.assertIsNotNone(proved)
        self.assertEqual((proved.address, proved.thumb), (4, False))
        self.assertIsNone(near_miss)
        self.assertIsNotNone(runtime_boundary)
        self.assertEqual(
            runtime_boundary.source,
            "runtime_object_boundary_control_target",
        )
        self.assertIsNotNone(runtime_boundary_with_consensus)
        self.assertEqual(
            runtime_boundary_with_consensus.source,
            "pc_relative_control_target_consensus",
        )
        self.assertIsNone(unstable_owner)

    def test_coalesced_tail_accepts_exact_a32_ehabi_frame(self):
        raw = bytes.fromhex(
            "1eff2fe1"  # bx lr; terminal primary entry
            "10402de9"  # tail: push {r4,lr}
            "0000a0e1"  # nop
            "1080bde8"  # pop {r4,pc}
        )
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "coalesced-frame.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                elf = types[0](handle)
                symbol = _Symbol(
                    "hidden_group", 1, 0, len(raw), False, False,
                    identity_source="hidden",
                    boundary_source="next_entry_point",
                    seed_sources=("arm_exidx", "direct_call"),
                )
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=symbol,
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                )
                proved = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={},
                    capstone=cs,
                    arm_const=arm,
                    compact_unwind_words={(1, 0): 0x80A8B0B0},
                )
                near_miss = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={},
                    capstone=cs,
                    arm_const=arm,
                    compact_unwind_words={(1, 0): 0x80A9B0B0},
                )

        self.assertIsNotNone(proved)
        self.assertEqual((proved.address, proved.thumb), (4, False))
        self.assertEqual(proved.source, "ehabi_a32_frame_correspondence")
        self.assertIsNone(near_miss)

    def test_coalesced_tail_accepts_exact_empty_ehabi_leaf(self):
        raw = bytes.fromhex(
            "1eff2fe1"  # bx lr; terminal primary entry
            "0000a0e3"  # tail: mov r0,#0
            "1eff2fe1"  # bx lr
        )
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "coalesced-leaf.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                elf = types[0](handle)
                symbol = _Symbol(
                    "hidden_group", 1, 0, len(raw), False, False,
                    identity_source="hidden",
                    boundary_source="next_entry_point",
                    seed_sources=("arm_exidx", "direct_call"),
                )
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=symbol,
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                )
                proved = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={},
                    capstone=cs,
                    arm_const=arm,
                    compact_unwind_words={(1, 0): 0x80B0B0B0},
                )
                near_miss = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states={},
                    capstone=cs,
                    arm_const=arm,
                    compact_unwind_words={(1, 0): 0x80A8B0B0},
                )

        self.assertIsNotNone(proved)
        self.assertEqual(proved.source, "ehabi_a32_leaf_correspondence")
        self.assertIsNone(near_miss)

    def test_unreferenced_word_between_exact_literals_is_data(self):
        body = bytes.fromhex(
            "04009fe5"  # ldr r0,[pc,#4] -> offset 12
            "08109fe5"  # ldr r1,[pc,#8] -> offset 20
            "1eff2fe1"  # bx lr
            "0000803f"  # referenced literal
            "cdcccc3e"  # bounded unreferenced constant
            "00000040"  # referenced literal
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "literal-island.o"
            write_arm_elf(path, text=body)
            functions, rejected = scan_elf(path)

        self.assertEqual(rejected, [])
        self.assertIn(
            {
                "offset": 16,
                "size": 4,
                "kind": "data",
                "evidence": "bounded_pc_relative_literal_island",
            },
            functions[0]["extraction_evidence"]["regions"],
        )

    def _deferred(self, functions):
        """Ranges that no control flow or literal proof explains."""
        return [(item["offset"], item["size"])
                for item in functions[0]["extraction_evidence"]["regions"]
                if item["kind"] == "deferred_unreachable"
                or item["evidence"] == "aligned_a32_residual_lookup"]

    def test_one_sided_literal_gap_is_not_claimed_as_data(self):
        body = bytes.fromhex(
            "04009fe5"  # ldr r0,[pc,#4] -> offset 12
            "0010a0e3"  # mov r1,#0; no far literal proof
            "1eff2fe1"
            "0000803f"
            "cdcccc3e"
            "00000040"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "literal-near-miss.o"
            write_arm_elf(path, text=body)
            functions, rejected = scan_elf(path)

        self.assertEqual(rejected, [])
        self.assertEqual(sum(size for _, size in self._deferred(functions)), 8)

    def test_runtime_mapping_layout_conflict_fails_closed(self):
        raw = bytes.fromhex("1eff2fe1010080e21eff2fe1")
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "layout.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                decoded = _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol(
                        "entry",
                        1,
                        0,
                        len(raw),
                        False,
                        False,
                        runtime_layout=(RuntimeLayoutRegion(0, len(raw), "data"),),
                    ),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                )

        self.assertEqual(
            decoded.error,
            "runtime object mapping layout contradicts decoded roles",
        )

    def _selected_literal(self, *, clobber=False, alternate=False):
        body = bytearray.fromhex(
            "10208fe2"  # add r2,pc,#16 -> literals at 24
            "000050e3"  # cmp r0,#0
            "04208212"  # addne r2,r2,#4
            "000a92ed"  # vldr s0,[r2]
            "1eff2fe1"  # bx lr
            "0000a0e1"  # nop alignment
            "0000803f00000040"
        )
        if clobber:
            body[8:12] = bytes.fromhex("0120a0e1")
        if alternate:
            body[4:8] = bytes.fromhex("0000000a")  # beq vldr, bypass definition chain
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "literals.o"
            write_arm_elf(path, text=bytes(body))
            return scan_elf(path)

    def test_conditional_address_selection_proves_both_literals(self):
        functions, rejected = self._selected_literal()
        self.assertEqual([r["reason"] for r in rejected], [])
        self.assertEqual(sum(r["size"] for r in functions[0]["extraction_evidence"]["regions"] if r["kind"] == "data"), 8)

    def test_register_literal_needs_known_address_and_single_entry(self):
        for args in ({"clobber": True}, {"alternate": True}):
            with self.subTest(args=args):
                functions, rejected = self._selected_literal(**args)
                self.assertEqual(rejected, [])
                self.assertTrue(self._deferred(functions))

    def _failed_path(self, reachable):
        raw = bytearray.fromhex("000050e30000000a03f0a0e1030000eb1eff2fe1")
        if not reachable:
            raw[4:8] = bytes.fromhex("0000a0e1")
        raw.extend(bytes(12) + bytes.fromhex("1eff2fe1"))
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "paths.o"
            write_arm_elf(path, text=bytes(raw))
            with path.open("rb") as handle:
                return _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol("entry", 1, 0, 20, False, False),
                    mappings=[], relocations={}, address_relocations={}, address_names={},
                    capstone=cs, arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")], symbol_by_address={},
                )

    def test_failed_path_preserves_discovery_on_independent_branch(self):
        decoded = self._failed_path(True)
        self.assertIn("indirect control", decoded.error)
        self.assertFalse(decoded.evidence["coverage"]["complete"])
        self.assertEqual({t.address for t in decoded.targets}, {32})

    def test_failed_path_never_sweeps_unreachable_continuation(self):
        decoded = self._failed_path(False)
        self.assertIn("indirect control", decoded.error)
        self.assertFalse(decoded.targets)
        self.assertEqual([e.address for e in decoded.entries], [0, 4, 8])

    def test_branch_state_requires_existing_boundary_and_detects_conflict(self):
        candidate = _Symbol("entry", 7, 0x1000, 0, None, False,
                            identity_source="hidden", seed_sources=("arm_exidx",))
        candidates = {(7, 0x1000): candidate}
        target = _DiscoveredTarget(7, 0x1000, True, "direct_branch_state", "existing_entry_state")
        added, issues = _merge_discovered_targets(elf=None, candidates=candidates, targets={target})
        self.assertTrue(added)
        self.assertFalse(issues)
        self.assertTrue(candidate.thumb)
        absent = _DiscoveredTarget(7, 0x2000, True, "direct_branch_state", "existing_entry_state")
        added, issues = _merge_discovered_targets(elf=None, candidates=candidates, targets={absent})
        self.assertFalse(added)
        self.assertFalse(issues)
        self.assertEqual(len(candidates), 1)
        conflict = _DiscoveredTarget(7, 0x1000, False, "direct_branch_state", "existing_entry_state")
        _, issues = _merge_discovered_targets(elf=None, candidates=candidates, targets={conflict})
        self.assertTrue(issues)
        self.assertTrue(candidate.state_conflicts)

    def test_exact_a32_branch_stub_inherits_proven_arm_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "stub.o"
            write_arm_elf(
                path,
                text=bytes.fromhex("000000ea1eff2fe11eff2fe1"),
            )
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                stub = _Symbol(
                    "stub", 1, 0, 4, None, False,
                    identity_source="hidden", seed_sources=("arm_exidx",),
                )
                target = _Symbol("target", 1, 8, 4, False, False)
                candidates = {(1, 0): stub, (1, 8): target}
                recovered = _recover_a32_branch_stub_states(
                    elf=elf,
                    candidates=candidates,
                    ranged=[stub, target],
                )
        self.assertEqual(recovered, 1)
        self.assertFalse(stub.thumb)
        self.assertIn("a32_state_preserving_branch_stub", stub.seed_sources)

    def test_branch_stub_rule_rejects_nontransparent_near_misses(self):
        cases = (
            ("000000eb", 4, False, ("arm_exidx",)),
            ("000000ea", 4, True, ("arm_exidx",)),
            ("000000ea", 4, False, ("symbol",)),
            ("feffffea", 4, False, ("arm_exidx",)),
        )
        for instruction, size, target_thumb, seeds in cases:
            with self.subTest(
                instruction=instruction,
                size=size,
                target_thumb=target_thumb,
                seeds=seeds,
            ):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "near-miss.o"
                    write_arm_elf(
                        path,
                        text=bytes.fromhex(instruction + "1eff2fe11eff2fe1"),
                    )
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        stub = _Symbol(
                            "stub", 1, 0, size, None, False,
                            identity_source="hidden", seed_sources=seeds,
                        )
                        target = _Symbol(
                            "target", 1, 8, 4, target_thumb, False
                        )
                        recovered = _recover_a32_branch_stub_states(
                            elf=elf,
                            candidates={(1, 0): stub, (1, 8): target},
                            ranged=[stub, target],
                        )
                self.assertEqual(recovered, 0)
                self.assertIsNone(stub.thumb)

    def test_exact_runtime_boundary_branch_stub_inherits_arm_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "runtime-stub.o"
            write_arm_elf(
                path,
                text=bytes.fromhex("000000ea1eff2fe11eff2fe1"),
            )
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                stub = _Symbol(
                    "stub", 1, 0, 4, False, False,
                    identity_source="hidden",
                    seed_sources=("runtime_object_boundary_control_target",),
                )
                target = _Symbol("target", 1, 8, 4, False, False)
                recovered = _recover_a32_branch_stub_states(
                    elf=elf,
                    candidates={(1, 0): stub, (1, 8): target},
                    ranged=[stub, target],
                )
        self.assertEqual(recovered, 1)
        self.assertFalse(stub.thumb)
        self.assertIn("a32_state_preserving_branch_stub", stub.seed_sources)

    def test_runtime_boundary_branch_stub_requires_exact_one_word(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "runtime-stub-near-miss.o"
            write_arm_elf(
                path,
                text=bytes.fromhex("000000ea0000a0e11eff2fe1"),
            )
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                stub = _Symbol(
                    "stub", 1, 0, 8, None, False,
                    identity_source="hidden",
                    seed_sources=("runtime_object_boundary_control_target",),
                )
                target = _Symbol("target", 1, 8, 4, False, False)
                recovered = _recover_a32_branch_stub_states(
                    elf=elf,
                    candidates={(1, 0): stub, (1, 8): target},
                    ranged=[stub, target],
                )
        self.assertEqual(recovered, 0)
        self.assertIsNone(stub.thumb)

    def test_pc_relative_call_consensus_recovers_both_isa_states(self):
        cases = (
            (bytes.fromhex("060000eb060000eb"), False),
            (bytes.fromhex("00f00ef800f00ef8"), True),
        )
        for body, thumb in cases:
            with self.subTest(thumb=thumb):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "calls.o"
                    write_arm_elf(path, text=body + bytes(32))
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, 8, None, False,
                            identity_source="hidden", seed_sources=("arm_exidx",),
                        )
                        first = _Symbol("first", 1, 32, 4, thumb, False)
                        second = _Symbol("second", 1, 36, 4, thumb, False)
                        candidates = {
                            (1, 0): entry,
                            (1, 32): first,
                            (1, 36): second,
                        }
                        recovered = _recover_pc_relative_control_consensus_states(
                            elf=elf,
                            candidates=candidates,
                            ranged=[entry, first, second],
                            mappings={},
                            executable_sections=[(1, 0, 40, ".text")],
                            known_control_names={},
                        )
                self.assertEqual(recovered, 1)
                self.assertEqual(entry.thumb, thumb)

    def test_single_pc_relative_call_is_not_state_consensus(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "one-call.o"
            write_arm_elf(
                path,
                text=bytes.fromhex("060000eb0000a0e1") + bytes(28),
            )
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                entry = _Symbol(
                    "entry", 1, 0, 8, None, False,
                    identity_source="hidden", seed_sources=("arm_exidx",),
                )
                target = _Symbol("target", 1, 32, 4, False, False)
                recovered = _recover_pc_relative_control_consensus_states(
                    elf=elf,
                    candidates={(1, 0): entry, (1, 32): target},
                    ranged=[entry, target],
                    mappings={},
                    executable_sections=[(1, 0, 36, ".text")],
                    known_control_names={},
                )
        self.assertEqual(recovered, 0)
        self.assertIsNone(entry.thumb)

    def test_control_consensus_ignores_unreachable_branch_patterns(self):
        # Both hypothetical ISAs exit before two valid raw call equations.
        # Relocating the body must not change the reachability rule.
        for address in (0, 0x2000, 0x124000):
            for thumb, raw in (
                (False, "1eff2fe1060000eb060000eb"),
                (True, "704700bf00f00ef800f00ef8"),
            ):
                with self.subTest(address=address, thumb=thumb):
                    known = {address + 36: thumb, address + 40: thumb}
                    self.assertEqual(_reachable_control_consensus_hits(
                        bytes.fromhex(raw), address, thumb, known), set())

    def test_control_consensus_ignores_overlapping_thumb_call_halfwords(self):
        # Start of a valid A32 frame. As Thumb it branches away after the
        # first three instructions. Later A32 LDR PC words resemble T32 BLX.
        # Their targets being known ARM entries must not supply Thumb state.
        body = bytes.fromhex("70402de9011181e003f094e703f094e7")
        from armport.extract_instructions import _thumb_immediate_control_target
        for address in (0x1000, 0x90000):
            known = {
                target[0]: target[1]
                for offset in (8, 12)
                if (target := _thumb_immediate_control_target(
                    body[offset:offset + 4], address + offset)) is not None
            }
            self.assertEqual(len(known), 2)
            self.assertEqual(_reachable_control_consensus_hits(
                body, address, True, known), set())

            # Independent execution reaches the early Thumb branch and exits
            # the body before either apparent BLX, for both load addresses.
            from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
            from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP
            emulator = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            emulator.mem_map(address, 0x1000)
            emulator.mem_write(address, body)
            emulator.mem_map(0x200000, 0x1000)
            emulator.reg_write(UC_ARM_REG_SP, 0x201000)
            emulator.emu_start(address | 1, address + len(body), count=3)
            self.assertEqual(emulator.reg_read(UC_ARM_REG_PC), address + 0x10c)

    def test_control_consensus_follows_local_branches_and_instruction_widths(self):
        # B skips a noninstruction island; two reachable calls still count.
        body = bytes.fromhex("000000eaffffffff060000eb060000eb")
        self.assertEqual(_reachable_control_consensus_hits(
            body, 0, False, {40: False, 44: False}), {8, 12})
        # A Thumb call pattern starting inside another T32 instruction is
        # not an instruction boundary, even on an otherwise linear path.
        body = bytes.fromhex("40f200f00ef800bf")
        from armport.extract_instructions import _thumb_immediate_control_target
        target = _thumb_immediate_control_target(body[2:6], 2)
        self.assertIsNotNone(target)
        self.assertEqual(_reachable_control_consensus_hits(
            body, 0, True, {target[0]: target[1]}), set())

    def test_control_consensus_rejects_unsupported_it_flow(self):
        body = bytes.fromhex("08bf00f00ef800f00ef8")
        self.assertIsNone(_reachable_control_consensus_hits(
            body, 0, True, {34: True, 38: True}))

    def test_control_consensus_does_not_assume_exception_returns(self):
        for trap in ("000000ef", "f000f0e7"):  # SVC, UDF
            with self.subTest(trap=trap):
                body = bytes.fromhex(trap + "060000eb060000eb")
                self.assertIsNone(_reachable_control_consensus_hits(
                    body, 0, False, {36: False, 40: False}))

    def test_control_consensus_does_not_assume_indirect_jump_destinations(self):
        body = bytes.fromhex("10ff2fe1060000eb060000eb")  # BX R0
        self.assertIsNone(_reachable_control_consensus_hits(
            body, 0, False, {36: False, 40: False}))

    def test_control_consensus_does_not_choose_other_isa_when_flow_is_unknown(self):
        # Thumb IT flow is unsupported. The same words contain two raw ARM
        # calls with independently known targets. Unknown Thumb flow must
        # block ARM selection, rather than pretending Thumb had no hits.
        body = bytes.fromhex("08bfa0e3060000eb060000eb1eff2fe100f00ef8")
        known = {36: False, 40: False, 48: True}
        self.assertEqual(_reachable_control_consensus_hits(body, 0, False, known), {4, 8})
        self.assertIsNone(_reachable_control_consensus_hits(body, 0, True, known))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ambiguous.o"
            write_arm_elf(path, text=body + bytes(32))
            with path.open('rb') as handle:
                entry = _Symbol("entry", 1, 0, len(body), None, False,
                                identity_source="hidden", seed_sources=("arm_exidx",))
                targets = [_Symbol(str(address), 1, address, 4, thumb, False)
                           for address, thumb in known.items()]
                self.assertEqual(_recover_pc_relative_control_consensus_states(
                    elf=_load_dependencies()[2][0](handle),
                    candidates={(1, s.address): s for s in [entry, *targets]},
                    ranged=[entry], mappings={},
                    executable_sections=[(1, 0, 52, ".text")],
                    known_control_names={}), 0)
                self.assertIsNone(entry.thumb)

    def test_control_consensus_follows_conditional_branch_paths(self):
        body = bytes.fromhex("0000001a060000eb060000eb1eff2fe1")
        self.assertEqual(_reachable_control_consensus_hits(
            body, 0, False, {36: False, 40: False}), {4, 8})

    def test_ehabi_frame_correspondence_recovers_thumb_register_masks(self):
        cases = (
            ("f8b500bff8bd00bf", 0x80B108AB),
            ("10b500bf10bd00bf", 0x80A8B0B0),
            ("70b500bf70bd00bf", 0x80AAB0B0),
        )
        for raw, unwind_word in cases:
            with self.subTest(unwind_word=hex(unwind_word)):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "thumb-frame.o"
                    write_arm_elf(path, text=bytes.fromhex(raw))
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, 8, None, False,
                            identity_source="hidden",
                            seed_sources=("arm_exidx",),
                            unwind={"kind": "compact"},
                        )
                        recovered = _recover_ehabi_thumb_frame_states(
                            elf=elf,
                            candidates={(1, 0): entry},
                            ranged=[entry],
                            compact_unwind_words={(1, 0): unwind_word},
                        )
                self.assertEqual(recovered, 1)
                self.assertTrue(entry.thumb)
                self.assertIn(
                    "ehabi_thumb_frame_correspondence", entry.seed_sources
                )

    def test_ehabi_frame_correspondence_rejects_near_misses(self):
        cases = (
            ("10b500bf10bd00bf", 0x80A9B0B0, ("arm_exidx",)),
            ("10b500bf00bf00bf", 0x80A8B0B0, ("arm_exidx",)),
            ("10b500bf10bd00bf", 0x80A8B0B0, ("symbol",)),
        )
        for raw, unwind_word, seeds in cases:
            with self.subTest(raw=raw, seeds=seeds):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "thumb-frame-near-miss.o"
                    write_arm_elf(path, text=bytes.fromhex(raw))
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, 8, None, False,
                            identity_source="hidden", seed_sources=seeds,
                            unwind={"kind": "compact"},
                        )
                        recovered = _recover_ehabi_thumb_frame_states(
                            elf=elf,
                            candidates={(1, 0): entry},
                            ranged=[entry],
                            compact_unwind_words={(1, 0): unwind_word},
                        )
                self.assertEqual(recovered, 0)
                self.assertIsNone(entry.thumb)

    def test_ehabi_frame_correspondence_recovers_a32_runtime_tail(self):
        cases = (
            ("10402de90000a0e11080bde8", 0x80A8B0B0),
            ("04402de50000a0e11000bde81eff2fe1", 0x80A0B0B0),
        )
        for raw, unwind_word in cases:
            with self.subTest(unwind_word=hex(unwind_word)):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "a32-frame.o"
                    write_arm_elf(path, text=bytes.fromhex(raw))
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, len(bytes.fromhex(raw)), False, False,
                            identity_source="hidden",
                            seed_sources=(
                                "runtime_object_boundary_control_target",
                            ),
                        )
                        recovered = _recover_ehabi_a32_frame_states(
                            elf=elf,
                            candidates={(1, 0): entry},
                            ranged=[entry],
                            compact_unwind_words={(1, 0): unwind_word},
                        )
                self.assertEqual(recovered, 1)
                self.assertFalse(entry.thumb)
                self.assertIn(
                    "ehabi_a32_frame_correspondence", entry.seed_sources
                )

    def test_ehabi_a32_frame_correspondence_rejects_near_misses(self):
        cases = (
            ("10402de90000a0e11080bde8", 0x80A9B0B0),
            ("10402de90000a0e11080bde8", 0x80B0B0B0),
            ("04402de50000a0e11080bde80000a0e1", 0x80A0B0B0),
        )
        for raw, unwind_word in cases:
            with self.subTest(unwind_word=hex(unwind_word)):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "a32-frame-near-miss.o"
                    write_arm_elf(path, text=bytes.fromhex(raw))
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, len(bytes.fromhex(raw)), None, False,
                            identity_source="hidden",
                            seed_sources=(
                                "runtime_object_boundary_control_target",
                            ),
                        )
                        recovered = _recover_ehabi_a32_frame_states(
                            elf=elf,
                            candidates={(1, 0): entry},
                            ranged=[entry],
                            compact_unwind_words={(1, 0): unwind_word},
                        )
                self.assertEqual(recovered, 0)
                self.assertIsNone(entry.thumb)

    def test_ehabi_a32_leaf_frame_allows_proven_arm_tail(self):
        raw = bytes.fromhex(
            "04402de5"  # str r4,[sp,#-4]!
            "0000a0e1"  # nop
            "04409de4"  # ldr r4,[sp],#4
            "010000ea"  # b known ARM entry at offset 24
            "0000a0e1"
            "0000a0e1"
            "1eff2fe1"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "a32-leaf-tail.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                entry = _Symbol(
                    "entry", 1, 0, 16, False, False,
                    identity_source="hidden",
                    seed_sources=("runtime_object_boundary_control_target",),
                )
                target = _Symbol("target", 1, 24, 4, False, False)
                recovered = _recover_ehabi_a32_frame_states(
                    elf=elf,
                    candidates={(1, 0): entry, (1, 24): target},
                    ranged=[entry, target],
                    compact_unwind_words={(1, 0): 0x80A0B0B0},
                )
        self.assertEqual(recovered, 1)
        self.assertFalse(entry.thumb)
        self.assertIn("ehabi_a32_frame_correspondence", entry.seed_sources)

    def test_a32_literal_tail_uses_control_and_data_equations(self):
        body = bytes.fromhex(
            "08209fe5"  # ldr r2,[pc,#8] -> literal at 16
            "0010a0e3"  # unrelated mov r1,#0
            "02208fe0"  # add r2,pc,r2 -> allocated 0x1000
            "030000ea"  # b known ARM entry at 32
            "f00f0000"  # PC-relative data displacement
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "literal-tail.o"
            write_arm_elf(path, text=body+bytes(12)+bytes.fromhex("1eff2fe1"))
            with path.open("rb") as handle:
                elf = _load_dependencies()[2][0](handle)
                entry = _Symbol(
                    "entry", 1, 0, 20, None, False,
                    identity_source="hidden", seed_sources=("arm_exidx",),
                )
                target = _Symbol("target", 1, 32, 4, False, False)
                recovered = _recover_a32_pc_relative_literal_tail_states(
                    elf=elf,
                    candidates={(1, 0): entry, (1, 32): target},
                    ranged=[entry, target], mappings={},
                    executable_sections=[(1, 0, 36, ".text")],
                    known_control_names={},
                    allocated_data_ranges=[(0x1000, 0x1100)],
                )
        self.assertEqual(recovered, 1)
        self.assertFalse(entry.thumb)
        self.assertIn("a32_pc_relative_literal_tail_stub", entry.seed_sources)

    def test_a32_literal_tail_rejects_incomplete_equations(self):
        base = bytearray.fromhex(
            "08209fe50010a0e302208fe0030000eaf00f0000"
        )
        cases = (
            (base, False, (0x2000, 0x2100), ("arm_exidx",)),
            (base, True, (0x1000, 0x1100), ("arm_exidx",)),
            (base, False, (0x1000, 0x1100), ("symbol",)),
        )
        for body, target_thumb, data_range, seeds in cases:
            with self.subTest(
                target_thumb=target_thumb, data_range=data_range, seeds=seeds
            ):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "literal-tail-near-miss.o"
                    write_arm_elf(
                        path,
                        text=bytes(body)+bytes(12)+bytes.fromhex("1eff2fe1"),
                    )
                    with path.open("rb") as handle:
                        elf = _load_dependencies()[2][0](handle)
                        entry = _Symbol(
                            "entry", 1, 0, 20, None, False,
                            identity_source="hidden", seed_sources=seeds,
                        )
                        target = _Symbol(
                            "target", 1, 32, 4, target_thumb, False
                        )
                        recovered = _recover_a32_pc_relative_literal_tail_states(
                            elf=elf,
                            candidates={(1, 0): entry, (1, 32): target},
                            ranged=[entry, target], mappings={},
                            executable_sections=[(1, 0, 36, ".text")],
                            known_control_names={},
                            allocated_data_ranges=[data_range],
                        )
                self.assertEqual(recovered, 0)
                self.assertIsNone(entry.thumb)

    def _relative_switch(self, *, clobber=False, alternate=False, register_bound=False, flags=False, guard_entry=False, taken_guard=False, guard_bypass=False):
        body = bytearray.fromhex(
            "010050e3"  # cmp r0, #1
            "0400008a"  # bhi default at 28
            "0030a0e1"  # mov r3, r0
            "0301a0e1"  # lsl r0, r3, #2
            "08208fe2"  # add r2, pc, #8 -> table at 32
            "020090e7"  # ldr r0, [r0, r2]
            "02f080e0"  # add pc, r0, r2
            "1eff2fe1"  # default: bx lr
            "08000000"  # case 0 offset -> 40
            "0c000000"  # case 1 offset -> 44
            "1eff2fe1"  # case 0: bx lr
            "1eff2fe1"  # case 1: bx lr
        )
        if clobber:
            body[8:12] = bytes.fromhex("0130a0e1")  # unrelated r1 index
        if alternate:
            body[4:8] = bytes.fromhex("0200008a")  # unbounded entry at load
        if register_bound:
            body[:4] = bytes.fromhex("040050e1")  # cmp r0, r4
            body[:0] = bytes.fromhex("014000e3040040e2")  # movw r4,#1; sub r0,#4
        if flags:
            body[4:4] = bytes.fromhex("000051e3")  # cmp r1,#0 kills bound on r0
        if guard_entry:
            body[28:32] = bytes.fromhex("f7ffffea")  # default loops through cmp
            body[:0] = bytes.fromhex("0140a0e3")  # unrelated preamble before cmp
        if taken_guard:
            body = bytearray.fromhex(
                "010050e3"  # cmp r0, #1
                "0000009a"  # bls dispatch at offset 12
                "070000ea"  # b default at offset 44
                "0030a0e1"  # mov r3, r0
                "0301a0e1"  # lsl r0, r3, #2
                "04208fe2"  # add r2, pc, #4 -> table at 32
                "020090e7"  # ldr r0, [r0, r2]
                "02f080e0"  # add pc, r0, r2
                "08000000"  # case 0 offset -> 36
                "0c000000"  # case 1 offset -> 40
                "1eff2fe1"  # case 0: bx lr
                "1eff2fe1"  # case 1/default: bx lr
            )
            if guard_bypass:
                body[:0] = bytes.fromhex(
                    "020000ea"  # independent entry directly into dispatch
                )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "switch.o"
            write_arm_elf(path, text=bytes(body))
            return scan_elf(path)

    def test_relative_switch_tracks_copied_scaled_index(self):
        functions, rejected = self._relative_switch()
        self.assertEqual(rejected, [])
        table = functions[0]["extraction_evidence"]["jump_tables"][0]
        self.assertEqual(table["target_offsets"], [40, 44])
        self.assertEqual(table["table_size"], 8)
        self.assertTrue(functions[0]["has_switch"])
        self.assertFalse(functions[0]["has_indirect_control_flow"])

    def test_relative_switch_rejects_unbounded_replacement_index(self):
        functions, rejected = self._relative_switch(clobber=True)
        self.assertFalse(functions)
        self.assertIn("indirect control", rejected[0]["reason"])

    def test_relative_switch_tracks_register_bound_after_wrapping_subtract(self):
        functions, rejected = self._relative_switch(register_bound=True)
        self.assertEqual([r["reason"] for r in rejected], [])
        self.assertEqual(functions[0]["extraction_evidence"]["jump_tables"][0]["target_offsets"], [48, 52])

    def test_relative_switch_rejects_overwritten_comparison_flags(self):
        functions, rejected = self._relative_switch(flags=True)
        self.assertFalse(functions)
        self.assertIn("indirect control", rejected[0]["reason"])

    def test_relative_switch_allows_entry_that_reestablishes_guard(self):
        functions, rejected = self._relative_switch(guard_entry=True)
        self.assertEqual([r["reason"] for r in rejected], [])
        self.assertEqual(functions[0]["extraction_evidence"]["jump_tables"][0]["target_offsets"], [44, 48])

    def test_relative_switch_follows_bounded_taken_guard_edge(self):
        functions, rejected = self._relative_switch(taken_guard=True)
        self.assertEqual(rejected, [])
        table = functions[0]["extraction_evidence"]["jump_tables"][0]
        self.assertEqual(table["entry_count"], 2)
        self.assertEqual(table["guard_branch_offset"], 4)
        self.assertEqual(table["guard_target_offset"], 12)

    def test_relative_switch_rejects_competing_guard_bypass(self):
        functions, rejected = self._relative_switch(
            taken_guard=True, guard_bypass=True
        )
        self.assertFalse(functions)
        self.assertTrue(rejected)

    def test_relative_switch_rejects_alternate_entry_bypassing_bound(self):
        functions, rejected = self._relative_switch(alternate=True)
        self.assertFalse(functions)
        self.assertTrue(rejected)

    def _thumb_relative_switch(
        self,
        *,
        bypass=False,
        invalid_target=False,
        unknown_register_access=False,
    ):
        start = 0x1000
        if unknown_register_access:
            body = bytes.fromhex(
                "0128"  # cmp r0,#1
                "07d8"  # bhi default
                "00bf"  # benign nop with unavailable metadata
                "064b"  # ldr r3,[pc,#24] -> literal at 0x1020
                "8000"  # lsls r0,r0,#2
                "7b44"  # add r3,pc
                "c258"  # ldr r2,[r0,r3]
                "d318"  # adds r3,r2,r3
                "9f46"  # mov pc,r3
                "7047"  # case 0
                "7047"  # case 1
            )
            decode_size = 18
            base_pc = 0x100E
            case_targets = (0x1012, 0x1014)
        else:
            body = bytes.fromhex(
                "0128"  # cmp r0,#1
                "07d8"  # bhi default
                "064b"  # ldr r3,[pc,#24] -> literal at 0x1020
                "8000"  # lsls r0,r0,#2
                "7b44"  # add r3,pc
                "c258"  # ldr r2,[r0,r3]
                "d318"  # adds r3,r2,r3
                "9f46"  # mov pc,r3
                "7047"  # case 0
                "7047"  # case 1
            )
            decode_size = 16
            base_pc = 0x100C
            case_targets = (0x1010, 0x1012)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        decoded = list(decoder.disasm(body[:decode_size], start))
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="thumb",
                instruction=item,
            )
            for item in decoded
        ]
        if unknown_register_access:
            nop = next(item for item in entries if item.address == 0x1004)
            nop.instruction = _RegisterAccessFailure(nop.instruction)
        table_address = 0x2000
        memory = {
            0x1020: table_address - base_pc,
            table_address: (
                (
                    0x3000
                    if invalid_target
                    else case_targets[0]
                ) - table_address
            ) & 0xFFFFFFFF,
            table_address + 4: (
                case_targets[1] - table_address
            ) & 0xFFFFFFFF,
        }
        return thumb_relative_switch(
            entries,
            body,
            start,
            start + len(body),
            capstone,
            arm_const,
            memory.get,
            {start, *({0x1006} if bypass else set())},
        )

    def test_thumb_relative_switch_reads_external_table_from_exact_cfg_base(self):
        table = self._thumb_relative_switch()
        self.assertIsNotNone(table)
        self.assertEqual(table["kind"], "thumb_relative_offset_table")
        self.assertEqual(table["table_address"], 0x2000)
        self.assertEqual(table["target_offsets"], [16, 18])

    def test_thumb_relative_switch_rejects_bypass_and_external_target(self):
        self.assertIsNone(self._thumb_relative_switch(bypass=True))
        self.assertIsNone(self._thumb_relative_switch(invalid_target=True))

    def test_thumb_relative_switch_rejects_unknown_register_effects(self):
        self.assertIsNone(
            self._thumb_relative_switch(unknown_register_access=True)
        )

    def _spilled_base_switch(self, middle, roots=()):
        start = 0x1000
        body = bytes.fromhex(
            "84b0"      # sub sp,#16
            "074c"      # ldr r4,[pc,#28] -> literal at 0x1020
            "7c44"      # add r4,pc
            "0294"      # str r4,[sp,#8]
            + middle +  # one instruction
            "0128"      # cmp r0,#1
            "06d8"      # bhi default
            "029c"      # ldr r4,[sp,#8]
            "8000"      # lsls r0,r0,#2
            "0359"      # ldr r3,[r0,r4]
            "1b19"      # adds r3,r3,r4
            "9f46"      # mov pc,r3
        )
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        entries = [_Entry(address=item.address, size=item.size, kind="instruction", mode="thumb", instruction=item)
                   for item in decoder.disasm(body, start)]
        self.assertEqual(len(entries), 12)
        memory = {0x1020: 0x2000 - 0x1008, 0x2000: 0x1018 - 0x2000 & 0xFFFFFFFF, 0x2004: 0x101A - 0x2000 & 0xFFFFFFFF}
        return thumb_relative_switch(entries, body + bytes(12), start, start + 0x24, capstone, arm_const, memory.get,
                                     {start, *roots})

    def test_thumb_relative_switch_reads_its_base_back_from_the_stack(self):
        table = self._spilled_base_switch("00bf")  # nop
        self.assertEqual((table["table_address"], table["target_offsets"], table["base_stack_slots"]),
                         (0x2000, [24, 26], [8]))
        self.assertIsNone(self._spilled_base_switch("0291"))  # str r1,[sp,#8]
        self.assertIsNone(self._spilled_base_switch("01b0"))  # add sp,#4
        self.assertIsNone(self._spilled_base_switch("00bf", roots={0x1008}))  # An entry after the store.

    def test_thumb_relative_switch_records_equivalent_loop_guard(self):
        start = 0x1000
        body = bytes.fromhex(
            "0128"      # cmp r0,#1
            "07d8"      # bhi default
            "064b"      # ldr r3,[pc,#24]
            "8000"      # lsls r0,r0,#2
            "7b44"      # add r3,pc
            "c258"      # ldr r2,[r0,r3]
            "d318"      # adds r3,r2,r3
            "9f46"      # mov pc,r3
            "7047"      # case 0
            "7047"      # case 1
            "0128"      # cmp r0,#1, re-established loop guard
            "f5d9"      # bls the exact protected chain start
        )
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        decoded = list(decoder.disasm(body, start))
        dispatch = next(
            item for item in decoded
            if item.mnemonic == "mov" and "pc" in item.op_str
        )
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="thumb",
                instruction=item,
            )
            for item in decoded
            if item.address != dispatch.address
        ] + [
            _Entry(
                address=dispatch.address,
                size=dispatch.size,
                kind="instruction",
                mode="thumb",
                instruction=dispatch,
            )
        ]
        table_address = 0x2000
        memory = {
            0x1020: table_address - 0x100C,
            table_address: (0x1010 - table_address) & 0xFFFFFFFF,
            table_address + 4: (0x1012 - table_address) & 0xFFFFFFFF,
        }
        table = thumb_relative_switch(
            entries, body, start, start + len(body), capstone, arm_const,
            memory.get, {start},
        )
        self.assertIsNotNone(table)
        self.assertEqual(
            table["equivalent_guard_edges"],
            [{
                "guard_branch_offset": 22,
                "guard_target_offset": 4,
                "proof": "same_index_bound_and_dispatch_identity_v1",
            }],
        )
        self.assertTrue(
            _thumb_equivalent_guard_reentry(
                entries=entries,
                target=0x1004,
                dispatch=dispatch.address,
                table=table,
                capstone=capstone,
                arm_const=arm_const,
            )
        )
        bypass = next(decoder.disasm(bytes.fromhex("f4e7"), 0x1018))
        self.assertFalse(
            _thumb_equivalent_guard_reentry(
                entries=entries + [_Entry(
                    address=bypass.address,
                    size=bypass.size,
                    kind="instruction",
                    mode="thumb",
                    instruction=bypass,
                )],
                target=0x1004,
                dispatch=dispatch.address,
                table=table,
                capstone=capstone,
                arm_const=arm_const,
            )
        )

    def test_thumb_relative_switch_rejects_non_equivalent_loop_guard(self):
        start = 0x1000
        body = bytearray.fromhex(
            "0128 07d8 064b 8000 7b44 c258 d318 9f46"
            "7047 7047 0028 f5d9"
        )
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        decoded = list(decoder.disasm(bytes(body), start))
        dispatch = next(
            item for item in decoded
            if item.mnemonic == "mov" and "pc" in item.op_str
        )
        entries = [
            _Entry(item.address, item.size, "instruction", "thumb", item)
            for item in decoded if item.address != dispatch.address
        ] + [_Entry(
            dispatch.address, dispatch.size, "instruction", "thumb", dispatch
        )]
        table_address = 0x2000
        memory = {
            0x1020: table_address - 0x100C,
            table_address: (0x1010 - table_address) & 0xFFFFFFFF,
            table_address + 4: (0x1012 - table_address) & 0xFFFFFFFF,
        }
        table = thumb_relative_switch(
            entries, bytes(body), start, start + len(body), capstone, arm_const,
            memory.get, {start},
        )
        self.assertIsNone(table)

    def test_noreturn_contract_is_exact_and_fail_closed(self):
        self.assertTrue(known_noreturn_call("__cxa_rethrow@@CXXABI_1.3"))
        self.assertTrue(known_noreturn_call("_ZSt9terminatev"))
        self.assertTrue(known_noreturn_call("_Unwind_Resume"))
        self.assertFalse(known_noreturn_call("__cxa_rethrow_helper"))

    def test_structural_noreturn_target_stops_caller_fallthrough(self):
        raw = bytes.fromhex(
            "3e0000eb"  # bl 0x100
            "1eff2fe1"  # unreachable continuation
        )
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "structural-noreturn.o"
            write_arm_elf(path, text=raw)
            with path.open("rb") as handle:
                proved = _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol("entry", 1, 0, len(raw), False, False),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                    known_noreturn_addresses={0x100},
                )
            with path.open("rb") as handle:
                near_miss = _decode_reachable(
                    elf=types[0](handle),
                    symbol=_Symbol("entry", 1, 0, len(raw), False, False),
                    mappings=[],
                    relocations={},
                    address_relocations={},
                    address_names={},
                    capstone=cs,
                    arm_const=arm,
                    executable_sections=[(1, 0, len(raw), ".text")],
                    symbol_by_address={},
                )

        self.assertIsNone(proved.error)
        self.assertTrue(
            proved.evidence["control_exit_summary"]["proved_noreturn"]
        )
        self.assertFalse(
            near_miss.evidence["control_exit_summary"]["proved_noreturn"]
        )
        self.assertEqual(
            near_miss.evidence["control_exit_summary"][
                "return_instruction_offsets"
            ],
            [4],
        )

    def test_local_noreturn_call_target_propagates_to_entry(self):
        start = 0x1000
        raw = bytes.fromhex(
            "020000eb"  # bl 0x1010
            "1eff2fe1"  # caller return when the local call can return
            "0000a0e1"
            "0000a0e1"
            "3a0000eb"  # bl 0x1100
            "1eff2fe1"  # unreachable when 0x1100 is noreturn
        )
        decoder = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="arm",
                instruction=item,
            )
            for item in decoder.disasm(raw, start)
        ]
        kwargs = {
            "entries": entries,
            "function_start": start,
            "function_end": start + len(raw),
            "relocations": {},
            "symbol_by_address": {},
            "capstone": capstone,
            "arm_const": arm_const,
        }
        self.assertEqual(
            _prove_local_noreturn_entries(
                **kwargs, known_noreturn_addresses={0x1100}
            ),
            {0x1000, 0x1010},
        )
        self.assertEqual(
            _prove_local_noreturn_entries(
                **kwargs, known_noreturn_addresses=set()
            ),
            set(),
        )

    def test_alternate_literal_definition_claims_effective_address(self):
        start = 0x1000
        body = bytes.fromhex(
            "08208fe2"  # add r2,pc,#8 -> r2 = 0x1010
            "ffffffea"  # b 0x1008
            "0000a0e1"  # nop alternate target
            "040092e5"  # ldr r0,[r2,#4] -> read 0x1014
        ) + bytes(8)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="arm",
                instruction=item,
            )
            for item in decoder.disasm(body[:16], start)
        ]
        roles = [None] * len(body)
        kwargs = {
            "entries": entries,
            "target": 0x1008,
            "consumer": 0x100C,
            "read_size": 4,
            "roles": roles,
            "function_start": start,
            "body_size": len(body),
            "capstone": capstone,
            "arm_const": arm_const,
        }
        self.assertEqual(
            _pc_literal_entry_has_exact_definition(**kwargs),
            {0x1014},
        )
        roles[20:24] = ["code"] * 4
        self.assertIsNone(
            _pc_literal_entry_has_exact_definition(**kwargs)
        )

    def test_alternate_literal_definition_preserves_conditional_adjustments(self):
        start = 0x1000
        instructions = bytes.fromhex(
            "18208fe2"  # add r2,pc,#24 -> r2 = 0x1020
            "04208202"  # addeq r2,r2,#4
            "000000ea"  # b 0x1010
            "0000a0e1"  # unreachable nop
            "04208202"  # alternate suffix: addeq r2,r2,#4
            "000092e5"  # ldr r0,[r2]
        )
        body = instructions + bytes(24)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="arm",
                instruction=item,
            )
            for item in decoder.disasm(instructions, start)
        ]
        kwargs = {
            "entries": entries,
            "target": 0x1010,
            "consumer": 0x1014,
            "read_size": 4,
            "roles": [None] * len(body),
            "function_start": start,
            "body_size": len(body),
            "capstone": capstone,
            "arm_const": arm_const,
        }
        self.assertEqual(
            _pc_literal_entry_has_exact_definition(**kwargs),
            {0x1020, 0x1024, 0x1028},
        )

        # A conditional write from another register does not preserve the
        # finite address set and must stay unsupported.
        unsafe = bytearray(instructions)
        unsafe[16:20] = bytes.fromhex("04208302")
        unsafe_entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="arm",
                instruction=item,
            )
            for item in decoder.disasm(bytes(unsafe), start)
        ]
        self.assertIsNone(
            _pc_literal_entry_has_exact_definition(
                **{**kwargs, "entries": unsafe_entries}
            )
        )

    def _pointer_target(
        self,
        raw_target: int,
        *,
        intervening: bytes = b"",
        unknown_register_access: bool = False,
    ):
        start = 0x1000
        body = bytearray(24)
        instructions = bytes.fromhex("044b") + intervening + bytes.fromhex("7b44")
        body[: len(instructions)] = instructions
        consumer_address = start + len(instructions) - 2
        body[20:24] = ((raw_target - consumer_address - 4) & 0xFFFFFFFF).to_bytes(
            4, "little"
        )
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        decoded = list(decoder.disasm(bytes(body[: len(instructions)]), start))
        entries = [
            _Entry(
                address=item.address,
                size=item.size,
                kind="instruction",
                mode="thumb",
                instruction=item,
            )
            for item in decoded
        ]
        if unknown_register_access:
            entries[-2].instruction = _RegisterAccessFailure(
                entries[-2].instruction
            )
        return _pc_relative_thumb_code_pointer_target(
            entries=entries,
            body=bytes(body),
            function_start=start,
            function_end=start + len(body),
            executable_sections=[(7, 0x2000, 0x3000, ".text")],
            control_targets=set(),
            capstone=capstone,
            arm_const=arm_const,
        )

    def test_recovers_adjacent_pc_relative_thumb_function_pointer(self) -> None:
        target = self._pointer_target(0x2001)

        self.assertIsNotNone(target)
        self.assertEqual((target.address, target.thumb), (0x2000, True))
        self.assertEqual(target.source, "pc_relative_thumb_code_pointer")

    def test_recovers_unclobbered_pc_relative_thumb_function_pointer(self) -> None:
        target = self._pointer_target(0x2001, intervening=bytes.fromhex("0120"))

        self.assertIsNotNone(target)
        self.assertEqual((target.address, target.thumb), (0x2000, True))

    def test_rejects_clobbered_pc_relative_thumb_function_pointer(self) -> None:
        self.assertIsNone(
            self._pointer_target(0x2001, intervening=bytes.fromhex("0023"))
        )

    def test_pointer_recovery_rejects_unknown_register_effects(self) -> None:
        self.assertIsNone(self._pointer_target(
            0x2001,
            intervening=bytes.fromhex("00bf"),
            unknown_register_access=True,
        ))

    def test_rejects_pointer_without_explicit_thumb_state(self) -> None:
        self.assertIsNone(self._pointer_target(0x2000))

    def test_accepts_legacy_thumb_nop_but_not_zero_fill(self) -> None:
        self.assertEqual(
            _padding_evidence(bytes.fromhex("c046c046"), "thumb"),
            "architectural_nop_padding",
        )
        self.assertIsNone(_padding_evidence(bytes.fromhex("0000"), "thumb"))


if __name__ == "__main__":
    unittest.main()
