"""Recursive-descent walk of one candidate whose entry ISA state is known."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .extract_constants import PathConstants
from .extract_elf import _mapping_index, _mapping_kind_at, _section_containing
from .extract_mono_aot import mono_switch, switch_tables
from .extract_idioms import (
    _a32_argument_slot_jump, _a32_context_trampoline_exit, _a32_equal_link_call, _a32_frame_slot_return,
    _a32_indirect_load_call_target, _a32_indirect_register_call_target, _a32_inline_word_call_predecessor, _a32_mono_context_restore,
    _a32_mov_lr_pc_call_predecessor,
    _a32_pc_to_lr_call_predecessor, _a32_pc_relative_slot_jump, _a32_stored_slot_jump,
    _a32_unwinder_register_restore, _bounded_a32_add_jump_table, _bounded_thumb_jump_table, _deliberate_crash, _last_instructions,
    _pc_literal_entry_has_exact_definition,
    _pc_relative_thumb_code_pointer_target, _prove_direct_tail_entries,
    _prove_indexed_pc_got_references, _prove_local_noreturn_entries,
    _thumb_equivalent_guard_reentry, recover_owned_a32_branch_veneer_tables,
)
from .extract_instructions import (
    _capstone_arm_mode, _control_target_mode, _direct_control_target,
    _instruction_is_conditional, _is_it_instruction, _is_return_instruction,
    _is_unconditional_branch, _memory_width, _multi_stack_registers, _pc_literal_address,
    _relocation_for_instruction, _single_architecture_attribute, _stack_return_details,
    _writes_pc_indirectly, known_noreturn_call,
)
from .extract_isa import (
    _candidate_entry_evidence, _candidate_ownership_contract, _decoder_contract,
    _entry_mode_proof,
    starts_a32_function,
)
from .extract_models import (
    _DecodedFunction, _DiscoveredTarget, _Entry, _Mapping, _RelocationEvidence, _Symbol,
)
from .extract_switch import relative_switch, stack_slot_stores, thumb_relative_switch

_MAPPED_MODES = {"a": "arm", "t": "thumb"}
_CALL_SOURCES = {"a32_mov_lr_pc_direct_call", "a32_pc_to_lr_direct_call"}


def _instruction_sizes(mode: str) -> set[int]:
    return {2, 4} if mode == "thumb" else {4}


def _mapped_mode(kind: str | None) -> str | None:
    """The ISA state an ARM mapping symbol asserts, if it marks code."""

    return _MAPPED_MODES.get(kind)


def _loaded_sections(elf: Any) -> list[tuple[int, int, bytes]]:
    loaded = getattr(elf, "_armport_loaded_sections_v1", None)
    if loaded is not None:
        return loaded
    loaded = []
    for section in elf.iter_sections():
        start = int(section["sh_addr"])
        size = int(section["sh_size"])
        if not size or not int(section["sh_flags"]) & 0x2:
            continue
        try:
            data = section.data()
        except Exception:
            continue
        if len(data) == size:
            loaded.append((start, start + size, data))
    setattr(elf, "_armport_loaded_sections_v1", loaded)
    return loaded


@dataclass(slots=True)
class _Path:
    """One fallthrough run of instructions from a control-flow root."""

    start: int
    mode: str
    source: str
    constants: PathConstants
    cursor: int
    pending_it: int = 0
    stopped: bool = False
    instructions: list[Any] = field(default_factory=list)

    def stop(self) -> bool:
        """End the path at a proved exit; the result is `step`'s "do not continue"."""

        self.stopped = True
        return False


@dataclass(slots=True)
class _Site:
    """What one instruction says about control flow before any edge is followed."""

    address: int
    size: int
    instruction: Any
    mnemonic: str
    conditional: bool
    is_call: bool
    is_jump: bool
    relocation: str | None
    direct_target: int | None
    target: int | None  # direct target without the ISA bit; None when relocated
    target_mode: str | None
    link_offset: int | None = None  # producer of LR for an A32 "set LR, branch" call
    indirect_link_offset: int | None = None  # the same for "MOV LR, PC; LDR PC"
    indirect_load: dict[str, Any] | None = None
    register_call: dict[str, Any] | None = None
    inline_word_call: bool = False  # LR points past the word behind the call
    equal_call: int | None = None  # the "set LR, branch" call this pair is equal to

    @property
    def end(self) -> int:
        return self.address + self.size


class CandidateWalk:
    """Decode everything reachable in one candidate and own every byte of it.

    `roles` and `role_evidence` hold one slot per byte. A failed path blocks
    admission, but the remaining paths are still walked because they carry
    useful exact entry and state evidence.
    """

    def __init__(
        self,
        *,
        elf: Any,
        symbol: _Symbol,
        mappings: list[_Mapping],
        relocations: dict[int, str],
        address_relocations: dict[int, _RelocationEvidence],
        address_names: dict[int, str],
        capstone: Any,
        arm_const: Any,
        executable_sections: list[tuple[int, int, int, str]],
        symbol_by_address: dict[int, str],
        architecture: dict[str, Any] | None = None,
        known_noreturn_addresses: set[int] | frozenset[int] | None = None,
        local_frame_exit_addresses: set[int] | frozenset[int] | None = None,
        indirect_import_calls: dict[int, dict[str, Any]] | None = None,
    ) -> None:
        if symbol.thumb is None:
            raise ValueError("known-mode decoding requires an explicit ARM/Thumb state")
        self.elf = elf
        self.symbol = symbol
        self.mappings = mappings
        self.relocations = relocations
        self.address_relocations = address_relocations
        self.address_names = address_names
        self.capstone = capstone
        self.arm = arm_const
        self.executable_sections = executable_sections
        self.symbol_by_address = symbol_by_address
        self.architecture = architecture
        self.noreturn_targets = known_noreturn_addresses or set()
        self.frame_exit_targets = local_frame_exit_addresses or set()
        self.import_calls = indirect_import_calls or {}

        self.section = elf.get_section(symbol.section_index)
        self.section_start = int(self.section["sh_addr"])
        self.section_offset = symbol.address - self.section_start
        self.start = symbol.address
        self.end = symbol.address + symbol.size
        self.body = self.section.data()[self.section_offset : self.section_offset + symbol.size]
        self.mode = "thumb" if symbol.thumb else "arm"
        self.alternate_addresses = {entry.address for entry in symbol.alternate_entries}

        self.roles: list[str | None] = [None] * len(self.body)
        self.role_evidence: list[str | None] = [None] * len(self.body)
        self.entries: list[_Entry] = []
        self.instruction_starts: dict[int, str] = {}
        self.worklist: list[tuple[int, str, str]] = []
        self.control_targets: set[int] = set()
        self.it_followers: set[int] = set()
        self.targets: set[_DiscoveredTarget] = set()
        self.pending_tails: list[dict[str, Any]] = []
        self.tail_edges: list[dict[str, Any]] = []
        self.call_idioms: list[dict[str, Any]] = []
        self.jump_tables: list[dict[str, Any]] = []
        self.terminal_branches: list[dict[str, Any]] = []
        self.stack_returns: list[dict[str, Any]] = []
        self.equal_link_branches: list[dict[str, Any]] = []
        self.global_references: list[dict[str, Any]] = []
        self.literal_chains: list[tuple[int, int, int, int]] = []
        self.dead_tails: list[tuple[int, str, str]] = []
        self.return_exits: set[int] = set()
        self.noreturn_exits: set[int] = set()
        self.crash_store: int | None = None
        self.other_exits: set[int] = set()
        self.capstone_features: set[str] = set()
        self.error: str | None = None
        self.path_failed = False
        self.failure_reasons: set[str] = set()

    def run(self) -> _DecodedFunction:
        self.claim_mapped_data()
        self.seed_roots()
        while self.worklist:
            self.walk_path(*self.worklist.pop())
        if self.control_targets & self.it_followers:
            self.fail("direct control flow enters the middle of a Thumb IT sequence")
        self.check_literal_chains()
        if self.error is None:
            self.find_late_link_calls()
            self.admit_call_idioms()
        if self.error is None and self.pending_tails:
            self.tail_edges, admitted = _prove_direct_tail_entries(
                entries=self.entries,
                pending=self.pending_tails,
                alternate_entry_addresses=self.alternate_addresses,
            )
            self.targets.update(admitted)
        self.check_jump_tables()
        for tail in sorted(set(self.dead_tails)):
            self.sweep_dead_tail(*tail)
        if self.error is None and self.symbol.runtime_layout:
            self.apply_runtime_layout()
        if self.error is None:
            self.global_references = _prove_indexed_pc_got_references(
                entries=self.entries,
                roles=self.roles,
                role_evidence=self.role_evidence,
                body=self.body,
                function_start=self.start,
                control_targets=self.control_targets,
                address_relocations=self.address_relocations,
                address_names=self.address_names,
                capstone=self.capstone,
                arm_const=self.arm,
            )
        if self.error is None:
            self.explain_gaps()
        if self.error is None and not self.instruction_starts:
            self.fail("function entry does not decode to an instruction")
        if self.error is None:
            self.check_mapping_markers()
        return self.result()

    # Shared state

    def fail(self, message: str) -> bool:
        """Record a failure; the result is `step`'s "do not continue"."""

        self.path_failed = True
        self.failure_reasons.add(message)
        if self.error is None:
            self.error = message
        return False

    def claim(self, address: int, size: int, role: str, evidence: str) -> bool:
        first = address - self.start
        last = first + size
        if first < 0 or last > len(self.body):
            return self.fail(f"{role} ownership falls outside the candidate range")
        roles = self.roles
        for index in range(first, last):
            if roles[index] is not None and roles[index] != role:
                return self.fail(
                    "the same bytes have overlapping code and data interpretations"
                )
        for index in range(first, last):
            roles[index] = role
            if self.role_evidence[index] is None:
                self.role_evidence[index] = evidence
        return True

    def add_instruction(self, instruction: Any, mode: str, evidence: str) -> None:
        self.entries.append(
            _Entry(
                address=int(instruction.address),
                size=int(instruction.size),
                kind="instruction",
                mode=mode,
                instruction=instruction,
                evidence=evidence,
            )
        )

    def decoder(self, mode: str) -> Any:
        flags, features = _capstone_arm_mode(
            self.capstone, path_mode=mode, architecture=self.architecture
        )
        self.capstone_features.update(features)
        decoder = self.capstone.Cs(self.capstone.CS_ARCH_ARM, flags)
        decoder.detail = True
        decoder.skipdata = False
        return decoder

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def branch_section(self, target: int) -> tuple[int, int, int, str] | None:
        """The executable section holding a target, unless it is an import stub."""

        section = _section_containing(self.executable_sections, target)
        if section is None or "plt" in section[3].lower():
            return None
        return section

    def direct_branches_to(self, target: int) -> list[int]:
        incoming = []
        for entry in self.entries:
            if entry.kind != "instruction" or entry.instruction is None:
                continue
            direct = _direct_control_target(entry.instruction, self.capstone, self.arm)
            if direct is not None and (direct & ~1) == target:
                incoming.append(entry.address)
        return incoming

    def read_loaded_u32(self, address: int) -> int | None:
        for start, end, data in _loaded_sections(self.elf):
            if start <= address and address + 4 <= end:
                offset = address - start
                return int.from_bytes(data[offset : offset + 4], "little")
        return None

    # Roots

    def claim_mapped_data(self) -> None:
        spans = _mapping_spans(
            start=self.start,
            end=self.end,
            mappings=self.mappings,
            fallback="t" if self.symbol.thumb else "a",
        )
        for start, end, kind in spans:
            if kind == "d" and not self.claim(start, end - start, "data", "mapping_symbol"):
                break

    def seed_roots(self) -> None:
        for entry in reversed(self.symbol.alternate_entries):
            mode = self.mode
            if entry.thumb is not None:
                mode = "thumb" if entry.thumb else "arm"
            self.worklist.append((entry.address, mode, f"alternate_entry:{entry.name}"))
        # LSDA landing pads are entered by the personality routine with the frame's
        # interworking bit, so they are control-flow roots in the function's state.
        landing_pads = tuple((self.symbol.unwind or {}).get("landing_pads", ()))
        inside = [pad for pad in landing_pads if self.start < pad < self.end]
        for pad in landing_pads:
            if not self.start < pad < self.end:
                self.fail(f"landing pad 0x{pad:x} is outside the candidate range")
        self.control_targets.update(inside)
        self.worklist.extend((pad, self.mode, "lsda_landing_pad") for pad in reversed(inside))
        self.worklist.append((self.start, self.mode, "function_entry"))

    # One path

    def walk_path(self, start: int, mode: str, source: str) -> None:
        # Never sweep past a failed instruction or invent a destination for an
        # unresolved edge.
        self.path_failed = False
        if not self.enter_path(start, mode):
            return
        path = _Path(
            start, mode, source,
            PathConstants(self.capstone, self.arm, self.body, self.start), cursor=start,
        )
        for instruction in self.decoder(mode).disasm(self.body[start - self.start :], start):
            if not self.step(path, instruction):
                break
        if not self.path_failed:
            self.finish_path(path)

    def enter_path(self, start: int, mode: str) -> bool:
        if not self.contains(start):
            return self.fail("local control-flow target is outside the candidate range")
        alignment = 2 if mode == "thumb" else 4
        if start % alignment:
            return self.fail(
                f"{mode} control-flow entry at 0x{start:x} is not {alignment}-byte aligned"
            )
        profile = _single_architecture_attribute(self.architecture, "TAG_CPU_ARCH_PROFILE")
        if profile == 77 and mode != "thumb":
            return self.fail("M-profile control flow cannot enter ARM state")
        offset = start - self.start
        if self.roles[offset] == "data":
            return self.fail(f"control flow enters embedded data at offset {offset}")
        if self.roles[offset] == "code":
            if self.instruction_starts.get(start) != mode:
                self.fail("control flow enters the middle of an instruction")
            return False
        if _mapped_mode(_mapping_kind_at(self.mappings, start)) not in {None, mode}:
            return self.fail("control-flow state conflicts with an ARM mapping symbol")
        return True

    def finish_path(self, path: _Path) -> None:
        if path.pending_it:
            self.fail("truncated Thumb IT sequence")
        elif not path.instructions:
            if path.source != "function_entry":
                self.fail("direct control-flow target does not decode to an instruction")
        elif path.stopped:
            pass
        elif path.cursor < self.end:
            self.fail(f"decoder stopped at reachable offset {path.cursor - self.start}")
        elif (
            self.falls_into_shared_tail(path) or self.falls_through_noop_entry(path)
            or self.falls_into_branch_target(path)
        ):
            self.other_exits.add(int(path.instructions[-1].address))
        else:
            self.fail("reachable control flow falls through the function boundary")

    def falls_into_shared_tail(self, path: _Path) -> bool:
        """Prove a bounded fallthrough into the next exact candidate entry."""

        last = path.instructions[-1]
        if (
            path.cursor != self.end
            or not last.group(self.capstone.CS_GRP_CALL)
            or _instruction_is_conditional(last, self.arm)
            or self.end not in self.symbol_by_address
        ):
            return False
        called = _direct_control_target(last, self.capstone, self.arm)
        if called is None or self.symbol_by_address.get(called & ~1) is None:
            return False
        return self.next_entry_decodes(path.mode)

    def falls_through_noop_entry(self, path: _Path) -> bool:
        """Prove a side-effect-free entry veneer into the next exact entry."""

        if path.cursor != self.end or self.end not in self.symbol_by_address:
            return False
        arm = self.arm
        for item in path.instructions:
            if item.mnemonic == "nop":
                continue
            operands = list(getattr(item, "operands", ()))
            if (
                item.mnemonic != "mov"
                or bool(getattr(item, "update_flags", False))
                or len(operands) != 2
                or operands[0].type != arm.ARM_OP_REG
                or operands[1].type != arm.ARM_OP_REG
                or operands[0].reg != operands[1].reg
                or operands[0].reg == arm.ARM_REG_PC
                or getattr(operands[1].shift, "type", 0)
            ):
                return False
        return self.next_entry_decodes(path.mode)

    def falls_into_branch_target(self, path: _Path) -> bool:
        """Prove a fallthrough into an entry this candidate also branches to.

        Compiler support routines share one body this way: a sign test branches
        to the common code or negates the value and runs on into it.
        """

        return (
            path.cursor == self.end
            and self.end in self.symbol_by_address
            and any(item.address == self.end and item.source == "direct_branch_state" for item in self.targets)
            and self.next_entry_decodes(path.mode)
        )

    def next_entry_decodes(self, mode: str) -> bool:
        if _mapped_mode(_mapping_kind_at(self.mappings, self.end)) not in {None, mode}:
            return False
        if self.end >= self.section_start + int(self.section["sh_size"]):
            return False
        following = self.section.data()[self.end - self.section_start :]
        instruction = next(self.decoder(mode).disasm(following, self.end, 1), None)
        return bool(
            instruction is not None
            and int(instruction.address) == self.end
            and int(instruction.size) in _instruction_sizes(mode)
        )

    # One instruction. Each phase returns whether the path continues.

    def step(self, path: _Path, instruction: Any) -> bool:
        if not (
            self.own_instruction(path, instruction)
            and self.own_constant_reads(path, instruction)
            and self.track_it_block(path, instruction)
            and self.own_literal(path, instruction)
        ):
            return False
        site = self.control_site(path, instruction)
        if site.indirect_link_offset is not None and not self.link_indirect_call(path, site):
            return False
        if site.equal_call is not None:
            return self.enter_equal_call(path, site)
        if site.target is not None and (site.is_call or site.is_jump):
            self.follow_direct_target(path, site)
        if self.dispatch_ends_path(path, site) or not self.leave(path, site):
            return False
        path.cursor = site.end
        return True

    def own_instruction(self, path: _Path, instruction: Any) -> bool:
        address = int(instruction.address)
        size = int(instruction.size)
        if (
            address != path.cursor
            or size not in _instruction_sizes(path.mode)
            or address + size > self.end
        ):
            return False
        offset = address - self.start
        occupied = self.roles[offset : offset + size]
        if "data" in occupied:
            return self.fail(
                f"reachable control flow enters embedded data at offset {offset}"
            )
        if "code" in occupied:
            if self.instruction_starts.get(address) != path.mode:
                self.fail("control flow enters the middle of an instruction")
            return path.stop()
        if _mapped_mode(_mapping_kind_at(self.mappings, address)) not in {None, path.mode}:
            return self.fail("reachable code crosses an unexplained ISA-state boundary")
        landing_pad = path.source == "lsda_landing_pad"
        if not self.claim(
            address, size, "code",
            "lsda_landing_pad" if landing_pad else "reachable_control_flow",
        ):
            return False
        path.instructions.append(instruction)
        self.instruction_starts[address] = path.mode
        self.add_instruction(instruction, path.mode, path.source)
        return True

    def own_constant_reads(self, path: _Path, instruction: Any) -> bool:
        address = int(instruction.address)
        if address in self.control_targets:
            path.constants.regs.clear()
        for read, size, producer in path.constants.step(instruction, path.mode):
            offset = read - self.start
            if None in self.roles[offset : offset + size]:
                self.literal_chains.append((producer, address, read, size))
            if not self.claim(read, size, "data", "proved_register_relative_literal"):
                return False
        return True

    def track_it_block(self, path: _Path, instruction: Any) -> bool:
        if path.pending_it:
            self.it_followers.add(int(instruction.address))
            path.pending_it -= 1
        mnemonic = instruction.mnemonic.lower()
        if _is_it_instruction(mnemonic):
            if path.pending_it:
                return self.fail("nested Thumb IT sequences are invalid")
            path.pending_it = len(mnemonic.replace(".w", "")) - 1
        return True

    def own_literal(self, path: _Path, instruction: Any) -> bool:
        address = _pc_literal_address(instruction, path.mode, self.arm)
        # TBB/TBH use PC as the table base but are handled with a separately
        # proven entry width and count; they are not ordinary single loads.
        if (
            address is None
            or not self.contains(address)
            or instruction.mnemonic.lower() in {"tbb", "tbh"}
        ):
            return True
        width = _memory_width(instruction)
        if address + width > self.end:
            return self.fail("PC-relative literal crosses the function boundary")
        offset = address - self.start
        if "code" in self.roles[offset : offset + width]:
            return self.fail("PC-relative literal overlaps reachable code")
        return self.claim(address, width, "data", "pc_relative_literal")

    def control_site(self, path: _Path, instruction: Any) -> _Site:
        capstone, arm = self.capstone, self.arm
        address = int(instruction.address)
        size = int(instruction.size)
        mnemonic = instruction.mnemonic.lower()
        relocation = _relocation_for_instruction(self.relocations, address, size)
        direct = _direct_control_target(instruction, capstone, arm)
        code_pointer = _pc_relative_thumb_code_pointer_target(
            entries=self.entries,
            body=self.body,
            function_start=self.start,
            function_end=self.end,
            executable_sections=self.executable_sections,
            control_targets=self.control_targets,
            capstone=capstone,
            arm_const=arm,
        )
        if code_pointer is not None:
            self.targets.add(code_pointer)
        site = _Site(
            address=address,
            size=size,
            instruction=instruction,
            mnemonic=mnemonic,
            conditional=_instruction_is_conditional(instruction, arm),
            is_call=instruction.group(capstone.CS_GRP_CALL),
            is_jump=instruction.group(capstone.CS_GRP_JUMP),
            relocation=relocation,
            direct_target=direct,
            target=(direct & ~1) if direct is not None and relocation is None else None,
            target_mode=(
                _control_target_mode(path.mode, mnemonic, direct) if direct is not None else None
            ),
        )
        if path.mode != "arm" or relocation is not None:
            return site
        if direct is None:
            if site.end < self.end or address in self.import_calls:
                site.indirect_load = _a32_indirect_load_call_target(
                    instruction=instruction,
                    entries=self.entries,
                    function_start=self.start,
                    arm_const=arm,
                )
            if site.indirect_load is not None:
                site.indirect_link_offset = _a32_mov_lr_pc_call_predecessor(
                    entries=self.entries, branch_address=address, arm_const=arm
                )
                if site.indirect_link_offset is None:
                    site.indirect_link_offset = _a32_inline_word_call_predecessor(
                        entries=self.entries, branch_address=address, body=self.body, start=self.start
                    )
                    site.inline_word_call = site.indirect_link_offset is not None
            else:
                site.register_call = _a32_indirect_register_call_target(instruction)
                if site.register_call is not None and (site.end < self.end or address in self.import_calls):
                    site.indirect_link_offset = _a32_mov_lr_pc_call_predecessor(
                        entries=self.entries, branch_address=address, arm_const=arm
                    )
        elif (
            site.is_jump
            and site.end < self.end
            and _is_unconditional_branch(mnemonic)
            and not site.conditional
        ):
            site.link_offset = _a32_pc_to_lr_call_predecessor(
                entries=self.entries, branch_address=address, arm_const=arm
            )
            if site.link_offset is not None and not self.link_call_returns(site.end):
                site.link_offset = None
            if site.link_offset is None and not self.contains(site.target):
                site.equal_call = _a32_equal_link_call(
                    entries=self.entries, branch=address, target=site.target,
                    body=self.body, start=self.start,
                )
        return site

    def enter_equal_call(self, path: _Path, site: _Site) -> bool:
        """Continue at the equal call; its return address is code because LR holds it."""

        link = site.equal_call + 8
        self.control_targets.update((site.equal_call, link))
        self.worklist.append((site.equal_call, path.mode, "equal_link_call"))
        self.worklist.append((link, path.mode, "materialized_return_address"))
        self.equal_link_branches.append({
            "instruction_offset": site.address - self.start,
            "target_offset": site.equal_call - self.start,
            "return_instruction_offset": link - self.start,
            "proof": "same_a32_link_value_and_branch_target",
        })
        return path.stop()

    def link_call_returns(self, address: int) -> bool:
        """Prove that an A32 "set LR, branch" transfer comes back to `address`.

        Old toolchains also use MOV LR,PC / B to enter helpers that consume
        inline words through LR and never return. Only an independently reached
        instruction or a canonical entry-push/immediate-pop envelope proves
        fallthrough.
        """

        offset = address - self.start
        if offset >= len(self.roles):
            return False
        restores = self.roles[offset] != "data" and self.restores_entry_frame(address)
        if _mapping_kind_at(self.mappings, address) == "d" or self.roles[offset] == "data":
            return False
        return restores or self.roles[offset] == "code" or address in self.control_targets

    def restores_entry_frame(self, address: int) -> bool:
        body = self.body[address - self.start :]
        instruction = next(self.decoder("arm").disasm(body, address, 1), None)
        if instruction is None or int(instruction.address) != address:
            return False
        saved = _multi_stack_registers(self.entries[0], store=True)
        restored = _multi_stack_registers(
            _Entry(
                address=address,
                size=int(instruction.size),
                kind="instruction",
                mode="arm",
                instruction=instruction,
            ),
            store=False,
        )
        return bool(
            saved
            and restored
            and "lr" in saved
            and ["lr" if register == "pc" else register for register in restored] == saved
        )

    def link_indirect_call(self, path: _Path, site: _Site) -> bool:
        idiom = {
            "kind": (
                "a32_mov_lr_pc_register_call" if site.indirect_load is None
                else "a32_inline_word_indirect_load_call" if site.inline_word_call
                else "a32_mov_lr_pc_indirect_load_call"
            ),
            "producer_instruction_offset": site.indirect_link_offset - self.start,
            "branch_instruction_offset": site.address - self.start,
            "return_instruction_offset": site.end - self.start + (4 if site.inline_word_call else 0),
            **(site.indirect_load or site.register_call),
            "proof": (
                "adjacent_unconditional_a32_mov_lr_pc_and_register_branch" if site.indirect_load is None
                else "adjacent_unconditional_a32_add_lr_pc_and_ldr_pc_with_zero_word" if site.inline_word_call
                else "adjacent_unconditional_a32_mov_lr_pc_and_ldr_pc"
            ),
        }
        self.call_idioms.append(idiom)
        proof = self.import_calls.get(site.address)
        if not proof or not known_noreturn_call(proof["symbol"]):
            return True
        idiom["resolved_import"] = dict(proof)
        idiom["noreturn"] = True
        self.noreturn_exits.add(site.address)
        self.dead_tails.append((site.end, path.mode, "unreachable_after_noreturn"))
        return path.stop()

    def follow_direct_target(self, path: _Path, site: _Site) -> None:
        target = site.target
        if self.contains(target):
            self.control_targets.add(target)
            self.worklist.append((target, site.target_mode or path.mode, "direct_control_flow"))
            return
        section = self.branch_section(target)
        if section is None:
            return
        thumb = site.target_mode == "thumb"
        if site.is_jump and not site.is_call:
            # An edge into an independently known entry proves state even when
            # no whole-function tail ABI is known. The merge boundary must never
            # turn this into a new function start.
            self.targets.add(_DiscoveredTarget(
                section_index=section[0],
                address=target,
                thumb=thumb,
                source="direct_branch_state",
                target_kind="existing_entry_state",
            ))
        if site.link_offset is not None:
            self.call_idioms.append(self.link_call_idiom(
                self.entries[-2].instruction, site.link_offset, site.address, target,
                section, site.target_mode,
            ))
        elif site.is_call:
            self.targets.add(_DiscoveredTarget(
                section_index=section[0], address=target, thumb=thumb, source="direct_call"
            ))
        elif (
            site.is_jump
            and _is_unconditional_branch(site.mnemonic)
            and not site.conditional
            and site.target_mode in {"arm", "thumb"}
        ):
            self.pending_tails.append({
                "target": _DiscoveredTarget(
                    section_index=section[0],
                    address=target,
                    thumb=thumb,
                    source="abi_transparent_direct_tail",
                    target_kind="tail_function_entry",
                ),
                "_branch_address": site.address,
                "instruction_offset": site.address - self.start,
                "target_section": section[3],
                "target_section_offset": target - section[1],
                "mode": site.target_mode,
            })

    def link_call_idiom(
        self,
        producer: Any,
        producer_address: int,
        branch_address: int,
        target: int,
        section: tuple[int, int, int, str],
        target_mode: str | None,
    ) -> dict[str, Any]:
        link = "a32_mov_lr_pc" if producer.mnemonic.lower() == "mov" else "a32_pc_to_lr"
        return {
            "_target": _DiscoveredTarget(
                section_index=section[0],
                address=target,
                thumb=target_mode == "thumb",
                source=f"{link}_direct_call",
                target_kind="legacy_call_candidate",
            ),
            "kind": f"{link}_branch_call",
            "producer_instruction_offset": producer_address - self.start,
            "branch_instruction_offset": branch_address - self.start,
            "return_instruction_offset": branch_address + 4 - self.start,
            "target_section": section[3],
            "target_section_offset": target - section[1],
            "target_mode": target_mode,
            "proof": f"adjacent_unconditional_{link}_and_branch",
        }

    # Jump tables

    def dispatch_ends_path(self, path: _Path, site: _Site) -> bool:
        """Follow a proved table dispatch, or fail on a table branch without a proof."""

        arm, instruction = self.arm, site.instruction
        if site.mnemonic in {"tbb", "tbh"}:
            table = self.bounded_table(_bounded_thumb_jump_table, instruction, 2)
            if table is None:
                self.fail("unresolved jump table is not supported")
            elif self.claim(
                table["table_address"], table["table_size"], "data", "bounded_thumb_jump_table"
            ):
                self.follow_table(path, table, table["targets"], "bounded_thumb_jump_table")
            return True
        if path.mode == "arm":
            return self.a32_dispatch_ends_path(path, site)
        operands = instruction.operands
        if (
            instruction.id == arm.ARM_INS_MOV
            and len(operands) == 2
            and operands[0].type == arm.ARM_OP_REG
            and operands[0].reg == arm.ARM_REG_PC
            and operands[1].type == arm.ARM_OP_REG
        ):
            table = thumb_relative_switch(
                self.entries, self.body, self.start, self.end, self.capstone, arm,
                self.read_loaded_u32, {self.start, *self.alternate_addresses},
            )
            if table is not None:
                self.follow_table(
                    path, table, sorted(set(table["targets"]), reverse=True),
                    "bounded_thumb_relative_jump_table",
                )
                return True
        return False

    def a32_dispatch_ends_path(self, path: _Path, site: _Site) -> bool:
        if site.mnemonic == "addls":
            table = self.bounded_table(_bounded_a32_add_jump_table, site.instruction, 2)
            if table is not None:
                # Only an entry at the dispatcher itself would bypass its guard,
                # so the veneers are not recorded as control targets.
                self.worklist.append(
                    (int(table["default_target"]), path.mode, "bounded_a32_jump_table_default")
                )
                self.worklist.extend(
                    (int(target), path.mode, "bounded_a32_jump_table_veneer")
                    for target in table["targets"]
                )
                self.jump_tables.append(table)
                path.stop()
                return True
        if site.mnemonic == "mov" and not site.conditional:
            table = mono_switch(
                address=site.address, body=self.body, start=self.start,
                tables=switch_tables(self.elf),
            )
            if table is not None:
                self.follow_table(
                    path, table, sorted(set(table["targets"]), reverse=True), "mono_aot_switch"
                )
                return True
        if site.instruction.id != self.arm.ARM_INS_ADD:
            return False
        table = relative_switch(
            self.entries, self.body, self.start, self.end, self.capstone, self.arm
        )
        if table is None:
            return False
        evidence = "bounded_a32_relative_jump_table"
        if self.claim(table["table_address"], table["table_size"], "data", evidence):
            self.follow_table(path, table, sorted(set(table["targets"]), reverse=True), evidence)
        return True

    def bounded_table(self, prove: Any, instruction: Any, guards: int) -> dict[str, Any] | None:
        instructions = _last_instructions(self.entries, guards + 1)
        return prove(
            instruction=instruction,
            preceding=instructions[:-1],
            body=self.body,
            function_start=self.start,
            function_end=self.end,
            capstone=self.capstone,
            arm_const=self.arm,
        )

    def follow_table(
        self, path: _Path, table: dict[str, Any], targets: Any, evidence: str
    ) -> None:
        for target in targets:
            self.control_targets.add(int(target))
            self.worklist.append((int(target), path.mode, evidence))
        self.jump_tables.append(table)
        path.stop()

    # Exits

    def leave(self, path: _Path, site: _Site) -> bool:
        """Classify the instruction as an exit; return whether it falls through."""

        if path.mode == "arm" and not site.conditional:
            exact = self.exact_a32_exit(site)
            if exact is not None:
                return self.leave_indirectly(path, site, dict(exact, instruction_offset=site.address - self.start))
            if site.mnemonic == "udf" and (
                site.end == self.end or _mapping_kind_at(self.mappings, site.end) == "d"
            ):
                self.noreturn_exits.add(site.address)
                return path.stop()
        if site.mnemonic.startswith("str") and _deliberate_crash(self.entries, self.start, self.arm):
            self.noreturn_exits.add(site.address)
            self.crash_store = site.address
            self.dead_tails.append((site.end, path.mode, "unreachable_after_noreturn"))
            return path.stop()
        if _is_return_instruction(site.instruction, self.arm):
            return self.leave_by_return(path, site)
        if site.is_call:
            return self.leave_by_call(path, site)
        if site.link_offset is not None or site.indirect_link_offset is not None:
            return True
        if path.mode == "arm":
            restore = _a32_unwinder_register_restore(
                entries=self.entries,
                function_start=self.start,
                function_end=self.end,
                arm_const=self.arm,
            )
            if restore is not None:
                return self.leave_indirectly(path, site, restore)
        if not site.is_jump and not _writes_pc_indirectly(site.instruction, self.arm):
            return True
        if site.direct_target is None and site.relocation is None:
            proof = self.indirect_exit_proof(path, site)
            if proof is None:
                return self.fail("unresolved indirect control flow is not supported")
            return self.leave_indirectly(path, site, proof)
        return self.leave_by_branch(path, site)

    def exact_a32_exit(self, site: _Site) -> dict[str, Any] | None:
        """Exits that look like a call, a return or a restore but are neither."""

        if not (site.is_call or site.is_jump or _writes_pc_indirectly(site.instruction, self.arm)
                or _is_return_instruction(site.instruction, self.arm)) or site.direct_target is not None:
            return None
        return (
            _a32_context_trampoline_exit(
                entries=self.entries, start=self.start,
                data_follows=_mapping_kind_at(self.mappings, site.end) == "d" and site.end < self.end,
            )
            or _a32_stored_slot_jump(self.entries)
            or _a32_argument_slot_jump(self.entries, self.start)
            or _a32_mono_context_restore(self.entries, self.start)
        )

    def leave_by_return(self, path: _Path, site: _Site) -> bool:
        self.return_exits.add(site.address)
        details = _stack_return_details(site.instruction, self.arm)
        if details is not None:
            self.stack_returns.append(
                {"instruction_offset": site.address - self.start, **details}
            )
        if site.conditional:
            return True
        if path.pending_it:
            return self.fail("return terminates inside a Thumb IT sequence")
        return path.stop()

    def leave_by_call(self, path: _Path, site: _Site) -> bool:
        proof = self.import_calls.get(site.address)
        frame_exit = site.target is not None and site.target in self.frame_exit_targets
        if frame_exit:
            self.other_exits.add(site.address)
        elif self.never_returns(site, proof["symbol"] if proof else None):
            self.noreturn_exits.add(site.address)
        else:
            return True
        if site.conditional:
            return True
        self.dead_tails.append((
            site.end, path.mode,
            "unreachable_after_local_frame_exit" if frame_exit else "unreachable_after_noreturn",
        ))
        if path.pending_it:
            return self.fail("noreturn call terminates inside a Thumb IT sequence")
        return path.stop()

    def leave_by_branch(self, path: _Path, site: _Site) -> bool:
        if site.conditional:
            return True
        if self.never_returns(site):
            self.noreturn_exits.add(site.address)
        elif site.target is None or not self.contains(site.target):
            self.other_exits.add(site.address)
        if path.pending_it:
            return self.fail("control flow terminates inside a Thumb IT sequence")
        return path.stop()

    def leave_indirectly(self, path: _Path, site: _Site, proof: dict[str, Any]) -> bool:
        self.other_exits.add(site.address)
        self.terminal_branches.append(proof)
        return path.stop()

    def never_returns(self, site: _Site, name: str | None = None) -> bool:
        if name is None:
            name = site.relocation
        if not name and site.target is not None:
            name = self.symbol_by_address.get(site.target)
        return known_noreturn_call(name) or (
            site.target is not None and site.target in self.noreturn_targets
        )

    def indirect_exit_proof(self, path: _Path, site: _Site) -> dict[str, Any] | None:
        arm, instruction = self.arm, site.instruction
        offset = site.address - self.start
        if (
            site.mnemonic == "bx"
            and len(instruction.operands) == 1
            and instruction.operands[0].type == arm.ARM_OP_REG
        ):
            register = instruction.reg_name(instruction.operands[0].reg)
            if register in {f"r{index}" for index in range(8)}:
                return {
                    "instruction_offset": offset,
                    "target_register": register,
                    "proof": "terminal_aapcs_argument_register",
                }
            if register in {"r12", "ip"}:
                # AAPCS reserves ip for exactly this: clang's indirect
                # (virtual) tail call loads the target into ip after the
                # epilogue and leaves with bx ip.
                return {
                    "instruction_offset": offset,
                    "target_register": "r12",
                    "proof": "terminal_aapcs_ip_register",
                }
        if path.mode == "arm":
            slot = _a32_pc_relative_slot_jump(
                instruction=instruction, entries=self.entries,
                control_targets=self.control_targets | self.alternate_addresses, arm_const=arm,
            )
            if slot is not None:
                return dict(slot, instruction_offset=offset, proof="terminal_a32_pc_relative_slot_load")
            slot = _a32_frame_slot_return(instruction=instruction, entries=self.entries, arm_const=arm)
            if slot is not None:
                return dict(slot, instruction_offset=offset, proof="terminal_a32_frame_slot_return")
        # A source-proved external call may enter a shared virtual-dispatch load
        # directly. The load preserves LR, registers and SP; it is a tail
        # transfer, not a return.
        if path.mode != "arm" or not self.is_source_call_entry(site.address):
            return None
        load = _a32_indirect_load_call_target(
            instruction=instruction,
            entries=self.entries,
            function_start=self.start,
            arm_const=arm,
        )
        if load is None:
            return None
        return dict(
            load, instruction_offset=offset, proof="terminal_a32_source_call_entry_load"
        )

    def is_source_call_entry(self, address: int) -> bool:
        symbol = self.symbol
        if (
            address == self.start
            and symbol.boundary_source == "source_direct_dispatch_entry"
            and _CALL_SOURCES.intersection(symbol.seed_sources)
        ):
            return True
        return any(
            entry.address == address and _CALL_SOURCES.intersection(entry.seed_sources)
            for entry in symbol.alternate_entries
        )

    # Proofs that need every path walked

    def check_literal_chains(self) -> None:
        roots = self.control_targets | self.alternate_addresses
        for producer, consumer, _, size in self.literal_chains:
            for target in roots:
                if not producer < target <= consumer:
                    continue
                literals = None
                if target < consumer:
                    literals = _pc_literal_entry_has_exact_definition(
                        entries=self.entries,
                        target=target,
                        consumer=consumer,
                        read_size=size,
                        roles=self.roles,
                        function_start=self.start,
                        body_size=len(self.body),
                        capstone=self.capstone,
                        arm_const=self.arm,
                    )
                if literals is None:
                    self.fail("register-relative literal proof has an alternate control-flow entry")
                    break
                for address in literals:
                    if not self.claim(
                        address, size, "data", "alternate_entry_pc_relative_literal"
                    ):
                        break
            if self.error is not None:
                break

    def find_late_link_calls(self) -> None:
        """Classify A32 link calls whose return site a later path reached.

        Rechecking after reachability converges keeps call classification
        independent of traversal order. No undecoded continuation or inline data
        qualifies.
        """

        ordered = sorted(
            (item for item in self.entries if item.kind == "instruction"),
            key=lambda item: item.address,
        )
        by_address = {item.address: item for item in ordered}
        proved = {self.start + item["branch_instruction_offset"] for item in self.call_idioms}
        for producer, branch in zip(ordered, ordered[1:]):
            following = by_address.get(branch.address + 4)
            if (
                branch.address in proved
                or branch.mode != "arm"
                or branch.instruction is None
                or branch.instruction.mnemonic.lower() != "b"
                or _instruction_is_conditional(branch.instruction, self.arm)
                or branch.address in self.control_targets
                or branch.address in self.alternate_addresses
                or following is None
                or following.mode != "arm"
                or _relocation_for_instruction(self.relocations, branch.address, branch.size)
                is not None
            ):
                continue
            link = _a32_pc_to_lr_call_predecessor(
                entries=[producer, branch], branch_address=branch.address, arm_const=self.arm
            )
            target = _direct_control_target(branch.instruction, self.capstone, self.arm)
            if link is None or target is None or self.contains(target):
                continue
            section = self.branch_section(target)
            if section is not None:
                self.call_idioms.append(self.link_call_idiom(
                    producer.instruction, link, branch.address, target, section, "arm"
                ))

    def admit_call_idioms(self) -> None:
        for item in self.equal_link_branches:
            branch = self.start + item["instruction_offset"]
            if branch in self.control_targets or branch in self.alternate_addresses:
                self.fail("A32 equal-link branch has an alternate entry")
                break
        for idiom in self.call_idioms:
            branch = self.start + int(idiom["branch_instruction_offset"])
            if branch in self.control_targets or branch in self.alternate_addresses:
                self.fail("A32 MOV-lr-PC call transfer has an alternate entry")
                break
            target = idiom.pop("_target", None)
            if target is not None:
                self.targets.add(target)

    def check_jump_tables(self) -> None:
        """Reject a table whose bounds proof can be bypassed by another entry."""

        for table in self.jump_tables:
            kind = table.get("kind")
            if kind == "thumb_relative_offset_table":
                self.check_thumb_relative_table(table)
                if self.path_failed:
                    break
            elif kind == "a32_relative_offset_table":
                if not self.check_a32_relative_table(table):
                    break
            elif kind == "mono_aot_switch":
                first = self.start + int(table["dispatch_offset"])
                inside = set(range(first + 4, first + 16, 4))
                if inside & (self.control_targets | self.alternate_addresses):
                    self.fail("Mono switch dispatch has an alternate control-flow entry")
                    break
            elif kind == "a32_add_pc_branch_veneers":
                # Re-entering CMP establishes the guard again; a direct entry
                # into a fixed branch veneer does not use the index. Only the
                # computed dispatcher depends on the preceding comparison.
                # A bound loaded before the compare must not be skipped either.
                offset = int(table["instruction_offset"])
                compare = self.start + int(table["bound_instruction_offset"])
                skips_bound = "bound_load_instruction_offset" in table and (
                    compare in self.control_targets | self.alternate_addresses
                )
                if self.start + offset in self.control_targets or skips_bound:
                    self.fail(
                        "A32 jump-table compare/dispatch/veneer has an alternate "
                        f"control-flow entry at offset {offset}"
                    )
                    break

    def guard_edges(self, table: dict[str, Any]) -> set[tuple[int, int]]:
        """Branch edges into the protected chain that are part of its own guard."""

        edges = [table, *table.get("equivalent_guard_edges", ())]
        return {
            (
                self.start + int(edge["guard_branch_offset"]),
                self.start + int(edge["guard_target_offset"]),
            )
            for edge in edges
            if isinstance(edge, dict)
            and "guard_branch_offset" in edge
            and "guard_target_offset" in edge
        }

    def protected_entries(self, ranges: list[dict[str, Any]]) -> list[int]:
        return [
            target
            for target in sorted(self.control_targets | self.alternate_addresses)
            if any(int(item["start"]) <= target < int(item["end"]) for item in ranges)
        ]

    def only_entered_by_guard(self, target: int, edges: set[tuple[int, int]]) -> bool:
        if not any(edge_target == target for _, edge_target in edges):
            return False
        incoming = self.direct_branches_to(target)
        return len(incoming) == 1 and (incoming[0], target) in edges

    def reject_table(self, message: str) -> bool:
        # No descendant of an invalid dispatch may supply new function starts
        # or ISA-state constraints.
        self.targets.clear()
        return self.fail(message)

    def check_thumb_relative_table(self, table: dict[str, Any]) -> bool:
        # The base was read back from the stack before the whole function was known.
        if any(len(stack_slot_stores(self.entries, slot, self.arm)) != 1 for slot in table.get("base_stack_slots", ())):
            return self.reject_table("Thumb relative jump-table base has another stack store")
        edges = self.guard_edges(table)
        for target in self.protected_entries(table["protected_ranges"]):
            if target in self.alternate_addresses:
                return self.reject_table(
                    "Thumb relative jump-table proof has an alternate entry inside its "
                    "protected chain"
                )
            if self.only_entered_by_guard(target, edges) or _thumb_equivalent_guard_reentry(
                entries=self.entries,
                target=target,
                dispatch=self.start + int(table["instruction_offset"]),
                table=table,
                capstone=self.capstone,
                arm_const=self.arm,
            ):
                continue
            return self.reject_table(
                "Thumb relative jump-table proof has an alternate control-flow entry"
            )
        return True

    def check_a32_relative_table(self, table: dict[str, Any]) -> bool:
        edges = self.guard_edges({
            key: value for key, value in table.items() if key != "equivalent_guard_edges"
        })
        ranges = table.get("protected_ranges") or [
            {"start": int(table["protected_start"]), "end": int(table["protected_end"]) + 1}
        ]
        positions = {entry.address: index for index, entry in enumerate(self.entries)}
        dispatch = positions[self.start + table["instruction_offset"]]
        for target in self.protected_entries(ranges):
            if self.only_entered_by_guard(target, edges):
                continue
            position = positions.get(target)
            suffix = relative_switch(
                self.entries[position : dispatch + 1] if position is not None else [],
                self.body, self.start, self.end, self.capstone, self.arm,
                _linear_fallback=False,
            )
            if suffix is None or any(
                suffix[key] != table[key] for key in ("table_address", "table_size", "targets")
            ):
                return self.reject_table(
                    "relative jump-table proof has an alternate control-flow entry"
                )
        return True

    # Bytes no path reached

    def sweep_dead_tail(self, start: int, mode: str, evidence: str) -> None:
        """Own the linearized cold tail after a call that never returns.

        Some old ARM runtimes retain one. It is not reachable from the
        function's entry, but it is still an exact ISA-state-owned range. Sweep
        only from proven no-return continuations, preserving already proved
        literal data and linker padding, so the dead tail does not become an
        unexplained ownership hole.
        """

        decoder = self.decoder(mode)
        roles, body = self.roles, self.body
        cursor = start
        data_seen = False
        while self.contains(cursor):
            offset = cursor - self.start
            if self.marked_as_code(cursor, mode):
                data_seen = False
            if roles[offset] in {"data", "code"}:
                data_seen = data_seen or roles[offset] == "data"
                cursor += 1
                continue
            if data_seen and not any(
                cursor <= target < self.end for target in self.control_targets
            ):
                end = self.next_a32_prologue(cursor) if mode == "arm" else self.end
                if end == cursor:
                    return
                self.claim(
                    cursor, end - cursor, "data",
                    "unreachable_literal_pool_after_local_frame_exit"
                    if evidence == "unreachable_after_local_frame_exit"
                    else "unreachable_literal_pool_after_noreturn",
                )
                return
            instruction = next(decoder.disasm(body[offset:], cursor, 1), None)
            if instruction is None:
                padding = _padding_evidence(body[offset:], mode)
                if padding:
                    self.claim(cursor, self.end - cursor, "padding", padding)
                return
            size = int(instruction.size)
            if (
                int(instruction.address) != cursor
                or size not in _instruction_sizes(mode)
                or cursor + size > self.end
                or "data" in roles[offset : offset + size]
                or not self.claim(cursor, size, "code", evidence)
            ):
                return
            self.add_instruction(instruction, mode, evidence)
            self.instruction_starts.setdefault(cursor, mode)
            cursor += size

    def next_a32_prologue(self, address: int) -> int:
        """The first word from ``address`` on that starts a function, or this one's end.

        A function that only a pointer names has no known start yet, so this
        one's assumed extent can run over it. Left unexplained, its bytes stay
        available to the search for such functions.
        """

        for start in range(address + (-address % 4), self.end - 3, 4):
            offset = start - self.start
            word = int.from_bytes(self.body[offset:offset + 4], "little")
            if self.roles[offset] is None and starts_a32_function(word):
                return start
        return self.end

    def marked_as_code(self, address: int, mode: str) -> bool:
        """Whether the library's own symbols say that code of this state resumes here."""

        index = _mapping_index(self.mappings, address) - 1
        return (
            index >= 0 and self.mappings[index].address == address
            and _mapped_mode(self.mappings[index].kind) == mode
        )

    def own_marked_code(self, start: int, end: int) -> bool:
        """Own code that nothing reaches but that the library marks as code.

        Compilers without dead-code removal leave such blocks behind, with
        their constants in between. Only a block that the markers separate from
        the constant beside it counts; a marker at the start of the function
        says nothing about bytes that no path explains.
        """

        mode = _mapped_mode(_mapping_kind_at(self.mappings, start))
        before, after = (_mapping_index(self.mappings, address) - 1 for address in (start, end))
        if mode is None or not (
            self.marked_as_code(start, mode) and before > 0 and self.mappings[before - 1].kind == "d"
            or self.mappings[after].address == end and self.mappings[after].kind == "d"
        ):
            return False
        found = list(self.decoder(mode).disasm(self.body[start - self.start : end - self.start], start))
        if not found or found[-1].address + found[-1].size != end:
            return False
        for instruction in found:
            if not self.claim(instruction.address, instruction.size, "code", "unreachable_mapped_code"):
                return False
            self.add_instruction(instruction, mode, "unreachable_mapped_code")
            self.instruction_starts[instruction.address] = mode
        return True

    def apply_runtime_layout(self) -> None:
        """Own unreached bytes by a validated runtime object's mapping symbols.

        That partition is independent instruction/data evidence for the exact
        function-sized range; it is never inferred from successful disassembly.
        The object function may be a strict prefix of a coalesced linked
        candidate. Its spans still classify that prefix; the suffix remains
        unowned until separate boundary/state evidence is established.
        """

        layout_cursor = 0
        for region in self.symbol.runtime_layout:
            start = int(region.offset)
            end = start + int(region.size)
            if (
                start != layout_cursor
                or region.size <= 0
                or end > len(self.body)
                or region.kind not in {"arm", "thumb", "data"}
            ):
                self.fail("runtime object mapping layout is malformed")
                return
            layout_cursor = end
            if ("code" if region.kind == "data" else "data") in self.roles[start:end]:
                self.fail("runtime object mapping layout contradicts decoded roles")
                return
            for gap_start, gap_end in _unowned_ranges(self.roles[start:end]):
                address = self.start + start + gap_start
                size = gap_end - gap_start
                if region.kind == "data":
                    self.claim(address, size, "data", "runtime_object_mapping_data")
                elif not self.own_mapped_code(address, size, region.kind):
                    return
            if self.error is not None:
                return

    def own_mapped_code(self, address: int, size: int, mode: str) -> bool:
        offset = address - self.start
        decoded = list(self.decoder(mode).disasm(self.body[offset : offset + size], address))
        if (
            not decoded
            or sum(int(item.size) for item in decoded) != size
            or any(int(item.size) not in _instruction_sizes(mode) for item in decoded)
        ):
            return self.fail("runtime object mapped code does not decode exactly")
        evidence = "runtime_object_mapping_code"
        for instruction in decoded:
            self.claim(int(instruction.address), int(instruction.size), "code", evidence)
            self.add_instruction(instruction, mode, evidence)
            self.instruction_starts.setdefault(int(instruction.address), mode)
        return True

    def explain_gaps(self) -> None:
        roles, evidence = self.roles, self.role_evidence
        for start, end in _unowned_ranges(roles):
            raw = self.body[start:end]
            padding = _padding_evidence(raw, self.mode)
            if padding:
                self.claim(self.start + start, end - start, "padding", padding)
                self.entries.append(
                    _Entry(
                        address=self.start + start,
                        size=end - start,
                        kind="padding",
                        mode=self.mode,
                        data=raw,
                        evidence=padding,
                    )
                )
            elif (
                start > 0
                and end < len(roles)
                and roles[start - 1] == roles[end] == "data"
                and evidence[start - 1] == evidence[end] == "pc_relative_literal"
                and start % 4 == 0
                and (end - start) % 4 == 0
            ):
                self.claim(
                    self.start + start, end - start, "data", "bounded_pc_relative_literal_island"
                )
            elif not self.own_marked_code(self.start + start, self.start + end) and self.error is None:
                self.fail(
                    f"decoder consumed {roles.count('code')} of {len(self.body)} code bytes; "
                    f"unexplained range at offset {start} has {end - start} bytes"
                )
                return

    def check_mapping_markers(self) -> None:
        for marker in self.mappings[_mapping_index(self.mappings, self.start - 1):]:
            if marker.address >= self.end:
                break
            mode = _mapped_mode(marker.kind)
            if mode is None or not self.contains(marker.address):
                continue
            if self.instruction_starts.get(marker.address) != mode:
                self.fail(
                    f"{mode} mapping symbol at 0x{marker.address:x} "
                    "is not a reachable instruction boundary"
                )
                return

    # Result

    def result(self) -> _DecodedFunction:
        self.entries.extend(
            _data_entries_from_roles(
                symbol=self.symbol,
                body=self.body,
                roles=self.roles,
                evidence=self.role_evidence,
                relocations=self.relocations,
            )
        )
        self.entries.sort(key=lambda item: (item.address, item.kind))
        if self.error is None:
            self.jump_tables.extend(recover_owned_a32_branch_veneer_tables(
                entries=self.entries, body=self.body, function_start=self.start,
                function_end=self.end, capstone=self.capstone, arm_const=self.arm,
                entry_addresses=[
                    self.start, *(entry.address for entry in self.symbol.alternate_entries)
                ],
                existing=self.jump_tables,
            ))
            self.jump_tables.sort(key=lambda table: table["instruction_offset"])
        return _DecodedFunction(
            entries=self.entries, targets=self.targets, evidence=self.evidence(), error=self.error
        )

    def offsets(self, addresses: set[int]) -> list[int]:
        return sorted(address - self.start for address in addresses)

    def evidence(self) -> dict[str, Any]:
        symbol, admitted = self.symbol, self.error is None
        noreturn_entries = _prove_local_noreturn_entries(
            entries=self.entries,
            function_start=self.start,
            function_end=self.end,
            relocations=self.relocations,
            symbol_by_address=self.symbol_by_address,
            known_noreturn_addresses=self.noreturn_targets,
            capstone=self.capstone,
            arm_const=self.arm,
            crash_store=self.crash_store,
        )
        proved_noreturn = admitted and self.start in noreturn_entries
        evidence = {
            "identity": _candidate_entry_evidence(symbol)["identity"],
            "boundary": {
                "source": symbol.boundary_source,
                "section_index": symbol.section_index,
                "section_offset": self.section_offset,
                "size": symbol.size,
            },
            "entry_mode": self.mode,
            "entry_mode_proof": _entry_mode_proof(symbol, self.mappings),
            "decoder_contract": _decoder_contract(
                symbol=symbol,
                mappings=self.mappings,
                architecture=self.architecture,
                selected_mode=self.mode,
                capstone_features=sorted(self.capstone_features),
                admitted=admitted,
            ),
            "ownership": _candidate_ownership_contract(symbol),
            "unwind": symbol.unwind,
            "jump_tables": self.jump_tables,
            "direct_call_idioms": sorted(
                (
                    {key: value for key, value in item.items() if key != "_target"}
                    for item in self.call_idioms
                ),
                key=lambda item: int(item["producer_instruction_offset"]),
            ),
            "direct_tail_edges": self.tail_edges,
            "terminal_indirect_branches": self.terminal_branches,
            "stack_returns": self.stack_returns,
            "control_exit_summary": {
                "proved_noreturn": proved_noreturn,
                "local_noreturn_entry_offsets": self.offsets(noreturn_entries - {self.start}),
                "return_instruction_offsets": self.offsets(self.return_exits),
                "noreturn_instruction_offsets": self.offsets(self.noreturn_exits),
                "other_exit_instruction_offsets": self.offsets(self.other_exits),
                "proof": (
                    "all_reachable_exits_are_exact_noreturn_calls_or_tails"
                    if proved_noreturn
                    else "not_proved"
                ),
            },
            "pic_global_references": self.global_references,
        }
        if self.import_calls:
            evidence["resolved_indirect_import_calls"] = [
                dict(instruction_offset=address - self.start, **proof)
                for address, proof in sorted(self.import_calls.items())
                if address in self.instruction_starts
            ]
        if self.equal_link_branches:
            evidence["equal_link_branches"] = sorted(
                self.equal_link_branches, key=lambda item: item["instruction_offset"]
            )
        evidence["regions"] = _evidence_regions(self.roles, self.role_evidence)
        if self.failure_reasons:
            evidence["decode_failures"] = sorted(self.failure_reasons)
        evidence["coverage"] = {
            "range_size": len(self.body),
            "explained_size": len(self.roles) - self.roles.count(None),
            "complete": admitted and None not in self.roles,
        }
        return evidence


def _decode_reachable_known_mode(**candidate: Any) -> _DecodedFunction:
    return CandidateWalk(**candidate).run()


def _unowned_ranges(roles: list[str | None]) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(roles):
        if roles[cursor] is not None:
            cursor += 1
            continue
        start = cursor
        while cursor < len(roles) and roles[cursor] is None:
            cursor += 1
        result.append((start, cursor))
    return result


def _padding_evidence(raw: bytes, mode: str) -> str | None:
    if not raw:
        return None
    alignment = 2 if mode == "thumb" else 4
    if len(raw) % alignment:
        return None
    if all(value == 0xD4 for value in raw):
        return "llvm_lld_trap_fill"
    patterns = (
        (
            bytes.fromhex("00bf"),
            bytes.fromhex("c046"),
        )
        if mode == "thumb"
        else (
            bytes.fromhex("00f020e3"),
            bytes.fromhex("0000a0e1"),
        )
    )
    for pattern in patterns:
        if len(raw) % len(pattern) == 0 and raw == pattern * (
            len(raw) // len(pattern)
        ):
            return "architectural_nop_padding"
    return None


def _data_entries_from_roles(
    *,
    symbol: _Symbol,
    body: bytes,
    roles: list[str | None],
    evidence: list[str | None],
    relocations: dict[int, str],
) -> list[_Entry]:
    result: list[_Entry] = []
    cursor = 0
    while cursor < len(roles):
        if roles[cursor] != "data":
            cursor += 1
            continue
        start = cursor
        source = evidence[cursor]
        while (
            cursor < len(roles)
            and roles[cursor] == "data"
            and evidence[cursor] == source
        ):
            cursor += 1
        address = symbol.address + start
        end = symbol.address + cursor
        result.append(
            _Entry(
                address=address,
                size=cursor - start,
                kind="data",
                data=body[start:cursor],
                data_relocations={
                    relocation_address: name
                    for relocation_address, name in relocations.items()
                    if address <= relocation_address < end
                },
                evidence=source,
            )
        )
    return result


def _evidence_regions(
    roles: list[str | None], evidence: list[str | None]
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    cursor = 0
    while cursor < len(roles):
        start = cursor
        role = roles[cursor] or "unexplained"
        source = evidence[cursor]
        while (
            cursor < len(roles)
            and (roles[cursor] or "unexplained") == role
            and evidence[cursor] == source
        ):
            cursor += 1
        result.append(
            {
                "offset": start,
                "size": cursor - start,
                "kind": role,
                "evidence": source,
            }
        )
    return result


def _mapping_spans(
    *, start: int, end: int, mappings: list[_Mapping], fallback: str
) -> list[tuple[int, int, str]]:
    first = _mapping_index(mappings, start)
    current = mappings[first - 1].kind if first else fallback
    transitions = mappings[first:_mapping_index(mappings, end - 1)] if start < end else []
    result: list[tuple[int, int, str]] = []
    cursor = start
    for marker in transitions:
        if marker.address > cursor:
            result.append((cursor, marker.address, current))
        current = marker.kind
        cursor = marker.address
    if cursor < end:
        result.append((cursor, end, current))
    return result
