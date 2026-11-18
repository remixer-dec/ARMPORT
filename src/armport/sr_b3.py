"""Real-image preparation helpers for the SR-B3 differential harness."""

from __future__ import annotations

import gzip
import heapq
import json
import re
from dataclasses import dataclass, field
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .sr_engine_observation import observation_records
from .io import read_json, read_jsonl
from .sr_decode import Mem, UnsupportedEncoding, decode
from .sr_memory_alignment import legacy_two_lane_alignment
from .sr_verify_fn import (
    SR_FUNCTION_INTERCEPT_FUNCTION,
    SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN,
    SR_FUNCTION_INTERCEPT_IMPORT,
    SR_FUNCTION_INTERCEPT_IMPORT_NORETURN,
    SR_FUNCTION_INTERCEPT_SENTINEL,
    SR_FUNCTION_INTERCEPT_SVC,
    SR_FUNCTION_PAGE_EXECUTE,
    SR_FUNCTION_PAGE_READ,
    SR_FUNCTION_PAGE_WRITE,
    SrFunctionBatch,
    SrFunctionCandidate,
    SrFunctionIntercept,
    SrFunctionPage,
)


PAGE_BYTES: Final = 4096
RETURN_SENTINEL: Final = 0x00FF_0000
STACK_LOW: Final = 0x1801_0000
STACK_HIGH: Final = 0x1811_0000
HEAP_LOW: Final = 0x2800_0000
HEAP_HIGH: Final = 0x2810_0000
MAX_STACK_BYTES: Final = 16 * 1024 * 1024
_TARGET_REFERENCE: Final = re.compile(
    r"^\s*(?:b|bl)\s+(sr_(?:f|fc|thunk)_[A-Za-z0-9_.$]+|"
    r"sr_dispatch_(?:call|jump)|sr_(?:resume|svc|setjmp))\s*$"
)
_LINK_BRANCH: Final = re.compile(
    r"^(?:bl|blx)(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(?:\.[nw])?$"
)
_SVC: Final = re.compile(
    r"^svc(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?$"
)
_THUMB_IT: Final = re.compile(r"it[te]{0,3}")
_DIRECT_BRANCH: Final = re.compile(
    r"^b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?$"
)
_LOCAL_BRANCH_TARGET: Final = re.compile(r"^\.Lsrc_([0-9a-fA-F]+)$")
# v2 also admits the extraction-proved MOV LR,PC + LDR PC call idioms that
# the emitter lowers to sr_dispatch_call (packet direct_call_idioms).
SYNTHETIC_CALL_LINK_POLICY: Final = "proved-a32-pc-to-lr-links-v2"
_PROVED_CALL_IDIOMS: Final = frozenset({"a32_mov_lr_pc_branch_call", "a32_pc_to_lr_branch_call",
                                        "a32_mov_lr_pc_indirect_load_call"})


def source_call_returns(candidate: SrFunctionCandidate, packet: Mapping[str, Any], *,
                        synthetic_call_links: bool = False) -> tuple[int, ...]:
    """Admit decoded link branches and opt-in source-proved synthesized links.

    This is a return-site declaration, not permission to resume arbitrary PCs.
    Non-link branches and mnemonic prefix lookalikes cannot add entries.
    """
    thumb = _packet_isa(packet) == 2
    returns = set()
    for instruction in packet.get("instructions", ()):
        if _LINK_BRANCH.fullmatch(str(instruction.get("mnemonic", "")).lower()) is None:
            continue
        offset, size = int(instruction["offset"]), int(instruction["size"])
        if (offset < 0 or offset % (2 if thumb else 4) or
            size not in ((2, 4) if thumb else (4,)) or offset + size > candidate.code_size):
            raise InputError("SR_FUNCTION_CALL_RETURNS: invalid decoded link branch extent")
        returns.add((candidate.entry + offset + size) | (1 if thumb else 0))
    if synthetic_call_links and not thumb:
        returns.update(_source_synthetic_call_returns(candidate, packet))
        returns.update(_proved_idiom_call_returns(candidate, packet))
    return tuple(sorted(returns))


def _proved_idiom_call_returns(candidate, packet) -> set[int]:
    """Return sites of the packet's proved A32 MOV LR,PC call idioms.

    These are the same facts the emitter binds as calls; the producer must be
    the adjacent instruction before the transfer and the link its PC+8.
    """
    evidence = packet.get("extraction_evidence") or {}
    returns = set()
    for idiom in evidence.get("direct_call_idioms", ()):
        if idiom.get("kind") not in _PROVED_CALL_IDIOMS:
            raise InputError("SR_FUNCTION_CALL_RETURNS: unknown call idiom")
        producer, branch = idiom.get("producer_instruction_offset"), idiom.get("branch_instruction_offset")
        link = idiom.get("return_instruction_offset")
        if (any(type(value) is not int for value in (producer, branch, link))
                or producer < 0 or producer % 4 or branch != producer + 4
                or link != producer + 8 or link > candidate.code_size):
            raise InputError("SR_FUNCTION_CALL_RETURNS: invalid proved call idiom")
        returns.add(candidate.entry + link)
    return returns


def _source_synthetic_call_returns(candidate, packet) -> set[int]:
    """Prove A32 MOV LR,PC definitions reaching direct external branches.

    PC reads are instruction address + 8, even with intervening instructions.
    Keep definitions only across contiguous, decoded, LR/PC-preserving source
    instructions. Local branch destinations break the straight-line proof;
    calls, unknown effects, predicated LR writes and control transfers kill it.
    This declares an architectural link, never permission to skip its guard.
    Thumb PC copies do not establish Thumb return state and are excluded.
    """
    instructions = sorted(packet.get("instructions", ()), key=lambda item: item["offset"])
    destinations = set()
    for item in instructions:
        for operand in item.get("operands", ()):
            local = _LOCAL_BRANCH_TARGET.fullmatch(str(operand.get("label", "")))
            if operand.get("type") == "target" and local:
                destinations.add(int(local[1], 16))
    returns, link, previous_end = set(), None, None
    for item in instructions:
        offset, size = item["offset"], item["size"]
        if (type(offset) is not int or type(size) is not int or offset < 0 or offset % 4
                or size != 4 or offset + size > candidate.code_size
                or previous_end is not None and offset < previous_end):
            raise InputError("SR_FUNCTION_CALL_RETURNS: invalid synthetic-link instruction extent")
        if offset != previous_end or offset in destinations:
            link = None
        previous_end = offset + size
        mnemonic = str(item.get("mnemonic", "")).lower()
        operands = item.get("operands", ())
        written = item.get("registers_written")
        if (((mnemonic in {"mov", "moval"} and operands == [
                    {"type": "register", "name": "lr"}, {"type": "register", "name": "pc"}])
                or (mnemonic in {"add", "addal", "sub", "subal"} and operands == [
                    {"type": "register", "name": "lr"}, {"type": "register", "name": "pc"},
                    {"type": "immediate", "value": 0}]))
                and written == ["lr"] and item.get("registers_read") == ["pc"]
                and not item.get("writeback", False)):
            link = candidate.entry + offset + 8
            if not 0 <= link <= 0xFFFFFFFF or link % 4:
                raise InputError("SR_FUNCTION_CALL_RETURNS: synthetic link is outside A32")
            continue
        if (_DIRECT_BRANCH.fullmatch(mnemonic) and len(operands) == 1
                and operands[0].get("type") == "target"
                and operands[0].get("label")
                and not str(operands[0]["label"]).startswith(".")
                and not _LOCAL_BRANCH_TARGET.fullmatch(str(operands[0]["label"]))
                and written == ["pc"] and link is not None):
            returns.add(link)
        if (written is None or "lr" in written or "pc" in written
                or _LINK_BRANCH.fullmatch(mnemonic) or _SVC.fullmatch(mnemonic)):
            link = None
    return returns


@dataclass(frozen=True, slots=True)
class SrTargetBoundary:
    """A linked target thunk and its canonical source-side boundary."""

    stub_symbol: str
    boundary_symbol: str
    intercept_kind: int
    target: int


@dataclass(frozen=True, slots=True)
class SrTargetTransfer:
    """A call-site-specific runtime transfer emitted inside one function."""

    function_id: str
    owner_symbol: str
    guest_pc: int
    source_size: int
    host_return_offset: int
    transfer: str


@dataclass(frozen=True, slots=True)
class SrSourceInterceptIndex:
    """Immutable per-run source-boundary index."""

    intercepts: tuple[SrFunctionIntercept, ...]
    keys: frozenset[tuple[int, int]]
    owner_keys: Mapping[str, frozenset[tuple[int, int]]]
    continuation_keys: frozenset[tuple[int, int]] = frozenset()
    prepared_index: Any = field(default=None, repr=False, compare=False)

    def owned_continuations(self, owners) -> frozenset[tuple[int, int]]:
        """A shared local label is code owned by every body decoding it.

        Only continuation-only entries qualify. A true primary entry remains
        an opaque callee even when another packet includes its instructions.
        ISA and decoded boundaries must agree; envelope holes never qualify.
        """
        return frozenset(
            key for _, entry, packet in owners
            for instruction in packet.get('instructions', ())
            if (key := (entry + instruction['offset'], _packet_isa(packet)))
            in self.continuation_keys)

    def for_function(
        self,
        *,
        active_function_id: str,
        active_entry: int,
        packet: Mapping[str, Any],
    ) -> tuple[SrFunctionIntercept, ...]:
        return self.for_functions(((active_function_id, active_entry, packet),))

    def for_functions(self, owners) -> tuple[SrFunctionIntercept, ...]:
        owners = tuple(owners)
        if not owners or len({owner for owner, _, _ in owners}) != len(owners):
            raise InputError("SR_FUNCTION_INTERCEPTS: active owners are absent or duplicated")
        excluded = frozenset().union(*(self.owner_keys.get(owner, frozenset())
                                       for owner, _, _ in owners))
        excluded |= self.owned_continuations(owners)
        extras: dict[tuple[int, int], SrFunctionIntercept] = {}
        for _, active_entry, packet in owners:
            for item in self._svc_entries(active_entry, packet):
                _insert_intercept(extras, item)
        _insert_intercept(extras, SrFunctionIntercept(
            RETURN_SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, RETURN_SENTINEL,
        ))
        for key in extras:
            if key in self.keys and key not in excluded:
                raise InputError("SR_FUNCTION_INTERCEPTS: address has conflicting roles")
        if self.prepared_index is not None:
            return self.prepared_index.select(excluded, (extras[key] for key in sorted(extras)))
        base = (item for item in self.intercepts
                if (item.guest_address & ~1, item.isa) not in excluded)
        return tuple(heapq.merge(base, (extras[key] for key in sorted(extras)),
                                key=lambda item: (item.guest_address & ~1, item.isa)))

    @staticmethod
    def _svc_entries(active_entry, packet):
        isa = _packet_isa(packet)
        it_remaining = 0
        it_next = None
        for instruction in packet.get("instructions", ()):
            mnemonic = str(instruction.get("mnemonic", "")).lower()
            offset, size = instruction.get("offset"), instruction.get("size")
            if offset != it_next:
                it_remaining = 0
            in_it = it_remaining > 0
            if isa == 2 and _THUMB_IT.fullmatch(mnemonic):
                it_remaining = len(mnemonic) - 1
            elif in_it:
                it_remaining -= 1
            it_next = (offset + size if it_remaining and type(offset) is int and size in (2, 4) else None)
            if _SVC.fullmatch(mnemonic) is None and not (isa == 2 and mnemonic == "svc.n"):
                continue
            if isa == 2 and (in_it or mnemonic not in {"svc", "svc.n"}):
                raise InputError("SR_FUNCTION_INTERCEPTS: conditional Thumb SVC requires IT-state qualification")
            extent = packet.get("code_size")
            width = 4 if isa == 1 else 2
            if (type(offset) is not int or type(size) is not int or type(extent) is not int
                    or offset < 0 or offset % width or size != width
                    or offset + size > extent
                    or type(active_entry) is not int or not 0 <= active_entry <= 0xFFFFFFFF
                    or active_entry % width
                    or not 0 <= active_entry + offset <= 0xFFFFFFFF - size + 1):
                raise InputError("SR_FUNCTION_INTERCEPTS: invalid decoded SVC extent")
            item = SrFunctionIntercept(
                active_entry + offset,
                isa, SR_FUNCTION_INTERCEPT_SVC,
                active_entry + offset,
            )
            yield item


@dataclass(frozen=True, slots=True)
class SrTargetPcRange:
    """A translated host range mapped back to one guest instruction PC."""

    host_start: int
    host_end: int
    guest_pc: int
    fault_alignment: int = 1

    def __post_init__(self) -> None:
        if (
            self.host_start <= 0
            or self.host_end <= self.host_start
            or self.host_start % 4
            or self.host_end % 4
            or not 0 <= self.guest_pc <= 0xFFFF_FFFF
            or self.fault_alignment not in {1, 2, 4, 8, 16, 32}
        ):
            raise InputError("SR_FUNCTION_TARGET_PC_MAP: range is invalid")


@dataclass(frozen=True, slots=True)
class SrTargetMapIndex:
    """One-pass index of immutable emitter map records."""

    transfers: Mapping[str, tuple[SrTargetTransfer, ...]]
    pc_ranges: Mapping[str, tuple[tuple[int, int, int], ...]]
    mapped_pc_values: Mapping[str, tuple[int, ...]] = field(default_factory=dict)


def plan_function_stack(packets: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Reserve for literal stack allocations before selecting/executing inputs.

    Sum downward literal adjustments conservatively across each whole packet,
    including mutually exclusive paths and pushed registers. This is fixture
    sizing, NOT a proof of dynamic/recursive stack bounds: those remain subject
    to the same architectural faults and fail-closed event-capture contract.
    A bounded power-of-two size is shared by the entire frozen campaign.
    """
    largest = 0
    dynamic = 0
    for packet in packets:
        allocation = 0
        for instruction in packet.get("instructions", ()):
            mnemonic = str(instruction.get("mnemonic", "")).lower()
            operands = instruction.get("operands", ())
            if mnemonic.startswith(("push", "vpush")):
                for operand in operands:
                    name = str(operand.get("name", "")).lower()
                    register_pattern = (r"[ds](?:[0-9]|[12][0-9]|3[01])" if mnemonic.startswith("vpush")
                                        else r"(?:r(?:[0-9]|1[0-5])|sb|sl|fp|ip|sp|lr|pc)")
                    if (operand.get("type") != "register" or
                            re.fullmatch(register_pattern, name) is None):
                        raise InputError("SR_FUNCTION_STACK: malformed pushed register")
                    allocation += 8 if name.startswith("d") else 4
            elif (mnemonic.startswith(("sub", "add")) and operands
                  and operands[0].get("name") == "sp"):
                if (len(operands) not in (2, 3) or
                    len(operands) == 3 and operands[1].get("name") != "sp" or
                    operands[-1].get("type") != "immediate"):
                    dynamic += 1
                    continue
                value = operands[-1].get("value")
                if type(value) is not int or not -0xFFFFFFFF <= value <= 0xFFFFFFFF:
                    raise InputError("SR_FUNCTION_STACK: malformed literal adjustment")
                allocation += max(0, value if mnemonic.startswith("sub") else -value)
        largest = max(largest, allocation)
    # Initial SP has 128 bytes above it; leave a page of extra fixture margin.
    required = max(STACK_HIGH - STACK_LOW, largest + 128 + PAGE_BYTES)
    size = 1 << (required - 1).bit_length()
    if size > MAX_STACK_BYTES:
        raise InputError("SR_FUNCTION_STACK: literal reservation exceeds fixture limit")
    return {"policy": "whole-packet-literal-reserve-v1", "stack_bytes": size,
            "largest_literal_allocation": largest, "dynamic_adjustments": dynamic,
            "stack_low": STACK_LOW, "stack_high": STACK_LOW + size}


def _stack_high(stack_bytes: int) -> int:
    if (type(stack_bytes) is not int or stack_bytes < STACK_HIGH - STACK_LOW
            or stack_bytes > MAX_STACK_BYTES or stack_bytes % PAGE_BYTES):
        raise InputError("SR_FUNCTION_STACK: fixture size is outside the bounded page range")
    return STACK_LOW + stack_bytes


def load_prelinked_pages(
    prelinked_dir: Path, *, stack_bytes: int = STACK_HIGH - STACK_LOW,
) -> tuple[SrFunctionPage, ...]:
    """Materialize canonical C2 image segments plus boundary/test ranges."""

    summary = read_json(prelinked_dir / "sr-c2-summary.json")
    if summary.get("decision") != "PASS" or not isinstance(summary.get("images"), list):
        raise InputError("SR_FUNCTION_IMAGES: C2 summary is not a passing image set")
    pages: list[SrFunctionPage] = []
    boundary = (prelinked_dir / "sr-boundary-objects.bin").read_bytes()
    if not boundary:
        raise InputError("SR_FUNCTION_IMAGES: boundary objects are absent")
    boundary_size = _align_up(len(boundary), PAGE_BYTES)
    pages.append(SrFunctionPage(
        0x0001_0000,
        boundary + bytes(boundary_size - len(boundary)),
        permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_WRITE |
            SR_FUNCTION_PAGE_EXECUTE,
    ))
    pages.append(SrFunctionPage(
        RETURN_SENTINEL, bytes(PAGE_BYTES),
        permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE,
    ))
    for manifest in sorted(summary["images"], key=lambda item: int(item["guest_base"])):
        pages.extend(_image_pages(prelinked_dir, manifest))
    pages.extend(
        SrFunctionPage(address, None, size=PAGE_BYTES)
        for low, high in ((STACK_LOW, _stack_high(stack_bytes)), (HEAP_LOW, HEAP_HIGH))
        for address in range(low, high, PAGE_BYTES)
    )
    ordered = tuple(sorted(pages, key=lambda item: item.guest_address))
    return ordered


def source_intercepts(
    emit_library_dirs: Sequence[Path],
    prelinked_dir: Path,
    *,
    active_function_id: str,
    active_entry: int,
    packet: Mapping[str, Any],
    boundary_emit_dirs: Sequence[Path] = (),
) -> tuple[SrFunctionIntercept, ...]:
    return build_source_intercept_index(
        emit_library_dirs, prelinked_dir,
        boundary_emit_dirs=boundary_emit_dirs,
    ).for_function(
        active_function_id=active_function_id,
        active_entry=active_entry,
        packet=packet,
    )


def build_source_intercept_index(
    emit_library_dirs: Sequence[Path],
    prelinked_dir: Path,
    *,
    boundary_emit_dirs: Sequence[Path] = (),
    noreturn_functions: frozenset[str] = frozenset(),
    noreturn_imports: frozenset[str] = frozenset(),
    declared_functions: Sequence[SrFunctionIntercept] = (),
) -> SrSourceInterceptIndex:
    """Read global entry/import evidence once for O(1) owner lookup."""

    values: dict[tuple[int, int], SrFunctionIntercept] = {}
    owner_keys: dict[str, set[tuple[int, int]]] = {}
    entry_owners: dict[tuple[int, int], set[str]] = {}
    proved_primary_owners: dict[tuple[int, int], set[str]] = {}
    continuation_keys: set[tuple[int, int]] = set()
    noncontinuation_keys: set[tuple[int, int]] = set()
    for emit_dir in (*emit_library_dirs, *boundary_emit_dirs):
        for record in read_jsonl(emit_dir / "entries.jsonl"):
            function_id = str(record.get("function", ""))
            mode = str(record.get("mode", ""))
            isa = 1 if mode == "arm" else 2 if mode == "thumb" else 0
            guest = record.get("guest")
            if not function_id or not isa or type(guest) is not int:
                raise InputError("SR_FUNCTION_INTERCEPTS: function entry is invalid")
            target = guest | (1 if isa == 2 else 0)
            item = SrFunctionIntercept(guest, isa, SR_FUNCTION_INTERCEPT_FUNCTION, target)
            _insert_intercept(values, item)
            key = (guest & ~1, isa)
            # A direct-control entry proves state inside a sized owner without
            # a callable boundary; it never makes a shared continuation primary.
            if record.get('kind') == 'continuation':
                continuation_keys.add(key)
            elif record.get('kind') != 'direct_control_entry':
                noncontinuation_keys.add(key)
            owner_keys.setdefault(function_id, set()).add(key)
            if noreturn_functions:
                entry_owners.setdefault(key, set()).add(function_id)
            if function_id in noreturn_functions and record.get('kind') == 'primary_function_entry':
                proved_primary_owners.setdefault(key, set()).add(function_id)
    for item in declared_functions:
        if item.intercept_kind not in {SR_FUNCTION_INTERCEPT_FUNCTION,
                                       SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN}:
            raise InputError('SR_FUNCTION_INTERCEPTS: declared function has a non-function role')
        _insert_intercept(values, item)
    # A continuation alias at its own proved primary is the same boundary.
    # Other aliases require their own primary proof at that exact address;
    # never infer noreturn for an alternate entry or an unproved shared owner.
    for key, owners in proved_primary_owners.items():
        if entry_owners[key] <= owners:
            item = values[key]
            values[key] = SrFunctionIntercept(item.guest_address, item.isa,
                                             SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN, item.target)
    imports: dict[int, str] = {}
    # A known terminal ABI symbol may be resolved directly to another loaded
    # image (G2G/INTERNAL), rather than remain an IMPORT trampoline.  Preserve
    # that call-site contract at the exact resolved target; otherwise the
    # ordinary function abstraction fabricates a return from a terminal call
    # and may resume beyond the active owner with an abstractly clobbered LR.
    terminal_resolutions: dict[str, set[int]] = {}
    resolved_symbols: dict[int, set[str]] = {}
    for audit_path in sorted(prelinked_dir.glob("*.relocations.jsonl.gz")):
        with gzip.open(audit_path, "rt", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                classification = record.get("class")
                symbol = str(record.get("symbol", ""))
                address = record.get("result")
                if (classification in {"IMPORT", "G2G", "INTERNAL"}
                        and type(address) is int and address != 0 and symbol):
                    resolved_symbols.setdefault(address, set()).add(symbol)
                if (symbol in noreturn_imports
                        and classification in {"IMPORT", "G2G", "INTERNAL"}):
                    if type(address) is not int or address == 0:
                        raise InputError(
                            "SR_FUNCTION_INTERCEPTS: terminal resolution is invalid"
                        )
                    terminal_resolutions.setdefault(symbol, set()).add(address)
                if classification != "IMPORT":
                    continue
                if type(address) is not int or not symbol:
                    raise InputError("SR_FUNCTION_INTERCEPTS: import audit is invalid")
                previous = imports.setdefault(address, symbol)
                if previous != symbol:
                    raise InputError("SR_FUNCTION_INTERCEPTS: import address is aliased")
    for address in sorted(imports):
        _insert_intercept(values, SrFunctionIntercept(
            address, 1, SR_FUNCTION_INTERCEPT_IMPORT_NORETURN
            if imports[address] in noreturn_imports else SR_FUNCTION_INTERCEPT_IMPORT, address,
        ))
    for symbol in sorted(terminal_resolutions):
        targets = terminal_resolutions[symbol]
        if len(targets) != 1:
            raise InputError(
                "SR_FUNCTION_INTERCEPTS: terminal resolution is ambiguous"
            )
        target = next(iter(targets))
        if not resolved_symbols.get(target, set()) <= noreturn_imports:
            raise InputError(
                "SR_FUNCTION_INTERCEPTS: terminal target has a returning alias"
            )
        matches = [
            key for key, item in values.items()
            if item.target == target and item.intercept_kind in {
                SR_FUNCTION_INTERCEPT_FUNCTION,
                SR_FUNCTION_INTERCEPT_IMPORT,
                SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN,
                SR_FUNCTION_INTERCEPT_IMPORT_NORETURN,
            }
        ]
        if len(matches) != 1:
            raise InputError(
                "SR_FUNCTION_INTERCEPTS: terminal target boundary is not unique"
            )
        key = matches[0]
        item = values[key]
        kind = {
            SR_FUNCTION_INTERCEPT_FUNCTION: SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN,
            SR_FUNCTION_INTERCEPT_IMPORT: SR_FUNCTION_INTERCEPT_IMPORT_NORETURN,
        }.get(item.intercept_kind, item.intercept_kind)
        values[key] = SrFunctionIntercept(
            item.guest_address, item.isa, kind, item.target,
        )
    ordered = tuple(values[key] for key in sorted(values))
    return SrSourceInterceptIndex(
        ordered,
        frozenset(values),
        {key: frozenset(value) for key, value in owner_keys.items()},
        frozenset(key for key in continuation_keys - noncontinuation_keys
                  if values[key].intercept_kind == SR_FUNCTION_INTERCEPT_FUNCTION),
    )


def source_noreturn_contract(packets):
    """Use existing extraction and exact ABI terminal proof, never caller guesses.

    ABI contracts are carried through the prelinker's exact relocation target,
    including cross-image resolutions. A callee with a return or absent proof
    otherwise keeps the ordinary (returning) abstraction.
    """
    functions = set()
    imports = set()
    from .extract_decode import known_noreturn_call
    for packet in packets:
        exits = packet.get('extraction_evidence', {}).get('control_exit_summary', {})
        if (exits.get('proved_noreturn') is True
            and exits.get('proof') == 'all_reachable_exits_are_exact_noreturn_calls_or_tails'
            and exits.get('return_instruction_offsets') == []
            and exits.get('other_exit_instruction_offsets') == []
            and exits.get('noreturn_instruction_offsets')):
            functions.add(packet['function_id'])
        offsets = set(exits.get('noreturn_instruction_offsets', ()))
        for instruction in packet.get('instructions', ()):
            if instruction.get('offset') not in offsets: continue
            for operand in instruction.get('operands', ()):
                if operand.get('type') == 'target' and known_noreturn_call(operand.get('label')):
                    imports.add(operand['label'])
    return frozenset(functions), frozenset(imports)


def build_real_batch(
    candidate: SrFunctionCandidate,
    packet: Mapping[str, Any],
    *,
    pages: tuple[SrFunctionPage, ...],
    intercepts: tuple[SrFunctionIntercept, ...],
    vector_seed: int,
    first_vector_index: int = 0,
    vector_count: int = 8,
    max_events_per_vector: int = 512,
    stack_bytes: int = STACK_HIGH - STACK_LOW,
    input_profile: str = "seeded",
) -> SrFunctionBatch:
    isa = _packet_isa(packet)
    entry = candidate.entry | (1 if isa == 2 else 0)
    call_returns = source_call_returns(candidate, packet)
    return SrFunctionBatch(
        function_id=(candidate.entry & 0xFFFF_FFFF) or 1,
        function_entry=entry,
        function_low=candidate.entry,
        function_high=candidate.entry + candidate.code_size,
        return_sentinel=RETURN_SENTINEL,
        vector_seed=vector_seed,
        first_vector_index=first_vector_index,
        vector_count=vector_count,
        pages=pages,
        intercepts=intercepts,
        call_returns=call_returns,
        stack_low=STACK_LOW,
        stack_high=_stack_high(stack_bytes),
        heap_low=HEAP_LOW,
        heap_high=HEAP_HIGH,
        max_events_per_vector=max_events_per_vector,
        input_profile=input_profile,
    )


def packet_index(paths: Sequence[Path], *, by_path: dict[Path, tuple[dict[str, Any], ...]] | None = None) -> dict[str, dict[str, Any]]:
    # JSON decodes each function independently. Equal operand names, schema
    # keys and mnemonics otherwise survive as millions of separate strings in
    # the inherited planning graph. Share strings only: containers remain
    # independent, preserving callers' mutation semantics and serialized bytes.
    # Bound the table so unique symbols/assembly cannot grow a second index.
    shared: dict[str, str] = {}

    def share(value):
        if type(value) is str:
            if len(value) <= 64:
                existing = shared.get(value)
                if existing is not None:
                    return existing
                if len(shared) < 8192:
                    shared[value] = value
            return value
        if type(value) is dict:
            return {share(key): share(item) for key, item in value.items()}
        if type(value) is list:
            for index, item in enumerate(value):
                value[index] = share(item)
        return value

    values: dict[str, dict[str, Any]] = {}
    for path in paths:
        library_records = []
        for record in read_jsonl(path):
            record = share(record)
            library_records.append(record)
            function_id = str(record.get("function_id", ""))
            if not function_id or function_id in values:
                raise InputError("SR_FUNCTION_PACKETS: function is absent or duplicated")
            values[function_id] = record
        if by_path is not None:
            by_path[path] = tuple(library_records)
    return values


def load_target_boundaries(
    prelinked_dir: Path, target_link_dir: Path,
) -> tuple[SrTargetBoundary, ...]:
    """Resolve linked ``sr_thunk_*`` traps through the frozen C2 audit.

    Weak-absent symbols deliberately remain unbound so reaching their target
    trap is an internal-error gate rather than a fabricated boundary event.
    """

    assembly = (target_link_dir / "intercepts.S").read_text(encoding="utf-8")
    stubs = tuple(sorted({
        line.removeprefix(".global ").strip()
        for line in assembly.splitlines()
        if line.startswith(".global sr_thunk_")
    }))
    if not stubs:
        raise InputError("SR_FUNCTION_TARGET_BOUNDARY: target thunks are absent")
    symbols = {stub.removeprefix("sr_thunk_") for stub in stubs}
    resolutions = _load_boundary_resolutions(prelinked_dir, symbols)
    return tuple(
        SrTargetBoundary(stub, stub.removeprefix("sr_thunk_"), *resolution)
        for stub in stubs
        if (resolution := resolutions[stub.removeprefix("sr_thunk_")]) is not None
    )


def resolve_target_boundary(
    prelinked_dir: Path, symbol: str,
) -> tuple[int, int] | None:
    """Resolve one imported symbol to its source boundary kind and target."""

    if not symbol:
        raise InputError("SR_FUNCTION_TARGET_BOUNDARY: symbol is absent")
    return _load_boundary_resolutions(prelinked_dir, {symbol})[symbol]


def _load_boundary_resolutions(
    prelinked_dir: Path, symbols: set[str],
) -> dict[str, tuple[int, int] | None]:
    audits: dict[str, set[tuple[str, int]]] = {symbol: set() for symbol in symbols}
    for audit_path in sorted(prelinked_dir.glob("*.relocations.jsonl.gz")):
        with gzip.open(audit_path, "rt", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                symbol = str(record.get("symbol", ""))
                if symbol not in audits:
                    continue
                classification = str(record.get("class", ""))
                target = record.get("result")
                if not classification or type(target) is not int:
                    raise InputError(
                        "SR_FUNCTION_TARGET_BOUNDARY: relocation audit is invalid"
                    )
                audits[symbol].add((classification, target))
    values: dict[str, tuple[int, int] | None] = {}
    for symbol in sorted(symbols):
        records = audits[symbol]
        if not records:
            raise InputError(
                f"SR_FUNCTION_TARGET_BOUNDARY: relocation is absent: {symbol}"
            )
        live = {(classification, target) for classification, target in records
                if classification != "WEAK_ABSENT"}
        if not live:
            if records != {("WEAK_ABSENT", 0)}:
                raise InputError(
                    f"SR_FUNCTION_TARGET_BOUNDARY: weak relocation is invalid: {symbol}"
                )
            values[symbol] = None
            continue
        classes = {classification for classification, _ in live}
        targets = {target for _, target in live}
        if len(targets) != 1 or 0 in targets:
            raise InputError(
                f"SR_FUNCTION_TARGET_BOUNDARY: relocation target is ambiguous: {symbol}"
            )
        if classes == {"IMPORT"}:
            kind = SR_FUNCTION_INTERCEPT_IMPORT
        elif classes <= {"G2G", "INTERNAL"}:
            kind = SR_FUNCTION_INTERCEPT_FUNCTION
        else:
            raise InputError(
                f"SR_FUNCTION_TARGET_BOUNDARY: relocation class is unsupported: {symbol}"
            )
        values[symbol] = (kind, targets.pop())
    return values


def load_target_transfers(emit_library_dir: Path) -> dict[str, tuple[SrTargetTransfer, ...]]:
    """Index target runtime traps that require an active call-site binding."""

    return dict(load_target_map_index(emit_library_dir).transfers)


def load_target_map_index(emit_library_dir: Path) -> SrTargetMapIndex:
    """Build transfer and host/guest PC indexes in one map scan."""

    grouped: dict[str, list[SrTargetTransfer]] = {}
    pc_ranges: dict[str, list[tuple[int, int, int]]] = {}
    mapped_pcs: dict[str, list[int]] = {}
    path = emit_library_dir / "sr-map.jsonl.gz"
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            symbol = str(record.get("symbol", ""))
            start = record.get("host_start")
            end = record.get("host_end")
            guest = record.get("guest_pc")
            if type(guest) is not int or not 0 <= guest <= 0xFFFF_FFFF:
                raise InputError("SR_FUNCTION_CANDIDATES: mapped guest PC is invalid")
            mapped_pcs.setdefault(str(record.get("function", "")), []).append(guest)
            if type(start) is int:
                if (
                    not symbol or type(end) is not int or type(guest) is not int
                    or start < 0 or end <= start or start % 4 or end % 4
                ):
                    raise InputError("SR_FUNCTION_TARGET_PC_MAP: map record is invalid")
                pc_ranges.setdefault(symbol, []).extend(
                    (row['host_start'], row['host_end'], row['guest_pc'])
                    for row in observation_records(record))
            transfer = str(record.get("transfer", ""))
            instruction = str(record.get("instruction", ""))
            if instruction == "svc":
                transfer = "svc"
            elif transfer not in {"setjmp", "resume"}:
                continue
            function_id = str(record.get("function", ""))
            owner = symbol
            guest_pc = guest
            size = record.get("size")
            host_end = end
            if (
                not function_id or not owner or type(guest_pc) is not int
                or type(size) is not int or size not in {2, 4}
                or type(host_end) is not int or host_end <= 0 or host_end % 4
            ):
                raise InputError("SR_FUNCTION_TARGET_TRANSFER: map record is invalid")
            grouped.setdefault(function_id, []).append(SrTargetTransfer(
                function_id, owner, guest_pc, size, host_end, transfer,
            ))
    transfers = {
        function_id: tuple(sorted(records, key=lambda item: (
            item.host_return_offset, item.guest_pc, item.transfer,
        )))
        for function_id, records in grouped.items()
    }
    ordered_ranges = {
        symbol: tuple(sorted(records))
        for symbol, records in pc_ranges.items()
    }
    if any(
        start < previous_end
        for records in ordered_ranges.values()
        for (_, previous_end, _), (start, _, _) in zip(records, records[1:])
    ):
        raise InputError("SR_FUNCTION_TARGET_PC_MAP: ranges overlap")
    return SrTargetMapIndex(transfers, ordered_ranges, {
        function_id: tuple(values) for function_id, values in mapped_pcs.items()
    })


def load_target_pc_map(
    emit_library_dir: Path, primary_symbol: str, host_address: int,
    fault_alignments: Mapping[int, int] | None = None,
) -> tuple[SrTargetPcRange, ...]:
    """Bind the immutable emitter map to the loaded host symbol address."""

    index = load_target_map_index(emit_library_dir)
    return bind_target_pc_map(
        index, primary_symbol, host_address, fault_alignments,
    )


def bind_target_pc_map(
    index: SrTargetMapIndex,
    primary_symbol: str,
    host_address: int,
    fault_alignments: Mapping[int, int] | None = None,
) -> tuple[SrTargetPcRange, ...]:
    """Bind one pre-indexed translation map to its loaded host address."""

    if not primary_symbol or host_address <= 0 or host_address % 4:
        raise InputError("SR_FUNCTION_TARGET_PC_MAP: primary symbol is invalid")
    alignments = {} if fault_alignments is None else dict(fault_alignments)
    values = index.pc_ranges.get(primary_symbol, ())
    ordered = tuple(
        SrTargetPcRange(
            host_address + start, host_address + end, guest,
            alignments.get(guest, 1),
        )
        for start, end, guest in values
    )
    if not ordered or any(
        item.host_start < previous.host_end
        for previous, item in zip(ordered, ordered[1:])
    ):
        raise InputError("SR_FUNCTION_TARGET_PC_MAP: ranges are absent or overlap")
    return ordered


_SOURCE_FIXED_ALIGNMENTS = {
    "ldrd": 4, "strd": 4, "ldrex": 4, "strex": 4,
    "ldrexh": 2, "strexh": 2, "ldrexd": 8, "strexd": 8,
    "ldm": 4, "stm": 4, "ldmia": 4, "stmia": 4,
    "ldmib": 4, "stmib": 4, "ldmda": 4, "stmda": 4,
    "ldmdb": 4, "stmdb": 4,
    "push": 4, "pop": 4, "vldr": 4, "vstr": 4,
    "vpush": 4, "vpop": 4, "vldmia": 4, "vldmdb": 4,
    "vstmia": 4, "vstmdb": 4,
    "fldmiax": 4, "fldmdbx": 4, "fstmiax": 4, "fstmdbx": 4,
}
_NEON_STRUCTURE_MEMORY = frozenset(
    f"v{operation}{count}" for operation in ("ld", "st") for count in range(1, 5)
)


def source_fault_alignments(
    packet: Mapping[str, Any], entry: int,
    *, page_contents: Mapping[int, bytes] | None = None,
) -> dict[int, int]:
    """Classify mandatory alignment from source instructions, not element size.

    NEON structure accesses permit unaligned normal-memory access unless the
    encoding specifies alignment. VFP and integer multi/exclusive accesses
    have distinct mandatory widths (ARMv7 ARM, alignment-requirements table).
    """

    if not isinstance(entry, int) or entry < 0 or entry > 0xFFFF_FFFF:
        raise InputError("SR_FUNCTION_ALIGNMENT: entry is invalid")
    values: dict[int, int] = {}
    alignment_mnemonics = _SOURCE_FIXED_ALIGNMENTS.keys() | _NEON_STRUCTURE_MEMORY | {'ldr'}
    for instruction in packet.get("instructions", ()):
        mnemonic = str(instruction.get("mnemonic", "")).lower().split(".", 1)[0]
        if mnemonic not in alignment_mnemonics:
            condition = mnemonic[-2:]
            base = mnemonic[:-2]
            if condition in {"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
                             "hi", "ls", "ge", "lt", "gt", "le", "al"}:
                if base in alignment_mnemonics:
                    mnemonic = base
        offset = instruction.get("offset")
        if type(offset) is not int or offset < 0 or offset > 0xFFFF_FFFF - entry:
            raise InputError("SR_FUNCTION_ALIGNMENT: instruction offset is invalid")
        guest_pc = entry + offset
        structure = mnemonic in _NEON_STRUCTURE_MEMORY
        operands = instruction.get('operands', ())
        pc_load = (mnemonic == 'ldr' and operands
                   and operands[0].get('type') == 'register'
                   and operands[0].get('name') in {'pc', 'r15'})
        if pc_load:
            values[guest_pc] = 4
            continue
        if not structure and mnemonic not in _SOURCE_FIXED_ALIGNMENTS:
            continue
        if structure:
            if page_contents is None:
                raise InputError("SR_FUNCTION_ALIGNMENT: structure alignment needs source bytes")
            size = instruction.get("size")
            content = page_contents.get(guest_pc & ~4095)
            index = guest_pc & 4095
            if size not in {2, 4} or content is None or index + size > len(content):
                raise InputError("SR_FUNCTION_ALIGNMENT: source encoding is absent")
            isa = "A32" if _packet_isa(packet) == 1 else "T16" if size == 2 else "T32"
            try:
                decoded = decode(isa, content[index:index + size], guest_pc)
            except UnsupportedEncoding as failure:
                try:
                    alignment = legacy_two_lane_alignment(
                        content[index:index + size], isa, mnemonic,
                    )
                except ValueError:
                    raise InputError("SR_FUNCTION_ALIGNMENT: source encoding is unsupported") from failure
                if alignment > 1:
                    values[guest_pc] = alignment
                continue
            mnemonic = decoded.mnemonic
            if mnemonic not in _NEON_STRUCTURE_MEMORY:
                raise InputError("SR_FUNCTION_ALIGNMENT: source instruction differs")
            memories = tuple(item for item in decoded.operands if isinstance(item, Mem))
            if len(memories) != 1:
                raise InputError("SR_FUNCTION_ALIGNMENT: structure memory is ambiguous")
            alignment = memories[0].align or 1
        else:
            alignment = _SOURCE_FIXED_ALIGNMENTS.get(mnemonic, 1)
        if alignment > 1:
            values[guest_pc] = alignment
    return values


def load_target_references(
    emit_library_dir: Path, primary_symbol: str,
) -> frozenset[str]:
    """Read the active translation's direct external target references."""

    path = emit_library_dir / "functions" / f"{primary_symbol}.s"
    if not path.is_file():
        raise InputError("SR_FUNCTION_TARGET_BINDING: active assembly is absent")
    lines = path.read_text(encoding="utf-8").splitlines()
    references = frozenset(
        match.group(1)
        for line in lines
        if (match := _TARGET_REFERENCE.fullmatch(line)) is not None
    )
    if not references:
        # A leaf translation is valid, but its assembly must still contain its
        # own declared primary symbol so an empty parse cannot pass silently.
        declaration = f"{primary_symbol}:"
        if declaration not in lines:
            raise InputError("SR_FUNCTION_TARGET_BINDING: active assembly differs")
    return references


def _image_pages(prelinked_dir: Path, manifest: Mapping[str, Any]) -> list[SrFunctionPage]:
    name = str(manifest.get("library", ""))
    base = manifest.get("guest_base")
    segments = manifest.get("segments")
    image_path = prelinked_dir / f"{name}.srimg"
    if not name or type(base) is not int or not isinstance(segments, list) or not image_path.is_file():
        raise InputError("SR_FUNCTION_IMAGES: image manifest is invalid")
    image = image_path.read_bytes()
    page_permissions: dict[int, int] = {}
    for segment in segments:
        start = int(segment["rva"])
        end = start + int(segment["memsz"])
        flags = int(segment["flags"])
        permissions = (
            (SR_FUNCTION_PAGE_READ if flags & 4 else 0)
            | (SR_FUNCTION_PAGE_WRITE if flags & 2 else 0)
            | (SR_FUNCTION_PAGE_EXECUTE if flags & 1 else 0)
        )
        if end <= start or not permissions:
            raise InputError("SR_FUNCTION_IMAGES: load segment is invalid")
        for rva in range(start // PAGE_BYTES * PAGE_BYTES, _align_up(end, PAGE_BYTES), PAGE_BYTES):
            page_permissions[rva] = page_permissions.get(rva, 0) | permissions
    return [
        _image_page(image, base, rva, rva + PAGE_BYTES, permissions)
        for rva, permissions in sorted(page_permissions.items())
    ]


def _image_page(image: bytes, base: int, start: int, end: int, permissions: int) -> SrFunctionPage:
    content = image[start:min(end, len(image))]
    content += bytes(end - start - len(content))
    return SrFunctionPage(base + start, content, permissions=permissions)


def _insert_intercept(
    values: dict[tuple[int, int], SrFunctionIntercept],
    item: SrFunctionIntercept,
) -> None:
    key = (item.guest_address & ~1, item.isa)
    previous = values.get(key)
    if previous is not None and previous != item:
        raise InputError("SR_FUNCTION_INTERCEPTS: intercept address has conflicting roles")
    values[key] = item


def _packet_isa(packet: Mapping[str, Any]) -> int:
    value = str(packet.get("source_isa", "")).lower()
    if value in {"arm", "a32"}:
        return 1
    if value in {"thumb", "thumb1", "thumb2", "t32"}:
        return 2
    raise InputError("SR_FUNCTION_BATCH: packet ISA is invalid")


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment
