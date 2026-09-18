"""Source packet fixture for the first bounded wide-data admission pilot.

The declaration is intentionally separate from the derived use plan. It names
the graph and its exclusions; analysis and closure must still prove each use.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from armport.analyze import analyze_functions
from armport.layout import validate_and_freeze_layouts
from armport.wide_data import WideDataContractError

from .helpers import packet


PILOT_DECLARATION: dict[str, Any] = {
    "families": ["mixed_record", "opaque_payload", "pointer_table"],
    "functions": [
        "pilot:entry", "pilot:make_payload", "pilot:make_record",
        "pilot:make_table", "pilot:forward_record", "pilot:forward_table",
        "pilot:helper", "pilot:resize_payload", "pilot:release_payload",
        "pilot:release_record", "pilot:release_table",
    ],
    "direct_calls": [
        "make_payload", "make_record", "make_table", "forward_record",
        "forward_table", "helper", "resize_payload", "release_payload",
        "release_record", "release_table",
    ],
    "allocators": ["malloc", "realloc", "free"],
    "relocations": [],
    "unsupported_boundary": "reachable pointer shift in a branch skipped by the positive path",
    "excluded_kinds": [
        "indirect_call", "callback", "unresolved_recursion", "source_stack_object",
        "variadic_call", "atomic", "union", "overlapping_bitfield",
        "pointer_ordering", "pointer_integer_conversion", "pointer_hash",
        "opaque_serialization", "JNI", "Mproj", "Dynarmic",
        "thread_shared_allocator", "self_modifying_code", "unadapted_external_call",
        "layout_bearing_bulk_copy",
    ],
    "opaque_reservations": [0x70000000, 0x70000000, 0x70000000],
    "max_resident_sample_bytes": 6 * 4096,
}


def pilot_packets(*, unsupported_branch: bool = False) -> list[dict[str, Any]]:
    """Return an acyclic call graph with three layout-bearing families."""

    make_record = packet(
        function_id="pilot:make_record", symbol="make_record", calls=["malloc"],
        instructions=[_imm(0, "r0", 8), _call(4, "malloc"), _ret(8)],
    )
    make_table = packet(
        function_id="pilot:make_table", symbol="make_table", calls=["malloc"],
        instructions=[_imm(0, "r0", 12), _call(4, "malloc"), _ret(8)],
    )
    make_payload = packet(
        function_id="pilot:make_payload", symbol="make_payload", calls=["malloc"],
        instructions=[_imm(0, "r0", 0x70000000), _call(4, "malloc"), _ret(8)],
    )
    forward_record = packet(
        function_id="pilot:forward_record", symbol="forward_record", calls=["helper"],
        instructions=[
            _store(0, "r1", "r0", 4),
            _load(4, "r2", "r0", 0),
            _load(8, "r0", "r0", 4),
            _call(12, "helper"),
            _ret(16),
        ],
    )
    forward_table = packet(
        function_id="pilot:forward_table", symbol="forward_table", calls=["helper"],
        instructions=[
            _store(0, "r1", "r0", 0, index="r2", shift=2),
            _load(4, "r0", "r0", 0, index="r2", shift=2),
            _call(8, "helper"), _imm(12, "r0", 0), _ret(16),
        ],
    )
    helper = packet(
        function_id="pilot:helper", symbol="helper", basic_blocks=4,
        instructions=[
            _compare(0, "r0", 0), _branch(4, "beq", 16),
            _compare(8, "r0", "r1"), _branch(12, "beq", 16),
            _ret(16),
        ],
    )
    resize_payload = packet(
        function_id="pilot:resize_payload", symbol="resize_payload", calls=["realloc"],
        instructions=[_imm(0, "r1", 0x70000000), _call(4, "realloc"),
                      _add(8, "r3", "r0", 1), _ret(12)],
    )
    release_payload = packet(
        function_id="pilot:release_payload", symbol="release_payload", calls=["free"],
        instructions=[_call(0, "free"), _imm(4, "r0", 0), _ret(8)],
    )
    release_record = packet(
        function_id="pilot:release_record", symbol="release_record", calls=["free"],
        instructions=[_call(0, "free"), _imm(4, "r0", 0), _ret(8)],
    )
    release_table = packet(
        function_id="pilot:release_table", symbol="release_table", calls=["free"],
        instructions=[_call(0, "free"), _imm(4, "r0", 0), _ret(8)],
    )
    entry_instructions = [
        _call(0, "make_record"), _move(4, "r4", "r0"),
        _call(8, "make_table"), _move(12, "r5", "r0"),
        _call(16, "make_payload"), _move(20, "r6", "r0"),
        _call(24, "make_payload"), _move(28, "r7", "r0"),
        _call(32, "make_payload"), _move(36, "r8", "r0"),
        _move(40, "r0", "r4"), _move(44, "r1", "r6"),
        _call(48, "forward_record"), _move(52, "r6", "r0"),
        _move(56, "r0", "r5"), _move(60, "r1", "r6"),
        _imm(64, "r2", 1), _call(68, "forward_table"),
        _move(72, "r0", "r5"), _move(76, "r1", "r7"),
        _imm(80, "r2", 0), _call(84, "forward_table"),
        _move(88, "r0", "r5"), _move(92, "r1", "r8"),
        _imm(96, "r2", 2), _call(100, "forward_table"),
        _move(104, "r0", "r6"), _call(108, "resize_payload"),
        _move(112, "r6", "r0"), _move(116, "r0", "r6"),
        _call(120, "release_payload"),
        _move(124, "r0", "r7"), _call(128, "release_payload"),
        _move(132, "r0", "r8"), _call(136, "release_payload"),
        _move(140, "r0", "r4"), _call(144, "release_record"),
        _move(148, "r0", "r5"), _call(152, "release_table"),
        _imm(156, "r0", 0), _ret(160),
    ]
    if unsupported_branch:
        # r3 is zero, so the positive path skips the shift. The CFG still
        # reaches it on the other edge and closure must reject the function.
        for instruction in entry_instructions[10:]:
            instruction["offset"] += 16
        entry_instructions[10:10] = [
            _imm(40, "r3", 0), _compare(44, "r3", 0),
            _branch(48, "beq", 56), _shift(52, "r9", "r6", 1),
        ]
    entry = packet(
        function_id="pilot:entry", symbol="entry",
        calls=[name for name in PILOT_DECLARATION["direct_calls"] if name != "helper"],
        basic_blocks=4 if unsupported_branch else 1,
        instructions=entry_instructions,
    )
    return deepcopy([
        entry, make_record, make_table, make_payload, forward_record,
        forward_table, helper, resize_payload, release_payload,
        release_record, release_table,
    ])


def pilot_prototypes() -> dict[str, Any]:
    roles = {
        "entry": ([], None),
        "make_record": ([], "pointer"),
        "make_table": ([], "pointer"),
        "make_payload": ([], "pointer"),
        "forward_record": (["pointer", "pointer"], "pointer"),
        "forward_table": (["pointer", "pointer", "signed_integer"], "pointer"),
        "helper": (["pointer", "pointer"], "pointer"),
        "resize_payload": (["pointer"], "pointer"),
        "release_payload": (["pointer"], None),
        "release_record": (["pointer"], None),
        "release_table": (["pointer"], None),
    }
    return {"functions": {
        name: {
            "arguments": [{"role": role} for role in arguments],
            "arguments_complete": True,
            "return_role": returned,
            "provenance": "user_prototype",
        }
        for name, (arguments, returned) in roles.items()
    }}


def pilot_byte_prototypes() -> dict[str, Any]:
    prototypes = pilot_prototypes()
    prototypes["functions"]["byte_observe"] = {
        "arguments": [{"role": "pointer"}, {"role": "size"}],
        "arguments_complete": True,
        "return_role": "signed_integer",
        "provenance": "user_prototype",
    }
    return prototypes


def pilot_packets_with_entry_use(instruction: dict[str, Any]) -> list[dict[str, Any]]:
    packets = pilot_packets()
    entry = next(item for item in packets if item["function_id"] == "pilot:entry")
    for existing in entry["instructions"][10:]:
        existing["offset"] += 4
    inserted = deepcopy(instruction)
    inserted["offset"] = 40
    entry["instructions"].insert(10, inserted)
    return packets


def pilot_packets_with_byte_observe(
    *, pointer_register: str = "r6", byte_count: int = 16,
) -> list[dict[str, Any]]:
    """Add one reachable opaque byte call after a live payload is saved."""

    if pointer_register not in {"r6", "r7"}:
        raise ValueError("byte fixture needs one of the two live payloads")
    packets = pilot_packets()
    entry = next(item for item in packets if item["symbol"] == "entry")
    saved_at = next(
        int(item["offset"])
        for item in entry["instructions"]
        if item["mnemonic"] == "mov"
        and item["operands"][0].get("name") == pointer_register
        and item["operands"][1].get("name") == "r0"
    )
    insertion = saved_at + 4
    for item in entry["instructions"]:
        if int(item["offset"]) >= insertion:
            item["offset"] += 12
    entry["instructions"].extend([
        _move(insertion, "r0", pointer_register),
        _imm(insertion + 4, "r1", byte_count),
        _call(insertion + 8, "byte_observe"),
    ])
    entry["instructions"].sort(key=lambda item: int(item["offset"]))
    entry["calls"].append("byte_observe")
    return packets


def pilot_record_array_packets(
    *, padded: bool = False
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Exercise an indexed mixed-record field in a two-element allocation."""
    packets = pilot_packets()
    make_record = next(item for item in packets if item["symbol"] == "make_record")
    make_record["instructions"][0]["operands"][1]["value"] = 32 if padded else 16
    forward = next(item for item in packets if item["symbol"] == "forward_record")
    instructions = [
        _add(0, "r9", "r0", 4),
        _store(4, "r1", "r9", 0, index="r2", shift=4 if padded else 3),
        _load(8, "r3", "r0", 0),
    ]
    if padded:
        instructions.append(_load(12, "r3", "r0", 12))
    next_offset = 16 if padded else 12
    instructions.extend([
        _load(next_offset, "r0", "r9", 0,
              index="r2", shift=4 if padded else 3),
        _call(next_offset + 4, "helper"), _ret(next_offset + 8),
    ])
    forward["instructions"] = instructions
    entry = next(item for item in packets if item["symbol"] == "entry")
    for instruction in entry["instructions"]:
        if instruction["offset"] >= 48:
            instruction["offset"] += 4
    entry["instructions"].insert(12, _imm(48, "r2", 1))
    prototypes = pilot_prototypes()
    prototypes["functions"]["forward_record"]["arguments"].append(
        {"role": "signed_integer"}
    )
    return packets, prototypes


def pilot_pointer_difference_packets() -> list[dict[str, Any]]:
    """Subtract two aliases of one pointer-array allocation."""
    packets = pilot_packets()
    forward = next(item for item in packets if item["symbol"] == "forward_table")
    for instruction in forward["instructions"]:
        instruction["offset"] += 8
    forward["instructions"][0:0] = [
        _add(0, "r9", "r0", 4),
        {
            "offset": 4, "mnemonic": "sub",
            "operands": [
                {"type": "register", "name": "r10"},
                {"type": "register", "name": "r9"},
                {"type": "register", "name": "r0"},
            ],
            "registers_read": ["r9", "r0"],
            "registers_written": ["r10"],
        },
    ]
    return packets


def pilot_artifacts(
    *, unsupported_branch: bool = False,
    packets: list[dict[str, Any]] | None = None,
    prototypes: dict[str, Any] | None = None,
    mixed_record_shape: str = "default",
    include_copies: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
    functions, context, candidates = analyze_functions(
        packets if packets is not None else pilot_packets(unsupported_branch=unsupported_branch),
        prototypes=prototypes if prototypes is not None else pilot_prototypes(),
        address_profile="wide_data64",
    )
    roots = {
        "mixed_record": "pilot:make_record:allocation:4",
        "pointer_table": "pilot:make_table:allocation:4",
        "opaque_payload": "pilot:make_payload:allocation:4",
    }
    clusters = {
        candidate["origin"]["origin_id"]: candidate["cluster_id"]
        for candidate in candidates["object_candidates"]
    }
    if len({clusters[root] for root in roots.values()}) != 3:
        raise WideDataContractError(
            "LAYOUT_FAMILY_INCOMPLETE: pilot origins lack distinct object families"
        )
    family_by_cluster = {clusters[root]: name for name, root in roots.items()}
    sources_by_family: dict[str, list[str]] = {name: [] for name in roots}
    for candidate in candidates["object_candidates"]:
        name = family_by_cluster.get(candidate["cluster_id"])
        if name is None:
            raise WideDataContractError(
                "LAYOUT_FAMILY_INCOMPLETE: pilot candidate lacks an exact family transfer"
            )
        sources_by_family[name].append(candidate["candidate_id"])
    specifications = {
        "mixed_record": {
            "outcome": "wide_data64", "armv7_size": 8, "aarch64_size": 16,
            "armv7_alignment": 4, "aarch64_alignment": 8,
            "fields": [
                {"armv7_offset": 0, "aarch64_offset": 0,
                 "role": "signed_integer", "confidence": 1.0},
                {"armv7_offset": 4, "aarch64_offset": 8,
                 "role": "pointer", "confidence": 1.0},
            ],
        },
        "pointer_table": {
            "outcome": "wide_data64", "armv7_size": 12, "aarch64_size": 24,
            "armv7_alignment": 4, "aarch64_alignment": 8, "fields": [],
        },
        "opaque_payload": {
            "outcome": "opaque", "armv7_size": 0x70000000,
            "aarch64_size": 0x70000000,
            "armv7_alignment": 4, "aarch64_alignment": 4, "fields": [],
        },
    }
    if mixed_record_shape == "padded":
        specifications["mixed_record"].update({
            "armv7_size": 16, "aarch64_size": 24,
            "fields": [
                {"armv7_offset": 0, "aarch64_offset": 0,
                 "role": "signed_integer", "confidence": 1.0},
                {"armv7_offset": 4, "aarch64_offset": 8,
                 "role": "pointer", "confidence": 1.0},
                {"armv7_offset": 12, "aarch64_offset": 20,
                 "role": "size", "confidence": 1.0},
            ],
        })
    elif mixed_record_shape != "default":
        raise ValueError("unknown mixed-record fixture shape")
    by_id = {
        item["candidate_id"]: item for item in candidates["object_candidates"]
    }
    families = []
    for name in sorted(roots):
        spec = deepcopy(specifications[name])
        sources = sorted(sources_by_family[name])
        allocation_sites = {
            site["site_id"]: site
            for source in sources
            for site in by_id[source]["allocation_sites"]
        }
        copy_sites = {
            site["site_id"]: site
            for source in sources
            for site in by_id[source]["copy_sites"]
        }
        stride_sites = {
            site["site_id"]: site
            for source in sources
            for site in by_id[source]["stride_sites"]
        }
        spec.update({
            "object_family": name, "source_candidates": sources,
            "allocation_facts": [
                {
                    "site_id": site_id,
                    "aarch64_size": (
                        site["armv7_size"]["value"] // spec["armv7_size"]
                        * spec["aarch64_size"]
                    ),
                }
                for site_id, site in sorted(allocation_sites.items())
            ],
            "copy_facts": ([
                {"site_id": site_id}
                for site_id in sorted(copy_sites)
            ] if include_copies else []),
            "stride_facts": [
                {
                    "site_id": site_id,
                    "role": ("record_array" if name == "mixed_record"
                             else "pointer_array"),
                    "aarch64_stride": (spec["aarch64_size"]
                                       if name == "mixed_record" else 8),
                }
                for site_id in sorted(stride_sites)
            ],
            "unresolved_contradictions": [], "assumptions": [],
        })
        families.append(spec)
    layouts = validate_and_freeze_layouts(
        {"ledger_version": 3,
         "selected_families": list(PILOT_DECLARATION["families"]),
         "object_families": families,
         "unresolved_candidates": []}, candidates
    )
    return functions, context, candidates, layouts


def _move(offset: int, dest: str, source: str) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "mov", "operands": [
        {"type": "register", "name": dest}, {"type": "register", "name": source},
    ], "registers_read": [source], "registers_written": [dest]}


def _imm(offset: int, dest: str, value: int) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "mov", "operands": [
        {"type": "register", "name": dest}, {"type": "immediate", "value": value},
    ], "registers_read": [], "registers_written": [dest]}


def _add(offset: int, dest: str, source: str, value: int) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "add", "operands": [
        {"type": "register", "name": dest}, {"type": "register", "name": source},
        {"type": "immediate", "value": value},
    ], "registers_read": [source], "registers_written": [dest]}


def _shift(offset: int, dest: str, source: str, value: int) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "lsl", "operands": [
        {"type": "register", "name": dest}, {"type": "register", "name": source},
        {"type": "immediate", "value": value},
    ], "registers_read": [source], "registers_written": [dest]}


def _memory(offset: int, base: str, index: str | None, shift: int) -> dict[str, Any]:
    return {"type": "memory", "base": base, "index": index,
            "displacement": offset, "shift_value": shift}


def _load(offset: int, dest: str, base: str, displacement: int,
          *, index: str | None = None, shift: int = 0) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "ldr", "operands": [
        {"type": "register", "name": dest}, _memory(displacement, base, index, shift),
    ], "registers_read": [base] + ([index] if index else []),
        "registers_written": [dest]}


def _store(offset: int, value: str, base: str, displacement: int,
           *, index: str | None = None, shift: int = 0) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "str", "operands": [
        {"type": "register", "name": value}, _memory(displacement, base, index, shift),
    ], "registers_read": [value, base] + ([index] if index else []),
        "registers_written": []}


def _compare(offset: int, left: str, right: str | int) -> dict[str, Any]:
    rhs = ({"type": "register", "name": right} if isinstance(right, str)
           else {"type": "immediate", "value": right})
    return {"offset": offset, "mnemonic": "cmp", "operands": [
        {"type": "register", "name": left}, rhs,
    ], "registers_read": [left] + ([right] if isinstance(right, str) else []),
        "registers_written": []}


def _branch(offset: int, mnemonic: str, target: int) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": mnemonic,
            "operands": [{"type": "target", "label": f".Lsrc_{target:04x}"}],
            "registers_read": [], "registers_written": []}


def _call(offset: int, target: str) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "bl",
            "operands": [{"type": "target", "label": target}],
            "registers_read": ["r0", "r1", "r2", "r3"],
            "registers_written": ["r0", "r1", "r2", "r3", "r12", "lr"]}


def _ret(offset: int) -> dict[str, Any]:
    return {"offset": offset, "mnemonic": "bx",
            "operands": [{"type": "register", "name": "lr"}],
            "registers_read": ["lr"], "registers_written": ["pc"]}
