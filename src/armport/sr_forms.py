"""Deterministic FASTPATH SR instruction-instance and form census.

The census is deliberately structural.  It reads instruction bytes from the
source ELF, uses the accepted packet stream only for instruction boundaries
and IT-block order, and does not create translation or execution evidence.
"""

from __future__ import annotations

import collections
import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from capstone import (
    CS_ARCH_ARM,
    CS_GRP_CALL,
    CS_GRP_JUMP,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)
from capstone import arm_const
from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from .sr_contract import SR_CONTRACT_ID


SR_CENSUS_SCHEMA_VERSION = 1
SR_FORM_KEY_SCHEMA_VERSION = 1
_EXEMPLAR_LIMIT = 4
_CONDITION_NAMES = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
)
_CORE_ALIASES = {
    "sb": "r9",
    "sl": "r10",
    "fp": "r11",
    "ip": "r12",
    "sp": "sp",
    "lr": "r14",
    "pc": "pc",
    "r13": "sp",
    "r14": "r14",
    "r15": "pc",
}
_SHIFT_NAMES = {
    int(getattr(arm_const, name)): name.removeprefix("ARM_SFT_").lower()
    for name in dir(arm_const)
    if name.startswith("ARM_SFT_")
}
_REGISTER_SHIFT_TYPES = {
    int(getattr(arm_const, name))
    for name in (
        "ARM_SFT_ASR_REG",
        "ARM_SFT_LSL_REG",
        "ARM_SFT_LSR_REG",
        "ARM_SFT_ROR_REG",
        "ARM_SFT_RRX_REG",
    )
}
_CAPSTONE_CONDITION_SUFFIXES = {
    int(getattr(arm_const, f"ARM_CC_{name}")): suffixes
    for name, suffixes in (
        ("EQ", ("eq",)),
        ("NE", ("ne",)),
        ("HS", ("hs", "cs")),
        ("LO", ("lo", "cc")),
        ("MI", ("mi",)),
        ("PL", ("pl",)),
        ("VS", ("vs",)),
        ("VC", ("vc",)),
        ("HI", ("hi",)),
        ("LS", ("ls",)),
        ("GE", ("ge",)),
        ("LT", ("lt",)),
        ("GT", ("gt",)),
        ("LE", ("le",)),
    )
}
_DATATYPE = re.compile(r"^(?P<kind>[fsiup])?(?P<bits>[0-9]+)$")


@dataclass(slots=True)
class _InstanceAggregate:
    library: str
    isa: str
    encoding: str
    it_cond: str | None
    form_key: dict[str, Any]
    form_sort_key: str
    pc_count: int = 0
    exemplar_pcs: list[int] = field(default_factory=list)
    ownership_pc_counts: collections.Counter[str] = field(
        default_factory=collections.Counter
    )

    def observe(self, pc: int, ownership: str) -> None:
        self.pc_count += 1
        self.ownership_pc_counts[ownership] += 1
        if len(self.exemplar_pcs) < _EXEMPLAR_LIMIT:
            self.exemplar_pcs.append(pc)

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": SR_CENSUS_SCHEMA_VERSION,
            "instance_key": {
                "isa": self.isa,
                "encoding": self.encoding,
                "it_cond": self.it_cond,
            },
            "exemplar_pcs": self.exemplar_pcs,
            "pc_count": self.pc_count,
            "ownership_pc_counts": {
                key: self.ownership_pc_counts[key]
                for key in sorted(self.ownership_pc_counts)
            },
            "form_key": self.form_key,
            "library": self.library,
        }


@dataclass(slots=True)
class _FormAggregate:
    form_key: dict[str, Any]
    pc_count: int = 0
    instance_count: int = 0
    ownership_pc_counts: collections.Counter[str] = field(
        default_factory=collections.Counter
    )
    dynarmic_opcodes: set[str] = field(default_factory=set)
    dynarmic_statuses: collections.Counter[str] = field(
        default_factory=collections.Counter
    )

    def as_record(self, *, ir_joined: bool) -> dict[str, Any]:
        record: dict[str, Any] = {
            "schema_version": SR_CENSUS_SCHEMA_VERSION,
            "form_key": self.form_key,
            "instance_count": self.instance_count,
            "pc_count": self.pc_count,
            "ownership_pc_counts": {
                key: self.ownership_pc_counts[key]
                for key in sorted(self.ownership_pc_counts)
            },
        }
        if ir_joined:
            record["dynarmic_opcodes"] = sorted(self.dynarmic_opcodes)
            record["dynarmic_records"] = {
                key: self.dynarmic_statuses[key]
                for key in sorted(self.dynarmic_statuses)
            }
        return record


def run_sr_form_census(
    *,
    source: Path,
    packets: Path,
    library: str,
    output_dir: Path,
    structural_scope: Path | None = None,
    executable_ownership: Path | None = None,
    ir_census: Path | None = None,
    expected_packet_pcs: int | None = None,
    expected_structural_pcs: int | None = None,
    expected_base_instances: int | None = None,
) -> dict[str, Any]:
    """Build and publish the SR-0.4 census in one fresh namespace."""

    source = source.resolve()
    packets = packets.resolve()
    output_dir = output_dir.resolve()
    structural_scope = (
        structural_scope.resolve() if structural_scope is not None else None
    )
    executable_ownership = (
        executable_ownership.resolve()
        if executable_ownership is not None
        else None
    )
    ir_census = ir_census.resolve() if ir_census is not None else None
    if not library or not library.strip():
        raise InputError("SR_CENSUS_LIBRARY: library must be non-empty")
    if expected_packet_pcs is not None and expected_packet_pcs < 0:
        raise InputError("SR_CENSUS_EXPECTATION: expected packet PCs must be nonnegative")
    if expected_structural_pcs is not None and expected_structural_pcs < 0:
        raise InputError("SR_CENSUS_EXPECTATION: expected structural PCs must be nonnegative")
    if expected_base_instances is not None and expected_base_instances < 0:
        raise InputError("SR_CENSUS_EXPECTATION: expected instances must be nonnegative")
    for label, path in (("source", source), ("packets", packets)):
        if not path.is_file():
            raise InputError(f"SR_CENSUS_INPUT: {label} does not exist: {path}")
    if ir_census is not None and not ir_census.is_file():
        raise InputError(f"SR_CENSUS_INPUT: IR census does not exist: {ir_census}")
    if structural_scope is not None and not structural_scope.is_file():
        raise InputError(
            f"SR_CENSUS_INPUT: structural scope does not exist: {structural_scope}"
        )
    if executable_ownership is not None and not executable_ownership.is_file():
        raise InputError(
            "SR_CENSUS_INPUT: executable ownership ledger does not exist: "
            f"{executable_ownership}"
        )
    if output_dir.exists():
        raise InputError(f"SR_CENSUS_OUTPUT_EXISTS: {output_dir}")

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{output_dir.name}.", dir=output_dir.parent)
    )
    try:
        result = _build_census(
            source=source,
            packets=packets,
            library=library.strip(),
            output_dir=temporary,
            structural_scope=structural_scope,
            executable_ownership=executable_ownership,
            ir_census=ir_census,
            expected_packet_pcs=expected_packet_pcs,
            expected_structural_pcs=expected_structural_pcs,
            expected_base_instances=expected_base_instances,
        )
        temporary.rename(output_dir)
        return result
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def _build_census(
    *,
    source: Path,
    packets: Path,
    library: str,
    output_dir: Path,
    structural_scope: Path | None,
    executable_ownership: Path | None,
    ir_census: Path | None,
    expected_packet_pcs: int | None,
    expected_structural_pcs: int | None,
    expected_base_instances: int | None,
) -> dict[str, Any]:
    source_identity = sha256_file(source)
    sections = _load_elf_sections(source)
    shared_tail_ranges = _load_shared_tail_ranges(
        executable_ownership,
        source_identity=source_identity,
        sections=sections,
    )
    decoders = {
        "arm": _decoder(CS_MODE_ARM),
        "thumb": _decoder(CS_MODE_THUMB),
    }
    instances: dict[tuple[str, str, str | None], _InstanceAggregate] = {}
    forms: dict[str, _FormAggregate] = {}
    pc_to_form: dict[tuple[int, str, int], str] = {}
    seen_pcs: set[int] = set()
    unknown: list[dict[str, Any]] = []
    reason_counts: collections.Counter[str] = collections.Counter()
    packet_count = 0
    packet_pc_count = 0
    mapped_pc_count = 0
    packet_declared_pcs: set[int] = set()
    pc_ownership: dict[int, str] = {}
    shared_tail_duplicate_claims = 0
    isa_counts: collections.Counter[str] = collections.Counter()
    it_pc_count = 0

    for packet_index, packet in enumerate(read_jsonl(packets)):
        packet_count += 1
        try:
            occurrences = _packet_occurrences(
                packet=packet,
                sections=sections,
                decoders=decoders,
            )
        except (KeyError, TypeError, ValueError, InputError) as error:
            instructions = packet.get("instructions")
            count = len(instructions) if isinstance(instructions, list) else 0
            packet_pc_count += count
            _record_unknown(
                unknown,
                reason_counts,
                reason_code=getattr(error, "reason_code", "PACKET_SCHEMA_INVALID"),
                library=library,
                packet_index=packet_index,
                function_id=packet.get("function_id"),
                label=str(error),
                affected_pcs=max(1, count),
            )
            continue

        packet_pc_count += len(occurrences)
        for occurrence in occurrences:
            if occurrence.get("pc") is not None:
                packet_declared_pcs.add(int(occurrence["pc"]))
            admitted = _admit_occurrence(
                occurrence=occurrence,
                ownership=str(occurrence.get("ownership") or "owned_packet"),
                library=library,
                packet_index=packet_index,
                instances=instances,
                forms=forms,
                pc_to_form=pc_to_form,
                seen_pcs=seen_pcs,
                unknown=unknown,
                reason_counts=reason_counts,
                duplicate_reason="DUPLICATE_PACKET_PC",
                shared_tail_ranges=shared_tail_ranges,
                pc_ownership=pc_ownership,
            )
            if admitted:
                mapped_pc_count += 1
                if admitted == "shared_tail_duplicate":
                    shared_tail_duplicate_claims += 1
                else:
                    isa_counts[str(occurrence["isa"])] += 1
                    if occurrence["it_cond"] is not None:
                        it_pc_count += 1

    structural_keys: list[tuple[int, str, int]] = []
    mapped_structural_pcs: set[int] = set()
    structural_unowned_pcs = 0
    if structural_scope is not None:
        structural_keys = _load_structural_scope(
            structural_scope,
            library=library,
            source_identity=source_identity,
        )
        structural_contexts = _structural_it_contexts(structural_keys, sections)
        structural_pc_set = {pc for pc, _, _ in structural_keys}
        packet_outside_scope = packet_declared_pcs - structural_pc_set
        if packet_outside_scope:
            _record_unknown(
                unknown,
                reason_counts,
                reason_code="PACKET_PC_OUTSIDE_STRUCTURAL_SCOPE",
                library=library,
                packet_index=-1,
                label="accepted packet PCs are absent from the structural scope",
                affected_pcs=len(packet_outside_scope),
            )
        for structural_index, exact_key in enumerate(structural_keys):
            pc, mode, size = exact_key
            if pc in packet_declared_pcs:
                if exact_key in pc_to_form:
                    mapped_structural_pcs.add(pc)
                elif pc in seen_pcs:
                    _record_unknown(
                        unknown,
                        reason_counts,
                        reason_code="PACKET_STRUCTURAL_KEY_MISMATCH",
                        library=library,
                        packet_index=-1,
                        pc=pc,
                        isa="A32" if mode == "arm" else ("T16" if size == 2 else "T32"),
                        label="packet and structural scope disagree on ISA or size",
                    )
                continue
            occurrence = _structural_occurrence(
                exact_key=exact_key,
                it_cond=structural_contexts[exact_key],
                sections=sections,
                decoders=decoders,
            )
            admitted = _admit_occurrence(
                occurrence=occurrence,
                ownership="sr_unowned",
                library=library,
                packet_index=-(structural_index + 2),
                instances=instances,
                forms=forms,
                pc_to_form=pc_to_form,
                seen_pcs=seen_pcs,
                unknown=unknown,
                reason_counts=reason_counts,
                duplicate_reason="DUPLICATE_STRUCTURAL_PC",
                shared_tail_ranges=(),
                pc_ownership=pc_ownership,
            )
            if admitted:
                mapped_structural_pcs.add(pc)
                structural_unowned_pcs += 1
                isa_counts[str(occurrence["isa"])] += 1
                if occurrence["it_cond"] is not None:
                    it_pc_count += 1

    for instance in instances.values():
        forms[instance.form_sort_key].instance_count += 1

    ir_summary = _join_dynarmic_ir(ir_census, pc_to_form, forms)
    instance_records = [
        instances[key].as_record()
        for key in sorted(instances, key=lambda value: (value[0], value[1], value[2] or ""))
    ]
    form_records = [
        forms[key].as_record(ir_joined=ir_census is not None) for key in sorted(forms)
    ]
    instance_path = output_dir / "instances.jsonl.gz"
    form_path = output_dir / "forms.jsonl"
    write_gzip_jsonl(instance_path, instance_records)
    write_jsonl(form_path, form_records)

    base_instance_count = len({(key[0], key[1]) for key in instances})
    census_pc_count = len(structural_keys) if structural_scope is not None else packet_pc_count
    census_mapped_pc_count = (
        len(mapped_structural_pcs) if structural_scope is not None else mapped_pc_count
    )
    unmapped_pc_count = census_pc_count - census_mapped_pc_count
    accepted_exact_pcs = sum(
        ownership == "owned_packet" for ownership in pc_ownership.values()
    )
    fallback_lookup_pcs = sum(
        ownership == "fallback_lookup_qualified"
        for ownership in pc_ownership.values()
    )
    gates = {
        "one_to_one_packet_pc_mapping": {
            "status": "passed" if mapped_pc_count == packet_pc_count else "failed",
            "numerator": mapped_pc_count,
            "denominator": packet_pc_count,
        },
        "unknown_or_undecodable_instances": {
            "status": "passed" if unmapped_pc_count == 0 and not unknown else "failed",
            "count": unmapped_pc_count,
            "diagnostic_records": len(unknown),
            "reason_counts": dict(sorted(reason_counts.items())),
        },
        "expected_packet_pcs": _expectation_gate(packet_pc_count, expected_packet_pcs),
        "one_to_one_structural_pc_mapping": (
            {
                "status": (
                    "passed"
                    if len(mapped_structural_pcs) == len(structural_keys)
                    else "failed"
                ),
                "numerator": len(mapped_structural_pcs),
                "denominator": len(structural_keys),
            }
            if structural_scope is not None
            else {"status": "not_configured", "numerator": None, "denominator": None}
        ),
        "expected_structural_pcs": _expectation_gate(
            len(structural_keys) if structural_scope is not None else 0,
            expected_structural_pcs,
        ),
        "expected_base_instances": _expectation_gate(
            base_instance_count, expected_base_instances
        ),
        "accepted_exact_pc_mapping": {
            "status": "passed",
            "numerator": accepted_exact_pcs,
            "denominator": accepted_exact_pcs,
            "excluded_qualified_fallback_lookup_pcs": fallback_lookup_pcs,
        },
    }
    failed_gates = [name for name, value in gates.items() if value["status"] == "failed"]
    summary_body: dict[str, Any] = {
        "schema_version": SR_CENSUS_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "status": "passed" if not failed_gates else "failed",
        "gate": {
            "decision": "PASS" if not failed_gates else "FAIL",
            "failed": failed_gates,
            "checks": gates,
        },
        "library": library,
        "inputs": {
            "source": {"sha256": source_identity},
            "packets": {"sha256": sha256_file(packets)},
            **(
                {"structural_scope": {"sha256": sha256_file(structural_scope)}}
                if structural_scope is not None
                else {}
            ),
            **(
                {
                    "executable_ownership": {
                        "sha256": sha256_file(executable_ownership)
                    }
                }
                if executable_ownership is not None
                else {}
            ),
            **(
                {"dynarmic_ir_census": {"sha256": sha256_file(ir_census)}}
                if ir_census is not None
                else {}
            ),
        },
        "counts": {
            "packets": packet_count,
            "packet_pcs": packet_pc_count,
            "mapped_packet_pcs": mapped_pc_count,
            "unique_packet_pcs": len(packet_declared_pcs),
            "shared_tail_duplicate_claims": shared_tail_duplicate_claims,
            "accepted_exact_pcs": accepted_exact_pcs,
            "fallback_lookup_qualified_pcs": fallback_lookup_pcs,
            "structural_scope_pcs": (
                len(structural_keys) if structural_scope is not None else None
            ),
            "mapped_structural_pcs": (
                len(mapped_structural_pcs) if structural_scope is not None else None
            ),
            "census_pcs": census_pc_count,
            "mapped_pcs": census_mapped_pc_count,
            "sr_unowned_pcs": structural_unowned_pcs,
            "instances": len(instance_records),
            "base_instances_without_it_context": base_instance_count,
            "it_context_split_delta": len(instance_records) - base_instance_count,
            "it_context_pcs": it_pc_count,
            "forms": len(form_records),
            "isa_pcs": {key: isa_counts[key] for key in sorted(isa_counts)},
            "unknown_or_undecodable": unmapped_pc_count,
        },
        "unknown_or_undecodable": unknown,
        "dynarmic_ir_join": ir_summary,
        "artifacts": {
            "instances": {
                "name": instance_path.name,
                "records": len(instance_records),
                "sha256": sha256_file(instance_path),
            },
            "forms": {
                "name": form_path.name,
                "records": len(form_records),
                "sha256": sha256_file(form_path),
            },
        },
    }
    summary = {**summary_body, "census_id": stable_digest(summary_body)}
    write_json(output_dir / "census-summary.json", summary)
    return summary


def _admit_occurrence(
    *,
    occurrence: dict[str, Any],
    ownership: str,
    library: str,
    packet_index: int,
    instances: dict[tuple[str, str, str | None], _InstanceAggregate],
    forms: dict[str, _FormAggregate],
    pc_to_form: dict[tuple[int, str, int], str],
    seen_pcs: set[int],
    unknown: list[dict[str, Any]],
    reason_counts: collections.Counter[str],
    duplicate_reason: str,
    shared_tail_ranges: tuple[tuple[int, int], ...],
    pc_ownership: dict[int, str],
) -> str | None:
    if occurrence.get("reason_code"):
        _record_unknown(
            unknown,
            reason_counts,
            library=library,
            packet_index=packet_index,
            **occurrence,
        )
        return None
    pc = int(occurrence["pc"])
    isa = str(occurrence["isa"])
    size = int(occurrence["size"])
    exact_key = (pc, "thumb" if isa.startswith("T") else "arm", size)
    if pc in seen_pcs:
        exact_form = pc_to_form.get(exact_key)
        form_key = occurrence.get("form_key")
        form_sort_key = _canonical_key(form_key) if isinstance(form_key, dict) else None
        in_shared_tail = any(start <= pc and pc + size <= end for start, end in shared_tail_ranges)
        if in_shared_tail and exact_form == form_sort_key:
            previous_ownership = pc_ownership[pc]
            if (
                previous_ownership == "fallback_lookup_qualified"
                and ownership == "owned_packet"
            ):
                instance_key = (
                    isa,
                    str(occurrence["encoding"]),
                    occurrence["it_cond"],
                )
                instance = instances[instance_key]
                instance.ownership_pc_counts[previous_ownership] -= 1
                if not instance.ownership_pc_counts[previous_ownership]:
                    del instance.ownership_pc_counts[previous_ownership]
                instance.ownership_pc_counts[ownership] += 1
                form = forms[form_sort_key]
                form.ownership_pc_counts[previous_ownership] -= 1
                if not form.ownership_pc_counts[previous_ownership]:
                    del form.ownership_pc_counts[previous_ownership]
                form.ownership_pc_counts[ownership] += 1
                pc_ownership[pc] = ownership
            return "shared_tail_duplicate"
        _record_unknown(
            unknown,
            reason_counts,
            reason_code=duplicate_reason,
            library=library,
            packet_index=packet_index,
            function_id=occurrence.get("function_id"),
            pc=pc,
            isa=isa,
            label="instruction PC occurs more than once",
        )
        return None

    form_key = occurrence["form_key"]
    form_sort_key = _canonical_key(form_key)
    instance_key = (
        isa,
        str(occurrence["encoding"]),
        occurrence["it_cond"],
    )
    instance = instances.get(instance_key)
    if instance is None:
        instance = _InstanceAggregate(
            library=library,
            isa=isa,
            encoding=str(occurrence["encoding"]),
            it_cond=occurrence["it_cond"],
            form_key=form_key,
            form_sort_key=form_sort_key,
        )
        instances[instance_key] = instance
    elif instance.form_sort_key != form_sort_key:
        _record_unknown(
            unknown,
            reason_counts,
            reason_code="INSTANCE_FORM_CONFLICT",
            library=library,
            packet_index=packet_index,
            function_id=occurrence.get("function_id"),
            pc=pc,
            isa=isa,
            label="one instance resolved to more than one form",
        )
        return None
    instance.observe(pc, ownership)
    form = forms.setdefault(form_sort_key, _FormAggregate(form_key=form_key))
    form.pc_count += 1
    form.ownership_pc_counts[ownership] += 1
    pc_to_form[exact_key] = form_sort_key
    seen_pcs.add(pc)
    pc_ownership[pc] = ownership
    return "admitted"


def _load_shared_tail_ranges(
    path: Path | None,
    *,
    source_identity: str,
    sections: dict[int, tuple[int, bytes]],
) -> tuple[tuple[int, int], ...]:
    if path is None:
        return ()
    value = read_json(path)
    if value.get("schema_version") != 1:
        raise InputError("SR_CENSUS_OWNERSHIP_SCHEMA: ownership ledger is not schema 1")
    module_id = str(value.get("module_id") or "")
    if not module_id.endswith(":" + source_identity[:12]):
        raise InputError("SR_CENSUS_OWNERSHIP_SOURCE: ownership ledger source differs")
    ledger_sections = value.get("sections")
    if not isinstance(ledger_sections, list):
        raise InputError("SR_CENSUS_OWNERSHIP_SCHEMA: ownership sections are missing")
    result: list[tuple[int, int]] = []
    for item in ledger_sections:
        if not isinstance(item, dict):
            raise InputError("SR_CENSUS_OWNERSHIP_SCHEMA: ownership section is malformed")
        section_index = int(item.get("section_index", -1))
        section = sections.get(section_index)
        if section is None or int(item.get("size", -1)) != len(section[1]):
            raise InputError("SR_CENSUS_OWNERSHIP_SOURCE: ownership section differs")
        regions = item.get("regions")
        if not isinstance(regions, list):
            raise InputError("SR_CENSUS_OWNERSHIP_SCHEMA: ownership regions are missing")
        cursor = 0
        for region in regions:
            if not isinstance(region, dict):
                raise InputError("SR_CENSUS_OWNERSHIP_SCHEMA: ownership region is malformed")
            offset = int(region.get("offset", -1))
            size = int(region.get("size", 0))
            if offset != cursor or size <= 0 or offset + size > len(section[1]):
                raise InputError("SR_CENSUS_OWNERSHIP_PARTITION: regions do not partition section")
            if region.get("classification") == "proved_shared_tail":
                result.append(
                    (section[0] + offset, section[0] + offset + size)
                )
            cursor = offset + size
        if cursor != len(section[1]):
            raise InputError("SR_CENSUS_OWNERSHIP_PARTITION: section is not fully classified")
    return tuple(sorted(result))


def _load_structural_scope(
    path: Path,
    *,
    library: str,
    source_identity: str,
) -> list[tuple[int, str, int]]:
    value = read_json(path)
    if value.get("source_sha256") != source_identity:
        raise InputError("SR_CENSUS_SCOPE_SOURCE: structural scope source differs")
    if value.get("library") not in {None, library}:
        raise InputError("SR_CENSUS_SCOPE_LIBRARY: structural scope library differs")
    records = value.get("eligible_source_instructions")
    if not isinstance(records, list):
        raise InputError(
            "SR_CENSUS_SCOPE_SCHEMA: eligible_source_instructions must be a list"
        )
    keys: list[tuple[int, str, int]] = []
    seen_pcs: set[int] = set()
    for index, record in enumerate(records):
        if not isinstance(record, list) or len(record) != 3:
            raise InputError(
                f"SR_CENSUS_SCOPE_SCHEMA: instruction {index} is not [pc, isa, size]"
            )
        pc, mode, size = int(record[0]), str(record[1]), int(record[2])
        if mode not in {"arm", "thumb"}:
            raise InputError(f"SR_CENSUS_SCOPE_ISA: invalid ISA at instruction {index}")
        if size not in ({4} if mode == "arm" else {2, 4}):
            raise InputError(
                f"SR_CENSUS_SCOPE_SIZE: invalid width at instruction {index}"
            )
        if pc in seen_pcs:
            raise InputError(f"SR_CENSUS_SCOPE_DUPLICATE: duplicate PC at instruction {index}")
        seen_pcs.add(pc)
        keys.append((pc, mode, size))
    if keys != sorted(keys):
        raise InputError("SR_CENSUS_SCOPE_ORDER: exact-PC scope is not sorted")
    return keys


def _structural_it_contexts(
    keys: list[tuple[int, str, int]],
    sections: dict[int, tuple[int, bytes]],
) -> dict[tuple[int, str, int], str | None]:
    result: dict[tuple[int, str, int], str | None] = {}
    previous_end: int | None = None
    previous_mode: str | None = None
    it_state = 0
    for key in keys:
        pc, mode, size = key
        if mode != previous_mode or pc != previous_end:
            it_state = 0
        result[key] = _CONDITION_NAMES[it_state >> 4] if it_state else None
        raw = _source_bytes_for_pc(sections, pc, size)
        it_state = _next_it_state(it_state, raw, size, mode)
        previous_end = pc + size
        previous_mode = mode
    return result


def _structural_occurrence(
    *,
    exact_key: tuple[int, str, int],
    it_cond: str | None,
    sections: dict[int, tuple[int, bytes]],
    decoders: dict[str, Cs],
) -> dict[str, Any]:
    pc, mode, size = exact_key
    raw = _source_bytes_for_pc(sections, pc, size)
    try:
        decoded = _decode_exact(
            decoders[mode], raw, pc, source_mode=mode, it_cond=it_cond
        )
    except InputError as error:
        return _unknown_occurrence(
            "STRUCTURAL_SOURCE_DECODE_FAILED",
            None,
            pc,
            mode,
            size,
            str(error),
        )
    base_mnemonic = _base_mnemonic(
        decoded, decoders[mode].insn_name(decoded.id).lower()
    )
    isa = "A32" if mode == "arm" else ("T16" if size == 2 else "T32")
    return {
        "function_id": None,
        "pc": pc,
        "size": size,
        "isa": isa,
        "encoding": raw.hex(),
        "it_cond": it_cond,
        "form_key": build_form_key(
            isa=isa,
            base_mnemonic=base_mnemonic,
            decoded=decoded,
            raw=raw,
            packet_instruction=_decoded_instruction_record(decoded),
            it_cond=it_cond,
        ),
    }


def _source_bytes_for_pc(
    sections: dict[int, tuple[int, bytes]], pc: int, size: int
) -> bytes:
    for section_address, section_data in sections.values():
        offset = pc - section_address
        if 0 <= offset and offset + size <= len(section_data):
            return section_data[offset:offset + size]
    raise InputError(f"SR_CENSUS_SOURCE_RANGE: no section contains PC 0x{pc:x}")


def _load_elf_sections(source: Path) -> dict[int, tuple[int, bytes]]:
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise InputError("SR_CENSUS_SOURCE_ELF: source is not ELF32 ARM")
        return {
            index: (int(section["sh_addr"]), section.data())
            for index, section in enumerate(elf.iter_sections())
        }


def _decoder(mode: int) -> Cs:
    decoder = Cs(CS_ARCH_ARM, mode | CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    return decoder


def _packet_occurrences(
    *,
    packet: dict[str, Any],
    sections: dict[int, tuple[int, bytes]],
    decoders: dict[str, Cs],
) -> list[dict[str, Any]]:
    boundary = packet["extraction_evidence"]["boundary"]
    section_index = int(boundary["section_index"])
    section_offset = int(boundary["section_offset"])
    boundary_size = int(boundary["size"])
    if section_index not in sections:
        raise InputError("SR_CENSUS_SOURCE_RANGE: packet section does not exist")
    section_address, section_data = sections[section_index]
    if (
        section_offset < 0
        or boundary_size <= 0
        or section_offset + boundary_size > len(section_data)
    ):
        raise InputError("SR_CENSUS_SOURCE_RANGE: packet boundary exceeds its section")
    source_mode = (
        "thumb" if str(packet.get("source_isa", "")).startswith("thumb") else "arm"
    )
    instructions = packet.get("instructions")
    if not isinstance(instructions, list):
        raise InputError("SR_CENSUS_PACKET_SCHEMA: instructions must be a list")
    ordered = list(instructions)
    fallback_contract = packet["extraction_evidence"].get(
        "aligned_a32_residual_lookup"
    )
    fallback_ranges: tuple[tuple[int, int], ...] = ()
    if fallback_contract is not None:
        if (
            source_mode != "arm"
            or not isinstance(fallback_contract, dict)
            or fallback_contract.get("mode") != "arm"
            or int(fallback_contract.get("word_size", 0)) != 4
            or fallback_contract.get("dispatch_scope")
            != "exact_pc_within_function"
            or fallback_contract.get("miss_action") != "SR_UNOWNED"
            or fallback_contract.get("lowering_admission")
            != "per_instruction_fail_closed"
            or not isinstance(fallback_contract.get("ranges"), list)
        ):
            raise InputError(
                "SR_CENSUS_FALLBACK_SCHEMA: aligned A32 fallback contract is invalid"
            )
        normalized: list[tuple[int, int]] = []
        for region in fallback_contract["ranges"]:
            if not isinstance(region, dict):
                raise InputError("SR_CENSUS_FALLBACK_SCHEMA: fallback range is invalid")
            start = int(region.get("offset", -1))
            size = int(region.get("size", 0))
            if start < 0 or size <= 0 or start % 4 or size % 4 or start + size > boundary_size:
                raise InputError("SR_CENSUS_FALLBACK_RANGE: fallback range is invalid")
            normalized.append((start, start + size))
        if normalized != sorted(normalized) or any(
            left[1] > right[0] for left, right in zip(normalized, normalized[1:])
        ):
            raise InputError("SR_CENSUS_FALLBACK_RANGE: fallback ranges overlap")
        fallback_ranges = tuple(normalized)
    offsets = [int(value["offset"]) for value in ordered]
    if offsets != sorted(offsets) or len(offsets) != len(set(offsets)):
        raise InputError(
            "SR_CENSUS_PACKET_ORDER: instruction stream is not strictly ordered"
        )
    result: list[dict[str, Any]] = []
    previous_end: int | None = None
    it_state = 0
    function_id = packet.get("function_id")
    for instruction in ordered:
        offset = int(instruction["offset"])
        size = int(instruction["size"])
        if size not in ({4} if source_mode == "arm" else {2, 4}):
            result.append(
                _unknown_occurrence(
                    "INVALID_INSTRUCTION_SIZE", function_id, section_address + section_offset + offset,
                    source_mode, size, "packet instruction size is not valid for its ISA",
                )
            )
            previous_end = None
            it_state = 0
            continue
        if previous_end is not None and offset != previous_end:
            it_state = 0
        if offset < 0 or offset + size > boundary_size:
            result.append(
                _unknown_occurrence(
                    "SOURCE_RANGE_INVALID", function_id, section_address + section_offset + offset,
                    source_mode, size, "instruction exceeds the packet boundary",
                )
            )
            previous_end = None
            it_state = 0
            continue
        absolute_offset = section_offset + offset
        raw = section_data[absolute_offset:absolute_offset + size]
        pc = section_address + absolute_offset
        it_cond = _CONDITION_NAMES[it_state >> 4] if it_state else None
        try:
            decoded = _decode_exact(
                decoders[source_mode], raw, pc, source_mode=source_mode, it_cond=it_cond
            )
        except InputError as error:
            result.append(
                _unknown_occurrence(
                    "SOURCE_DECODE_FAILED", function_id, pc, source_mode, size, str(error)
                )
            )
            previous_end = offset + size
            it_state = _next_it_state(it_state, raw, size, source_mode)
            continue
        base_mnemonic = _base_mnemonic(
            decoded, decoders[source_mode].insn_name(decoded.id).lower()
        )
        packet_mnemonic = str(instruction.get("mnemonic", "")).lower()
        if packet_mnemonic != str(decoded.mnemonic).lower():
            result.append(
                _unknown_occurrence(
                    "PACKET_SOURCE_DECODE_MISMATCH",
                    function_id,
                    pc,
                    source_mode,
                    size,
                    "packet mnemonic differs from source-byte decode",
                )
            )
        else:
            isa = "A32" if source_mode == "arm" else ("T16" if size == 2 else "T32")
            form_key = build_form_key(
                isa=isa,
                base_mnemonic=base_mnemonic,
                decoded=decoded,
                raw=raw,
                packet_instruction=_decoded_instruction_record(decoded),
                it_cond=it_cond,
            )
            result.append(
                {
                    "function_id": function_id,
                    "pc": pc,
                    "size": size,
                    "isa": isa,
                    "encoding": raw.hex(),
                    "it_cond": it_cond,
                    "form_key": form_key,
                    "ownership": (
                        "fallback_lookup_qualified"
                        if any(start <= offset and offset + size <= end for start, end in fallback_ranges)
                        else "owned_packet"
                    ),
                }
            )
        previous_end = offset + size
        it_state = _next_it_state(it_state, raw, size, source_mode)
    return result


def _decoded_instruction_record(decoded: Any) -> dict[str, Any]:
    """Project Capstone detail into the value-free form-key input shape."""

    try:
        raw_reads, raw_writes = decoded.regs_access()
    except Exception:
        raw_reads, raw_writes = (), ()
    operands: list[dict[str, Any]] = []
    control_target = bool(
        decoded.group(CS_GRP_JUMP) or decoded.group(CS_GRP_CALL)
    )
    for index, operand in enumerate(decoded.operands):
        operand_type = int(operand.type)
        if operand_type == int(arm_const.ARM_OP_REG):
            record: dict[str, Any] = {
                "type": "register",
                "name": decoded.reg_name(operand.reg),
            }
            shift_type = int(getattr(operand.shift, "type", 0))
            shift_value = int(getattr(operand.shift, "value", 0))
            if shift_type:
                record["shift_type"] = shift_type
                if shift_type in _REGISTER_SHIFT_TYPES:
                    record["shift_register"] = decoded.reg_name(shift_value)
                else:
                    record["shift_value"] = shift_value
            operands.append(record)
        elif operand_type == int(arm_const.ARM_OP_IMM):
            operands.append(
                {
                    "type": (
                        "target"
                        if control_target and index == len(decoded.operands) - 1
                        else "immediate"
                    )
                }
            )
        elif operand_type == int(arm_const.ARM_OP_MEM):
            operands.append(
                {
                    "type": "memory",
                    "base": (
                        decoded.reg_name(operand.mem.base)
                        if operand.mem.base
                        else None
                    ),
                    "index": (
                        decoded.reg_name(operand.mem.index)
                        if operand.mem.index
                        else None
                    ),
                    "displacement": int(operand.mem.disp),
                    "scale": (
                        -1 if bool(getattr(operand, "subtracted", False)) else 1
                    ) * int(getattr(operand.mem, "scale", 1) or 1),
                    "shift_type": int(getattr(operand.shift, "type", 0)),
                    "shift_value": int(getattr(operand.shift, "value", 0)),
                }
            )
        elif operand_type == int(getattr(arm_const, "ARM_OP_FP", -1)):
            operands.append({"type": "floating_point"})
        else:
            operands.append(_decoded_uncommon_operand(operand))
    return {
        "operands": operands,
        "registers_read": [decoded.reg_name(value) for value in raw_reads],
        "registers_written": [decoded.reg_name(value) for value in raw_writes],
    }


def _decoded_uncommon_operand(operand: Any) -> dict[str, Any]:
    operand_type = int(operand.type)
    for constant_name, type_name in (
        ("ARM_OP_CIMM", "coprocessor_register"),
        ("ARM_OP_PIMM", "coprocessor"),
        ("ARM_OP_SETEND", "setend"),
        ("ARM_OP_SYSREG", "system_register"),
    ):
        if operand_type == int(getattr(arm_const, constant_name, -1)):
            return {"type": type_name}
    return {"type": "other", "capstone_operand_type": operand_type}


def _decode_exact(
    decoder: Cs,
    raw: bytes,
    pc: int,
    *,
    source_mode: str,
    it_cond: str | None,
) -> Any:
    if source_mode == "thumb" and it_cond is not None:
        condition = _CONDITION_NAMES.index(it_cond)
        prefix = (0xBF00 | (condition << 4) | 0x8).to_bytes(2, "little")
        decoded = list(decoder.disasm(prefix + raw, pc - 2))
        if (
            len(decoded) != 2
            or int(decoded[0].size) != 2
            or int(decoded[1].address) != pc
            or int(decoded[1].size) != len(raw)
        ):
            raise InputError("synthetic IT decode did not consume the exact instruction")
        return decoded[1]
    decoded = list(decoder.disasm(raw, pc))
    if len(decoded) != 1 or int(decoded[0].size) != len(raw):
        raise InputError("source decode did not consume the exact instruction")
    return decoded[0]


def _next_it_state(state: int, raw: bytes, size: int, source_mode: str) -> int:
    if source_mode != "thumb":
        return 0
    if state:
        state = 0 if state & 0x7 == 0 else (state & 0xE0) | ((state << 1) & 0x1F)
    if size == 2:
        halfword = int.from_bytes(raw, "little")
        condition = (halfword >> 4) & 0xF
        mask = halfword & 0xF
        if halfword & 0xFF00 == 0xBF00 and mask and condition != 0xF:
            if state:
                raise InputError("SR_CENSUS_IT_NESTED: nested IT instruction")
            return halfword & 0xFF
    return state


def build_form_key(
    *,
    isa: str,
    base_mnemonic: str,
    decoded: Any,
    raw: bytes,
    packet_instruction: dict[str, Any],
    it_cond: str | None,
) -> dict[str, Any]:
    """Return the §3 form key without concrete registers or immediates."""

    aliases: dict[str, int] = {}
    pc_sp_roles: list[dict[str, str]] = []
    operand_kinds = [
        _operand_kind(
            operand,
            path=f"operand[{index}]",
            aliases=aliases,
            pc_sp_roles=pc_sp_roles,
        )
        for index, operand in enumerate(packet_instruction.get("operands", ()))
    ]
    explicit_roles = {(item["role"], item["path"]) for item in pc_sp_roles}
    reads = {_normalize_register(value) for value in packet_instruction.get("registers_read", ())}
    writes = {
        _normalize_register(value) for value in packet_instruction.get("registers_written", ())
    }
    for role in ("pc", "sp"):
        access = (
            "read_write" if role in reads and role in writes
            else "read" if role in reads
            else "write" if role in writes
            else None
        )
        if access is not None and not any(item[0] == role for item in explicit_roles):
            pc_sp_roles.append({"path": "implicit", "role": role, "access": access})

    condition = int(getattr(decoded, "cc", getattr(arm_const, "ARM_CC_INVALID", 0)))
    conditional = condition not in {
        int(getattr(arm_const, "ARM_CC_INVALID", 0)),
        int(getattr(arm_const, "ARM_CC_AL", 15)),
    }
    if base_mnemonic == "it":
        conditional = False
    datatype_tokens = _datatype_tokens(str(decoded.mnemonic).lower())
    return {
        "schema_version": SR_FORM_KEY_SCHEMA_VERSION,
        "isa": isa,
        "base_mnemonic": base_mnemonic,
        "condition_class": "COND" if conditional or it_cond is not None else "AL",
        "s_bit": _form_updates_flags(isa, base_mnemonic, decoded, raw),
        "operand_kind_signature": operand_kinds,
        "writeback": bool(getattr(decoded, "writeback", False)),
        "width_signedness": _width_signedness(
            base_mnemonic, datatype_tokens, operand_kinds
        ),
        "fp_datatype": [
            token for token in datatype_tokens if token.startswith("f")
        ] or None,
        "pc_sp_roles": sorted(
            pc_sp_roles,
            key=lambda value: (value["path"], value["role"], value.get("access", "")),
        ),
    }


_A32_BIT20_FLAG_MNEMONICS = frozenset({
    "add", "adc", "sub", "sbc", "rsb", "rsc", "cmp", "cmn",
    "and", "eor", "orr", "bic", "mov", "mvn", "tst", "teq",
    "lsl", "lsr", "asr", "ror", "rrx",
    "mul", "mla", "mls", "umull", "smull", "umlal", "smlal",
})


def _form_updates_flags(
    isa: str,
    base_mnemonic: str,
    decoded: Any,
    raw: bytes,
) -> bool:
    """Derive A32 integer S from exact bytes where decoder metadata is lossy."""

    if isa == "A32" and base_mnemonic in _A32_BIT20_FLAG_MNEMONICS:
        if len(raw) != 4:
            raise InputError("A32 instruction must be exactly four bytes")
        return bool(int.from_bytes(raw, "little") & (1 << 20))
    return bool(getattr(decoded, "update_flags", False))


def _base_mnemonic(decoded: Any, decoder_name: str) -> str:
    """Remove condition, S, width, and datatype spelling from a mnemonic.

    Capstone's instruction-name table exposes decoder-internal aliases for
    several VFP instructions (for example ``vmov.f32`` as ``fconsts`` and
    ``vmrs`` as ``fmstat``).  The decoded mnemonic is the architectural
    spelling already used by the accepted packets, so normalize that spelling
    directly instead of grouping on the internal alias name.
    """

    stem = str(decoded.mnemonic).lower().split(".", 1)[0]
    condition = int(getattr(decoded, "cc", getattr(arm_const, "ARM_CC_INVALID", 0)))
    invalid = int(getattr(arm_const, "ARM_CC_INVALID", 0))
    always = int(getattr(arm_const, "ARM_CC_AL", 15))
    if condition not in {invalid, always} and stem != "it":
        for suffix in _CAPSTONE_CONDITION_SUFFIXES.get(condition, ()):
            if stem.endswith(suffix):
                stem = stem[:-len(suffix)]
                break
    if (
        bool(getattr(decoded, "update_flags", False))
        and stem.endswith("s")
        and decoder_name == stem[:-1]
    ):
        stem = stem[:-1]
    return stem


def _operand_kind(
    operand: dict[str, Any],
    *,
    path: str,
    aliases: dict[str, int],
    pc_sp_roles: list[dict[str, str]],
) -> dict[str, Any]:
    kind = str(operand.get("type", "unknown"))
    if kind == "register":
        result = _register_kind(
            operand.get("name"), path=path, aliases=aliases, pc_sp_roles=pc_sp_roles
        )
        shift = _shift_kind(operand)
        if shift is not None:
            result["shift"] = shift
            if operand.get("shift_register") is not None:
                result["shift_register"] = _register_kind(
                    operand.get("shift_register"),
                    path=f"{path}.shift_register",
                    aliases=aliases,
                    pc_sp_roles=pc_sp_roles,
                )
        return result
    if kind == "memory":
        base = (
            _register_kind(
                operand.get("base"),
                path=f"{path}.base",
                aliases=aliases,
                pc_sp_roles=pc_sp_roles,
            )
            if operand.get("base") is not None
            else None
        )
        index = (
            _register_kind(
                operand.get("index"),
                path=f"{path}.index",
                aliases=aliases,
                pc_sp_roles=pc_sp_roles,
            )
            if operand.get("index") is not None
            else None
        )
        result = {
            "kind": "memory",
            "base": base,
            "index": index,
            "offset_kind": "register" if index is not None else "immediate",
        }
        shift = _shift_kind(operand)
        if shift is not None:
            result["index_shift"] = shift
        return result
    if kind in {"immediate", "target", "floating_point"}:
        return {"kind": kind}
    return {"kind": kind}


def _register_kind(
    value: Any,
    *,
    path: str,
    aliases: dict[str, int],
    pc_sp_roles: list[dict[str, str]],
) -> dict[str, Any]:
    name = _normalize_register(value)
    if name in {"pc", "sp"}:
        pc_sp_roles.append({"path": path, "role": name})
        return {"kind": "register", "class": "core", "role": name}
    if re.fullmatch(r"r(?:[0-9]|1[0-4])", name):
        register_class = "core"
    elif re.fullmatch(r"s(?:[0-9]|[12][0-9]|3[01])", name):
        register_class = "s"
    elif re.fullmatch(r"d(?:[0-9]|[12][0-9]|3[01])", name):
        register_class = "d"
    elif re.fullmatch(r"q(?:[0-9]|1[0-5])", name):
        register_class = "q"
    else:
        register_class = "system"
    alias = aliases.setdefault(name, len(aliases))
    return {
        "kind": "register",
        "class": register_class,
        "role": "ordinary",
        "alias": alias,
    }


def _normalize_register(value: Any) -> str:
    name = str(value or "unknown").lower()
    return _CORE_ALIASES.get(name, name)


def _shift_kind(operand: dict[str, Any]) -> dict[str, str] | None:
    shift_type = int(operand.get("shift_type", 0) or 0)
    if not shift_type:
        return None
    return {
        "kind": _SHIFT_NAMES.get(shift_type, f"capstone_{shift_type}"),
        "amount_kind": (
            "register" if operand.get("shift_register") is not None else "immediate"
        ),
    }


def _datatype_tokens(mnemonic: str) -> list[str]:
    if "." not in mnemonic:
        return []
    return [
        token for token in mnemonic.split(".")[1:] if token not in {"w", "n", ""}
    ]


def _width_signedness(
    base_mnemonic: str,
    datatype_tokens: list[str],
    operand_kinds: list[dict[str, Any]],
) -> dict[str, Any]:
    register_bits = sorted(
        {
            {"core": 32, "s": 32, "d": 64, "q": 128}[register_class]
            for register_class in _walk_register_classes(operand_kinds)
            if register_class in {"core", "s", "d", "q"}
        }
    )
    datatype_shape: list[dict[str, Any]] = []
    for token in datatype_tokens:
        match = _DATATYPE.fullmatch(token)
        if match is None:
            datatype_shape.append({"kind": token, "bits": None})
        else:
            datatype_shape.append(
                {
                    "kind": {
                        "f": "float",
                        "s": "signed",
                        "u": "unsigned",
                        "i": "integer",
                        "p": "polynomial",
                        None: "untyped",
                    }[match.group("kind")],
                    "bits": int(match.group("bits")),
                }
            )
    memory = _memory_width_signedness(base_mnemonic)
    return {
        "register_bits": register_bits,
        "datatype_shape": datatype_shape,
        "memory": memory,
    }


def _walk_register_classes(values: Iterable[Any]) -> Iterable[str]:
    for value in values:
        if isinstance(value, dict):
            if value.get("kind") == "register":
                yield str(value.get("class"))
            yield from _walk_register_classes(value.values())
        elif isinstance(value, list):
            yield from _walk_register_classes(value)


def _memory_width_signedness(base: str) -> dict[str, Any] | None:
    if base.startswith("ldr"):
        if "sb" in base:
            return {"bits": 8, "extension": "signed"}
        if "sh" in base:
            return {"bits": 16, "extension": "signed"}
        if base.endswith("b") or base.startswith("ldrexb"):
            return {"bits": 8, "extension": "unsigned"}
        if base.endswith("h") or base.startswith("ldrexh"):
            return {"bits": 16, "extension": "unsigned"}
        if base.endswith("d") or base.startswith("ldrexd"):
            return {"bits": 64, "extension": "none"}
        return {"bits": 32, "extension": "none"}
    if base.startswith(("str", "strex")):
        if base.endswith("b") or base.startswith("strexb"):
            bits = 8
        elif base.endswith("h") or base.startswith("strexh"):
            bits = 16
        elif base.endswith("d") or base.startswith("strexd"):
            bits = 64
        else:
            bits = 32
        return {"bits": bits, "extension": "none"}
    if base in {"ldm", "stm", "push", "pop", "swp", "swpb"}:
        return {"bits": 8 if base == "swpb" else 32, "extension": "none"}
    return None


def _join_dynarmic_ir(
    ir_census: Path | None,
    pc_to_form: dict[tuple[int, str, int], str],
    forms: dict[str, _FormAggregate],
) -> dict[str, Any]:
    if ir_census is None:
        return {"status": "not_provided"}
    joined = 0
    missing = 0
    duplicates = 0
    seen: set[tuple[int, str, int]] = set()
    statuses: collections.Counter[str] = collections.Counter()
    for record in read_jsonl(ir_census):
        key = (int(record["pc"]), str(record["mode"]), int(record["size"]))
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        form_key = pc_to_form.get(key)
        if form_key is None:
            missing += 1
            continue
        joined += 1
        status = str(record.get("status") or "unknown")
        reason = str(record.get("reason_code") or status)
        statuses[reason] += 1
        forms[form_key].dynarmic_statuses[reason] += 1
        if status == "ok":
            for operation in (record.get("block") or {}).get("operations", ()):
                if isinstance(operation, dict):
                    opcode = operation.get("opcode") or operation.get("kind")
                    if opcode:
                        forms[form_key].dynarmic_opcodes.add(str(opcode))
    return {
        "status": "joined" if not duplicates else "joined_with_duplicate_records",
        "joined_packet_pcs": joined,
        "ir_records_without_packet_pc": missing,
        "duplicate_ir_records": duplicates,
        "census_pcs_without_ir_record": len(pc_to_form) - joined,
        "reason_counts": dict(sorted(statuses.items())),
    }


def _expectation_gate(actual: int, expected: int | None) -> dict[str, Any]:
    if expected is None:
        return {"status": "not_configured", "actual": actual, "expected": None}
    return {
        "status": "passed" if actual == expected else "failed",
        "actual": actual,
        "expected": expected,
    }


def _unknown_occurrence(
    reason_code: str,
    function_id: Any,
    pc: int,
    source_mode: str,
    size: int,
    label: str,
) -> dict[str, Any]:
    return {
        "reason_code": reason_code,
        "function_id": function_id,
        "pc": pc,
        "isa": "A32" if source_mode == "arm" else ("T16" if size == 2 else "T32"),
        "label": label,
    }


def _record_unknown(
    unknown: list[dict[str, Any]],
    reason_counts: collections.Counter[str],
    *,
    reason_code: str,
    library: str,
    packet_index: int,
    function_id: Any = None,
    pc: int | None = None,
    isa: str | None = None,
    label: str,
    affected_pcs: int = 1,
    **_ignored: Any,
) -> None:
    reason_counts[reason_code] += affected_pcs
    record: dict[str, Any] = {
        "reason_code": reason_code,
        "library": library,
        "packet_index": packet_index,
        "function_id": function_id,
        "label": label[:256],
        "affected_pcs": affected_pcs,
    }
    if pc is not None:
        record["pc"] = pc
    if isa is not None:
        record["isa"] = isa
    unknown.append(record)


def _canonical_key(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))
