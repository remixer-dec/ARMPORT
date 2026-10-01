"""Fail-closed SR-G2 detection for unsupported ELF and runtime behavior."""

from __future__ import annotations

import copy
import posixpath
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import sha256_file, stable_digest


SR_UNSUPPORTED_SCHEMA: Final = "armport_sr_unsupported_features_v1"
PROT_WRITE: Final = 0x2
PROT_EXEC: Final = 0x4
_REPORT_DECISIONS: Final = {"PASS", "RUNTIME_GUARD_REQUIRED", "TRAP_REQUIRED"}
_RUNTIME_GUARDS: Final = {
    "arm32_dlopen",
    "guest_executable_write",
    "mprotect_prot_exec",
    "owned_entry_dispatch",
}

# This is a versioned extension contract, separate from the frozen SR-0.2
# semantic contract.  Adding G2 did not rewrite existing SR cache identities.
UNSUPPORTED_CLASSES: Final = {
    "SR_UNSUPPORTED_ELF_ABI": "input is not little-endian ELF32 ARM ET_DYN",
    "SR_UNSUPPORTED_ELF_TLS": "guest image contains PT_TLS",
    "SR_RUNTIME_CODE_GENERATION": "runtime mapping gains execute permission",
    "SR_UNTRANSLATED_ARM32_DLOPEN": "app-private ARM32 image was not translated together",
    "SR_SELF_MODIFYING_CODE": "guest writes to executable image bytes",
    "SR_UNOWNED_ENTRY": "ARM/Thumb control enters bytes outside the ownership ledger",
    "SR_ENTRY_ISA_MISMATCH": "entry ISA does not match the owned entry contract",
}


@dataclass(frozen=True, slots=True)
class AddressRange:
    start: int
    end: int
    label: str
    isa: str = "BOTH"

    def __post_init__(self) -> None:
        if (
            isinstance(self.start, bool)
            or isinstance(self.end, bool)
            or not isinstance(self.start, int)
            or not isinstance(self.end, int)
            or not (0 <= self.start < self.end <= 1 << 32)
        ):
            raise InputError("SR_G2_RANGE: invalid 32-bit address range")
        if not isinstance(self.label, str) or not self.label:
            raise InputError("SR_G2_RANGE: label is missing")
        if self.isa not in {"A32", "THUMB", "BOTH"}:
            raise InputError("SR_G2_RANGE: invalid ISA")

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def overlaps(self, start: int, end: int) -> bool:
        return start < self.end and self.start < end


def _finding(code: str, phase: str, label: str, **details: Any) -> dict[str, Any]:
    if code not in UNSUPPORTED_CLASSES:
        raise InputError(f"SR_G2_CLASS: unknown unsupported class {code}")
    return {
        "class": code,
        "phase": phase,
        "label": label,
        "action": "trap",
        "details": details,
    }


def scan_unsupported_elf(path: Path, *,
                         owned_code: Sequence[AddressRange] = ()) -> dict[str, Any]:
    """Inspect one guest ELF without treating mere guarded imports as failures."""

    findings: list[dict[str, Any]] = []
    guards: set[str] = {"guest_executable_write", "owned_entry_dispatch"}
    load_ranges: list[AddressRange] = []
    executable_ranges: list[AddressRange] = []
    _validate_owned_ranges(owned_code)
    if not path.is_file():
        raise InputError(f"SR_G2_ELF: input does not exist: {path}")
    source_sha256 = sha256_file(path)
    try:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            header_valid = (
                elf.elfclass == 32 and elf.little_endian and
                elf["e_machine"] == "EM_ARM" and elf["e_type"] == "ET_DYN"
            )
            if not header_valid:
                findings.append(_finding(
                    "SR_UNSUPPORTED_ELF_ABI", "census", "unsupported ELF ABI",
                    elf_class=elf.elfclass, little_endian=elf.little_endian,
                    machine=str(elf["e_machine"]), elf_type=str(elf["e_type"]),
                ))
            for index, segment in enumerate(elf.iter_segments()):
                kind = segment["p_type"]
                start = int(segment["p_vaddr"])
                end = start + int(segment["p_memsz"])
                if kind == "PT_TLS":
                    findings.append(_finding(
                        "SR_UNSUPPORTED_ELF_TLS", "census", "PT_TLS segment",
                        segment=index,
                    ))
                if kind != "PT_LOAD" or start == end:
                    continue
                flags = int(segment["p_flags"])
                region = AddressRange(start, end, f"PT_LOAD[{index}]")
                load_ranges.append(region)
                if flags & 0x1:
                    executable_ranges.append(region)
                    if flags & 0x2:
                        findings.append(_finding(
                            "SR_SELF_MODIFYING_CODE", "census",
                            "writable executable PT_LOAD", segment=index,
                        ))
            imports: set[str] = set()
            known_entries: list[tuple[str, int, str]] = []
            elf_entry = int(elf["e_entry"])
            if elf_entry:
                known_entries.append((
                    "<elf-entry>", elf_entry & ~1,
                    "THUMB" if elf_entry & 1 else "A32",
                ))
            dynamic_symbols = elf.get_section_by_name(".dynsym")
            if dynamic_symbols is not None:
                imports = {
                    symbol.name for symbol in dynamic_symbols.iter_symbols()
                    if symbol.name and symbol["st_shndx"] == "SHN_UNDEF"
                }
                for symbol in dynamic_symbols.iter_symbols():
                    value = int(symbol["st_value"])
                    if (
                        value
                        and symbol["st_shndx"] != "SHN_UNDEF"
                        and symbol["st_info"]["type"] == "STT_FUNC"
                    ):
                        isa = "THUMB" if value & 1 else "A32"
                        known_entries.append((
                            symbol.name or "<anonymous>", value & ~1, isa,
                        ))
            if owned_code:
                for symbol_name, address, isa in sorted(known_entries):
                    owners = [item for item in owned_code if item.contains(address)]
                    if not owners:
                        findings.append(_finding(
                            "SR_UNOWNED_ENTRY", "census",
                            "known ELF entry is outside owned bytes",
                            symbol=symbol_name, target=address, isa=isa,
                        ))
                    elif not any(item.isa in {"BOTH", isa} for item in owners):
                        findings.append(_finding(
                            "SR_ENTRY_ISA_MISMATCH", "census",
                            "known ELF entry ISA is not owned",
                            symbol=symbol_name, target=address, isa=isa,
                        ))
            if "mprotect" in imports:
                guards.add("mprotect_prot_exec")
            if "dlopen" in imports or "android_dlopen_ext" in imports:
                guards.add("arm32_dlopen")
            for section in elf.iter_sections():
                if not isinstance(section, DynamicSection):
                    continue
                for tag in section.iter_tags():
                    if tag.entry.d_tag == "DT_TEXTREL":
                        findings.append(_finding(
                            "SR_SELF_MODIFYING_CODE", "census", "DT_TEXTREL present",
                        ))
                    if tag.entry.d_tag == "DT_FLAGS" and int(tag.entry.d_val) & 0x4:
                        findings.append(_finding(
                            "SR_SELF_MODIFYING_CODE", "census", "DF_TEXTREL present",
                        ))
    except InputError:
        raise
    except Exception as failure:
        raise InputError(f"SR_G2_ELF: cannot parse {path}") from failure
    if sha256_file(path) != source_sha256:
        raise InputError("SR_G2_ELF: input changed during census")
    findings = _deduplicate_findings(findings)
    decision = "TRAP_REQUIRED" if findings else "RUNTIME_GUARD_REQUIRED" if guards else "PASS"
    report: dict[str, Any] = {
        "schema": SR_UNSUPPORTED_SCHEMA,
        "schema_version": 1,
        "report_kind": "elf_census",
        "source": path.name,
        "source_sha256": source_sha256,
        "owned_entry_contract": _serialized_ranges(owned_code),
        "decision": decision,
        "runtime_guards": sorted(guards),
        "finding_counts": dict(sorted(Counter(item["class"] for item in findings).items())),
        "findings": findings,
        "load_segments": len(load_ranges),
        "executable_segments": len(executable_ranges),
    }
    report["report_id"] = stable_digest(report)
    return report


def _deduplicate_findings(findings: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in findings:
        details = repr(sorted(dict(item.get("details", {})).items()))
        key = (str(item["class"]), str(item["phase"]), str(item["label"]), details)
        if key not in seen:
            result.append(copy.deepcopy(dict(item)))
            seen.add(key)
    return sorted(result, key=lambda item: (
        item["class"], item["phase"], item["label"], repr(item["details"]),
    ))


def _validate_owned_ranges(owned_code: Sequence[AddressRange]) -> None:
    if any(not isinstance(item, AddressRange) for item in owned_code):
        raise InputError("SR_G2_RANGE: owned code contains a malformed range")


def _serialized_ranges(ranges: Sequence[AddressRange]) -> list[dict[str, Any]]:
    return [
        {"start": item.start, "end": item.end, "label": item.label, "isa": item.isa}
        for item in sorted(ranges, key=lambda item: (
            item.start, item.end, item.label, item.isa,
        ))
    ]


def _ranges_from_records(value: Any, label: str) -> tuple[AddressRange, ...]:
    if not isinstance(value, list):
        raise InputError(f"SR_G2_REPORT: {label} is not a range list")
    result: list[AddressRange] = []
    try:
        for record in value:
            if not isinstance(record, Mapping) or set(record) != {
                "start", "end", "label", "isa",
            }:
                raise TypeError
            result.append(AddressRange(
                record["start"], record["end"], record["label"], record["isa"],
            ))
    except (InputError, KeyError, TypeError, ValueError) as failure:
        raise InputError(f"SR_G2_REPORT: {label} contains a malformed range") from failure
    if value != _serialized_ranges(result):
        raise InputError(f"SR_G2_REPORT: {label} is not canonical")
    return tuple(result)


class RuntimeUnsupportedDetector:
    """State-free event classifier used by thunks, dispatch, and write guards."""

    def __init__(self, *, translated_images: Iterable[str],
                 executable_ranges: Sequence[AddressRange],
                 owned_entries: Sequence[AddressRange],
                 system_library_roots: Sequence[str] = ("/system/", "/apex/", "/vendor/")):
        translated = tuple(translated_images)
        if any(not isinstance(item, str) or not PurePosixPath(item).name for item in translated):
            raise InputError("SR_G2_RUNTIME: translated image name is invalid")
        if any(not isinstance(item, AddressRange) for item in executable_ranges):
            raise InputError("SR_G2_RUNTIME: executable range is invalid")
        if any(not isinstance(item, AddressRange) for item in owned_entries):
            raise InputError("SR_G2_RUNTIME: owned entry range is invalid")
        if any(
            not isinstance(root, str)
            or not root.startswith("/")
            or not root.endswith("/")
            or posixpath.normpath(root) == "/"
            or f"{posixpath.normpath(root)}/" != root
            for root in system_library_roots
        ) or len(system_library_roots) != len(set(system_library_roots)):
            raise InputError("SR_G2_RUNTIME: system library root is invalid")
        self.translated_images = frozenset(PurePosixPath(item).name for item in translated)
        self.executable_ranges = tuple(executable_ranges)
        self.owned_entries = tuple(owned_entries)
        self.system_library_roots = tuple(system_library_roots)
        if not self.translated_images:
            raise InputError("SR_G2_RUNTIME: translated image set is empty")

    def contract(self) -> dict[str, Any]:
        """Return the complete deterministic runtime-guard replay contract."""

        return {
            "translated_images": sorted(self.translated_images),
            "executable_ranges": _serialized_ranges(self.executable_ranges),
            "owned_entries": _serialized_ranges(self.owned_entries),
            "system_library_roots": list(self.system_library_roots),
        }

    def observe(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        """Return the first finding for compatibility; use observe_all for gates."""

        findings = self.observe_all(event)
        return findings[0] if findings else None

    def observe_all(self, event: Mapping[str, Any]) -> list[dict[str, Any]]:
        kind = event.get("kind")
        if kind == "mprotect":
            return self._mprotect(event)
        if kind in {"dlopen", "android_dlopen_ext"}:
            finding = self._dlopen(event)
            return [] if finding is None else [finding]
        if kind == "memory_write":
            finding = self._memory_write(event)
            return [] if finding is None else [finding]
        if kind == "entry":
            finding = self._entry(event)
            return [] if finding is None else [finding]
        raise InputError(f"SR_G2_RUNTIME: unsupported event kind {kind!r}")

    def enforce(self, event: Mapping[str, Any]) -> None:
        """Raise the runtime trap consumed by thunks, dispatch, and write guards."""

        findings = self.observe_all(event)
        if findings:
            raise UnsupportedFeatureTrap(findings)

    def _mprotect(self, event: Mapping[str, Any]) -> list[dict[str, Any]]:
        start, end = _event_range(event)
        old_prot = _integer(event, "old_prot")
        new_prot = _integer(event, "new_prot")
        findings: list[dict[str, Any]] = []
        if new_prot & PROT_EXEC and not old_prot & PROT_EXEC:
            findings.append(_finding(
                "SR_RUNTIME_CODE_GENERATION", "runtime", "mprotect added PROT_EXEC",
                start=start, end=end,
            ))
        if new_prot & PROT_EXEC and new_prot & PROT_WRITE:
            findings.append(_finding(
                "SR_SELF_MODIFYING_CODE", "runtime",
                "mprotect requested writable executable memory",
                start=start, end=end,
            ))
        return findings

    def _dlopen(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        path_value = event.get("path")
        elf_class = event.get("elf_class")
        if not isinstance(path_value, str) or not path_value or "\x00" in path_value:
            raise InputError("SR_G2_RUNTIME: dlopen path is missing")
        if elf_class not in {None, 32, 64}:
            raise InputError("SR_G2_RUNTIME: invalid dlopen ELF class")
        normalized = posixpath.normpath(path_value)
        path = PurePosixPath(normalized)
        is_system = any(normalized.startswith(root) for root in self.system_library_roots)
        # An app-private .so with no class observation is not allowed through:
        # the loader hook must prove it is non-ARM32 or name a translated image.
        if elf_class in {None, 32} and path.name not in self.translated_images and not is_system:
            return _finding(
                "SR_UNTRANSLATED_ARM32_DLOPEN", "runtime",
                "app-private ARM32 dlopen target is outside translated set",
                library=path.name,
            )
        return None

    def _memory_write(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        start, end = _event_range(event)
        if not self.executable_ranges:
            raise InputError("SR_G2_RUNTIME: executable ranges are required for write events")
        if any(item.overlaps(start, end) for item in self.executable_ranges):
            return _finding(
                "SR_SELF_MODIFYING_CODE", "runtime", "write overlaps guest executable bytes",
                start=start, end=end,
            )
        return None

    def _entry(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        target = _guest_address(event, "target")
        isa = event.get("isa")
        if isa not in {"A32", "THUMB"}:
            raise InputError("SR_G2_RUNTIME: entry ISA is invalid")
        encoded_thumb = bool(target & 1)
        if encoded_thumb != (isa == "THUMB"):
            return _finding(
                "SR_ENTRY_ISA_MISMATCH", "runtime",
                "control target state bit disagrees with entry ISA",
                target=target, isa=isa,
            )
        address = target & ~1 if encoded_thumb else target
        owners = [item for item in self.owned_entries if item.contains(address)]
        if not owners:
            return _finding(
                "SR_UNOWNED_ENTRY", "runtime", "control target is outside owned bytes",
                target=address, isa=isa,
            )
        if not any(item.isa in {"BOTH", isa} for item in owners):
            return _finding(
                "SR_ENTRY_ISA_MISMATCH", "runtime", "control target ISA is not owned",
                target=address, isa=isa,
            )
        alignment = 4 if isa == "A32" else 2
        if address % alignment:
            return _finding(
                "SR_UNOWNED_ENTRY", "runtime", "control target is not instruction aligned",
                target=address, isa=isa,
            )
        return None


class UnsupportedFeatureTrap(RuntimeError):
    """An explicit, structured SR-G2 runtime trap."""

    def __init__(self, findings: Sequence[Mapping[str, Any]]):
        self.findings = tuple(copy.deepcopy(dict(item)) for item in findings)
        classes = ",".join(str(item["class"]) for item in self.findings)
        super().__init__(f"SR_G2_TRAP: {classes}")


def _integer(event: Mapping[str, Any], key: str) -> int:
    value = event.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise InputError(f"SR_G2_RUNTIME: {key} must be a nonnegative integer")
    return value


def _guest_address(event: Mapping[str, Any], key: str) -> int:
    value = _integer(event, key)
    if value >= 1 << 32:
        raise InputError(f"SR_G2_RUNTIME: {key} is outside the guest address space")
    return value


def _event_range(event: Mapping[str, Any]) -> tuple[int, int]:
    start = _guest_address(event, "address")
    size = _integer(event, "size")
    end = start + size
    if size == 0 or end > 1 << 32:
        raise InputError("SR_G2_RUNTIME: event range is invalid")
    return start, end


def runtime_unsupported_report(
    detector: RuntimeUnsupportedDetector,
    events: Iterable[Mapping[str, Any]],
    *,
    source: str,
    source_sha256: str,
) -> dict[str, Any]:
    """Classify a complete runtime event stream into one replayable report."""

    if not source or not _is_sha256(source_sha256):
        raise InputError("SR_G2_RUNTIME_REPORT: source identity is invalid")
    findings: list[dict[str, Any]] = []
    event_count = 0
    for event_count, event in enumerate(events, 1):
        if not isinstance(event, Mapping):
            raise InputError("SR_G2_RUNTIME: event is not an object")
        for finding in detector.observe_all(event):
            item = copy.deepcopy(finding)
            item["details"]["event_index"] = event_count - 1
            findings.append(item)
    report: dict[str, Any] = {
        "schema": SR_UNSUPPORTED_SCHEMA,
        "schema_version": 1,
        "report_kind": "runtime_events",
        "source": source,
        "source_sha256": source_sha256,
        "runtime_contract": detector.contract(),
        "decision": "TRAP_REQUIRED" if findings else "PASS",
        "runtime_guards": [],
        "event_count": event_count,
        "finding_counts": dict(sorted(Counter(
            item["class"] for item in findings
        ).items())),
        "findings": findings,
    }
    report["report_id"] = stable_digest(report)
    return report


def _is_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def validate_unsupported_report(report: Mapping[str, Any]) -> None:
    if report.get("schema") != SR_UNSUPPORTED_SCHEMA or report.get("schema_version") != 1:
        raise InputError("SR_G2_REPORT: invalid schema")
    if report.get("report_kind") not in {"elf_census", "runtime_events"}:
        raise InputError("SR_G2_REPORT: invalid report kind")
    if not isinstance(report.get("source"), str) or not report.get("source"):
        raise InputError("SR_G2_REPORT: source is missing")
    if not _is_sha256(report.get("source_sha256")):
        raise InputError("SR_G2_REPORT: source identity is invalid")
    body = {key: copy.deepcopy(value) for key, value in report.items() if key != "report_id"}
    if report.get("report_id") != stable_digest(body):
        raise InputError("SR_G2_REPORT: identity differs")
    findings = report.get("findings")
    guards = report.get("runtime_guards")
    counts = report.get("finding_counts")
    if (
        not isinstance(findings, list)
        or not isinstance(guards, list)
        or not isinstance(counts, dict)
    ):
        raise InputError("SR_G2_REPORT: malformed findings or guards")
    if any(item not in _RUNTIME_GUARDS for item in guards) or guards != sorted(set(guards)):
        raise InputError("SR_G2_REPORT: invalid runtime guard")
    for finding in findings:
        if (
            not isinstance(finding, Mapping)
            or finding.get("class") not in UNSUPPORTED_CLASSES
            or finding.get("phase") not in {"census", "runtime"}
            or finding.get("action") != "trap"
            or not isinstance(finding.get("label"), str)
            or not isinstance(finding.get("details"), Mapping)
        ):
            raise InputError("SR_G2_REPORT: finding does not fail closed")
        expected_phase = "census" if report["report_kind"] == "elf_census" else "runtime"
        if finding["phase"] != expected_phase:
            raise InputError("SR_G2_REPORT: finding phase differs")
    expected_counts = dict(sorted(Counter(item["class"] for item in findings).items()))
    if counts != expected_counts:
        raise InputError("SR_G2_REPORT: finding counts differ")
    expected_decision = (
        "TRAP_REQUIRED" if findings else "RUNTIME_GUARD_REQUIRED" if guards else "PASS"
    )
    if (
        report.get("decision") not in _REPORT_DECISIONS
        or report.get("decision") != expected_decision
    ):
        raise InputError("SR_G2_REPORT: decision differs")
    if report["report_kind"] == "runtime_events":
        contract = report.get("runtime_contract")
        if (
            guards
            or not isinstance(report.get("event_count"), int)
            or isinstance(report.get("event_count"), bool)
            or report["event_count"] < 0
            or not isinstance(contract, Mapping)
            or set(contract) != {
                "translated_images", "executable_ranges", "owned_entries",
                "system_library_roots",
            }
        ):
            raise InputError("SR_G2_REPORT: malformed runtime report")
        translated = contract["translated_images"]
        roots = contract["system_library_roots"]
        if (
            not isinstance(translated, list)
            or not all(isinstance(item, str) for item in translated)
            or translated != sorted(set(translated))
            or not isinstance(roots, list)
            or not all(isinstance(item, str) for item in roots)
        ):
            raise InputError("SR_G2_REPORT: malformed runtime contract")
        reconstructed = RuntimeUnsupportedDetector(
            translated_images=translated,
            executable_ranges=_ranges_from_records(
                contract["executable_ranges"], "runtime executable ranges"
            ),
            owned_entries=_ranges_from_records(
                contract["owned_entries"], "runtime owned entries"
            ),
            system_library_roots=roots,
        )
        if reconstructed.contract() != contract:
            raise InputError("SR_G2_REPORT: runtime contract is not canonical")
    elif (
        not isinstance(report.get("owned_entry_contract"), list)
        or not isinstance(report.get("load_segments"), int)
        or isinstance(report.get("load_segments"), bool)
        or report["load_segments"] < 0
        or not isinstance(report.get("executable_segments"), int)
        or isinstance(report.get("executable_segments"), bool)
        or report["executable_segments"] < 0
    ):
        raise InputError("SR_G2_REPORT: malformed ELF census report")
    else:
        _ranges_from_records(report["owned_entry_contract"], "owned entry contract")
