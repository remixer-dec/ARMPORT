"""SR-C2 Android-loader dump ABI, worker client, and independent comparison."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import struct
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .errors import InputError
from .io import read_json, stable_digest


SR_LOADER_PROFILE: Final = "a32_loader_dump_v1"
SR_LOADER_ABI_VERSION: Final = 1
SR_LOADER_SEMANTICS_VERSION: Final = 2
SR_LOADER_HTTP_MAX_RESPONSE_BYTES: Final = 8 * 1024 * 1024
SR_LOADER_MAX_OUTPUT_BYTES: Final = (SR_LOADER_HTTP_MAX_RESPONSE_BYTES - 16 * 1024) // 2
SR_LOADER_INPUT_MAGIC: Final = 0x31444C53
SR_LOADER_OUTPUT_MAGIC: Final = 0x314F4C53
SR_LOADER_OK: Final = 0
SR_LOADER_IN_RELRO: Final = 1 << 0
SR_LOADER_EXPECTED_MATCH: Final = 1 << 1
SR_LOADER_DLSYM_FOUND: Final = 1 << 2
SR_LOADER_DLSYM_MATCH: Final = 1 << 3
SR_LOADER_DLADDR_FOUND: Final = 1 << 4
SR_LOADER_DLADDR_SYMBOL_MATCH: Final = 1 << 5
SR_LOADER_CONSTRUCTOR_WRITE: Final = 1 << 6
SR_LOADER_WEAK_ABSENT: Final = 1 << 7
SR_LOADER_EXTERNAL_PROVIDER: Final = 0xFFFF_FFFF
SR_LOADER_IMAGE_NAMES: Final = ("libfmodex.so", "libMBExpMobile.so")
SR_LOADER_STATUS_NAMES: Final = {
    0: "OK",
    1: "INPUT_INVALID",
    2: "IMAGE_MISMATCH",
    3: "ELF_UNSUPPORTED",
    4: "DLOPEN_FAILED",
    5: "IMAGE_NOT_FOUND",
    6: "SYMBOL_UNRESOLVED",
    7: "OUTPUT_LIMIT",
    8: "INTERNAL_ERROR",
}
SR_LOADER_TYPE_NAMES: Final = {
    2: "R_ARM_ABS32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE",
}

_INPUT_HEADER = struct.Struct("<12I")
_IMAGE_REQUEST = struct.Struct("<48s32sII")
_OUTPUT_HEADER = struct.Struct("<12IQ4I")
_IMAGE_RESULT = struct.Struct("<48s32s10I")
_RELOCATION_RESULT = struct.Struct("<12I160s48s")

if (
    _INPUT_HEADER.size != 48
    or _IMAGE_REQUEST.size != 88
    or _OUTPUT_HEADER.size != 72
    or _IMAGE_RESULT.size != 120
    or _RELOCATION_RESULT.size != 256
):
    raise RuntimeError("SR loader oracle ABI layout drift")


@dataclass(frozen=True, slots=True)
class LoaderImageResult:
    name: str
    image_sha256: bytes
    load_bias: int
    vaddr_low: int
    vaddr_high: int
    relro_rva: int
    relro_size: int
    relocation_first: int
    relocation_count: int
    relro_offset: int
    relro_bytes: int
    constructor_writes: int


@dataclass(frozen=True, slots=True)
class LoaderRelocationResult:
    image_index: int
    relocation_type: int
    target_rva: int
    source_addend: int
    loaded_word: int
    expected_word: int
    symbol_index: int
    symbol_value: int
    resolution_flags: int
    provider_image_index: int
    provider_rva: int
    provider_symbol_rva: int
    symbol_name: str
    provider_name: str


@dataclass(frozen=True, slots=True)
class LoaderOracleResult:
    status: int
    status_detail: int
    elapsed_nanoseconds: int
    images: tuple[LoaderImageResult, ...]
    relocations: tuple[LoaderRelocationResult, ...]
    relro: bytes
    raw: bytes


def _fixed(value: bytes, label: str) -> str:
    try:
        end = value.index(0)
        text = value[:end].decode("ascii")
    except (ValueError, UnicodeDecodeError) as failure:
        raise InputError(f"SR_LOADER_OUTPUT: malformed {label}") from failure
    if not text or not re.fullmatch(r"[A-Za-z0-9_+.@-]+", text):
        raise InputError(f"SR_LOADER_OUTPUT: invalid {label}")
    return text


def encode_loader_request(
    images: dict[str, Path], *, max_output_bytes: int = SR_LOADER_MAX_OUTPUT_BYTES,
) -> bytes:
    if tuple(images) != SR_LOADER_IMAGE_NAMES:
        raise InputError("SR_LOADER_INPUT: images must be dependency ordered fmodex then MBExp")
    if not _OUTPUT_HEADER.size <= max_output_bytes <= SR_LOADER_MAX_OUTPUT_BYTES:
        raise InputError("SR_LOADER_INPUT: output limit is invalid")
    records = bytearray()
    for name, path in images.items():
        data = path.read_bytes()
        if not data or len(data) > 0xFFFF_FFFF:
            raise InputError(f"SR_LOADER_INPUT: {name} has an invalid size")
        encoded = name.encode("ascii")
        records.extend(_IMAGE_REQUEST.pack(
            encoded + bytes(48 - len(encoded)), hashlib.sha256(data).digest(), len(data), 0,
        ))
    total = _INPUT_HEADER.size + len(records)
    header = _INPUT_HEADER.pack(
        SR_LOADER_INPUT_MAGIC, SR_LOADER_ABI_VERSION, _INPUT_HEADER.size, total,
        SR_LOADER_SEMANTICS_VERSION, len(images), _INPUT_HEADER.size,
        max_output_bytes, 0, 0, 0, 0,
    )
    return header + records


def parse_loader_output(raw: bytes) -> LoaderOracleResult:
    if len(raw) > SR_LOADER_MAX_OUTPUT_BYTES:
        raise InputError("SR_LOADER_OUTPUT: result exceeds its transport limit")
    if len(raw) < _OUTPUT_HEADER.size:
        raise InputError("SR_LOADER_OUTPUT: header is truncated")
    values = _OUTPUT_HEADER.unpack_from(raw)
    (
        magic, version, header_size, total_size, status, detail,
        image_count, images_offset, relocation_count, relocations_offset,
        relro_bytes, relro_offset, elapsed, *reserved,
    ) = values
    if (
        magic != SR_LOADER_OUTPUT_MAGIC
        or version != SR_LOADER_ABI_VERSION
        or header_size != _OUTPUT_HEADER.size
        or total_size != len(raw)
        or status not in SR_LOADER_STATUS_NAMES
        or any(reserved)
    ):
        raise InputError("SR_LOADER_OUTPUT: header binding is invalid")
    if status != SR_LOADER_OK:
        if (
            image_count or relocation_count or relro_bytes
            or images_offset != _OUTPUT_HEADER.size
            or relocations_offset != _OUTPUT_HEADER.size
            or relro_offset != _OUTPUT_HEADER.size
            or len(raw) != _OUTPUT_HEADER.size
        ):
            raise InputError("SR_LOADER_OUTPUT: rejected result carries evidence")
        return LoaderOracleResult(status, detail, elapsed, (), (), b"", raw)
    expected_relocations = images_offset + image_count * _IMAGE_RESULT.size
    expected_relro = relocations_offset + relocation_count * _RELOCATION_RESULT.size
    if (
        image_count != len(SR_LOADER_IMAGE_NAMES)
        or images_offset != _OUTPUT_HEADER.size
        or relocations_offset != expected_relocations
        or relro_offset != expected_relro
        or relro_offset + relro_bytes != len(raw)
    ):
        raise InputError("SR_LOADER_OUTPUT: table layout is invalid")
    images: list[LoaderImageResult] = []
    next_relocation = 0
    next_relro = 0
    for index in range(image_count):
        item = _IMAGE_RESULT.unpack_from(raw, images_offset + index * _IMAGE_RESULT.size)
        name = _fixed(item[0], "image name")
        if name != SR_LOADER_IMAGE_NAMES[index]:
            raise InputError("SR_LOADER_OUTPUT: image order is invalid")
        result = LoaderImageResult(name, item[1], *item[2:])
        if (
            result.vaddr_high <= result.vaddr_low
            or result.load_bias + result.vaddr_high > 0xFFFF_FFFF
            or result.relro_rva < result.vaddr_low
            or result.relro_rva + result.relro_size > result.vaddr_high
            or result.relro_size != result.relro_bytes
            or result.relro_offset != next_relro
            or result.relro_offset + result.relro_bytes > relro_bytes
            or result.relocation_first != next_relocation
            or result.relocation_first + result.relocation_count > relocation_count
        ):
            raise InputError("SR_LOADER_OUTPUT: image range is invalid")
        images.append(result)
        next_relocation += result.relocation_count
        next_relro += result.relro_bytes
    if next_relocation != relocation_count or next_relro != relro_bytes:
        raise InputError("SR_LOADER_OUTPUT: image coverage is incomplete")
    relocations: list[LoaderRelocationResult] = []
    seen: set[tuple[int, int]] = set()
    for index in range(relocation_count):
        item = _RELOCATION_RESULT.unpack_from(
            raw, relocations_offset + index * _RELOCATION_RESULT.size,
        )
        result = LoaderRelocationResult(
            *item[:12],
            _fixed(item[12], "symbol name") if any(item[12]) else "",
            _fixed(item[13], "provider name") if any(item[13]) else "",
        )
        key = (result.image_index, result.target_rva)
        known_flags = (
            SR_LOADER_IN_RELRO | SR_LOADER_EXPECTED_MATCH | SR_LOADER_DLSYM_FOUND
            | SR_LOADER_DLSYM_MATCH | SR_LOADER_DLADDR_FOUND
            | SR_LOADER_DLADDR_SYMBOL_MATCH | SR_LOADER_CONSTRUCTOR_WRITE
            | SR_LOADER_WEAK_ABSENT
        )
        relative = result.relocation_type == 23
        image = images[result.image_index] if result.image_index < image_count else None
        if (
            result.image_index >= image_count
            or result.relocation_type not in SR_LOADER_TYPE_NAMES
            or key in seen
            or result.resolution_flags & ~known_flags
            or result.target_rva & 3
            or image is None
            or not image.vaddr_low <= result.target_rva <= image.vaddr_high - 4
            or relative and (result.symbol_name != "" or result.symbol_index != 0)
            or not relative and (not result.symbol_name or result.symbol_index == 0)
            or bool(result.resolution_flags & SR_LOADER_EXPECTED_MATCH)
                != (result.loaded_word == result.expected_word)
            or bool(result.resolution_flags & SR_LOADER_IN_RELRO) != (
                image.relro_rva <= result.target_rva <=
                image.relro_rva + image.relro_size - 4
            )
            or bool(result.resolution_flags & SR_LOADER_CONSTRUCTOR_WRITE) != (
                not bool(result.resolution_flags & SR_LOADER_IN_RELRO)
                and result.loaded_word != result.expected_word
            )
            or bool(result.resolution_flags & SR_LOADER_WEAK_ABSENT)
                and result.expected_word != 0
            or bool(result.resolution_flags & SR_LOADER_WEAK_ABSENT)
                and bool(result.resolution_flags & SR_LOADER_DLSYM_FOUND)
            or bool(result.resolution_flags & SR_LOADER_DLSYM_MATCH)
                and not bool(result.resolution_flags & SR_LOADER_DLSYM_FOUND)
            or bool(result.resolution_flags & SR_LOADER_DLADDR_SYMBOL_MATCH)
                and not bool(result.resolution_flags & SR_LOADER_DLADDR_FOUND)
            or (
                result.provider_image_index != SR_LOADER_EXTERNAL_PROVIDER
                and result.provider_image_index >= image_count
            )
            or (
                result.provider_image_index == SR_LOADER_EXTERNAL_PROVIDER
                and result.provider_rva != 0
            )
        ):
            raise InputError("SR_LOADER_OUTPUT: relocation record is invalid")
        if result.provider_image_index != SR_LOADER_EXTERNAL_PROVIDER:
            provider = images[result.provider_image_index]
            canonical = result.expected_word & ~1
            if (
                not provider.load_bias + provider.vaddr_low <= canonical
                    < provider.load_bias + provider.vaddr_high
                or result.provider_rva != (result.expected_word - provider.load_bias) & 0xFFFF_FFFF
            ):
                raise InputError("SR_LOADER_OUTPUT: relocation provider is invalid")
        seen.add(key)
        relocations.append(result)
    for index, image in enumerate(images):
        subset = relocations[
            image.relocation_first:image.relocation_first + image.relocation_count
        ]
        if any(item.image_index != index for item in subset):
            raise InputError("SR_LOADER_OUTPUT: relocation ownership is invalid")
    return LoaderOracleResult(
        status, detail, elapsed, tuple(images), tuple(relocations), raw[relro_offset:], raw,
    )


def _load_audit(path: Path) -> dict[int, dict[str, object]]:
    result: dict[int, dict[str, object]] = {}
    with gzip.open(path, "rt", encoding="utf-8") as source:
        for line in source:
            record = json.loads(line)
            offset = record.get("offset")
            if not isinstance(offset, int) or offset in result:
                raise InputError("SR_LOADER_GATE: relocation audit has duplicate/invalid offsets")
            result[offset] = record
    return result


def expected_loader_output_bytes(prelinked_dir: Path) -> int:
    """Compute the exact fixed-record output size from frozen C2 artifacts."""
    relocation_count = 0
    relro_bytes = 0
    for name in SR_LOADER_IMAGE_NAMES:
        manifest = read_json(prelinked_dir / f"{name}.srimg.json")
        relro = manifest.get("relro")
        if manifest.get("library") != name or not isinstance(relro, dict):
            raise InputError(f"SR_LOADER_GATE: invalid prelink manifest for {name}")
        size = relro.get("size")
        if not isinstance(size, int) or size <= 0:
            raise InputError(f"SR_LOADER_GATE: invalid RELRO size for {name}")
        relro_bytes += size
        relocation_count += len(_load_audit(
            prelinked_dir / f"{name}.relocations.jsonl.gz",
        ))
    total = (
        _OUTPUT_HEADER.size
        + len(SR_LOADER_IMAGE_NAMES) * _IMAGE_RESULT.size
        + relocation_count * _RELOCATION_RESULT.size
        + relro_bytes
    )
    if total > SR_LOADER_MAX_OUTPUT_BYTES:
        raise InputError(
            "SR_LOADER_GATE: frozen output exceeds the transport-safe result limit",
        )
    return total


def compare_loader_result(
    result: LoaderOracleResult,
    *,
    product_images: dict[str, Path],
    prelinked_dir: Path,
) -> dict[str, object]:
    reasons: list[str] = []
    if result.status != SR_LOADER_OK:
        return {
            "schema_version": 1,
            "decision": "FAIL",
            "reasons": [f"device_status:{SR_LOADER_STATUS_NAMES[result.status]}"],
            "device_status": SR_LOADER_STATUS_NAMES[result.status],
            "status_detail": result.status_detail,
            "images": [],
        }
    image_by_name = {item.name: item for item in result.images}
    bases: dict[int, int] = {}
    srimgs: dict[str, bytes] = {}
    audits: dict[str, dict[int, dict[str, object]]] = {}
    support_manifest = read_json(prelinked_dir / "sr_guest_support.srimg.json")
    if support_manifest.get("library") != "sr_guest_support":
        raise InputError("SR_LOADER_GATE: invalid support-image manifest")
    for index, name in enumerate(SR_LOADER_IMAGE_NAMES):
        device = image_by_name[name]
        source = product_images[name].read_bytes()
        if hashlib.sha256(source).digest() != device.image_sha256:
            reasons.append(f"image_identity:{name}")
        manifest_path = prelinked_dir / f"{name}.srimg.json"
        srimg_path = prelinked_dir / f"{name}.srimg"
        audit_path = prelinked_dir / f"{name}.relocations.jsonl.gz"
        manifest = read_json(manifest_path)
        image = srimg_path.read_bytes()
        if manifest.get("library") != name or manifest.get("image_bytes") != len(image):
            raise InputError(f"SR_LOADER_GATE: invalid prelink manifest for {name}")
        relro_manifest = manifest.get("relro")
        if not isinstance(relro_manifest, dict) or (
            relro_manifest.get("rva") != device.relro_rva
            or relro_manifest.get("size") != device.relro_size
        ):
            reasons.append(f"relro_contract:{name}")
        bases[index] = int(manifest["guest_base"])
        srimgs[name] = image
        audits[name] = _load_audit(audit_path)
    normalized_relro = {
        name: bytearray(result.relro[
            image_by_name[name].relro_offset:
            image_by_name[name].relro_offset + image_by_name[name].relro_bytes
        ])
        for name in SR_LOADER_IMAGE_NAMES
    }
    counts: dict[str, dict[str, int]] = {
        name: {"relocations": 0, "relro_relocations": 0, "constructor_writes": 0,
               "dladdr_symbol_matches": 0, "external_g2g_substitutions": 0}
        for name in SR_LOADER_IMAGE_NAMES
    }
    constructor_samples: list[dict[str, object]] = []
    seen: dict[str, set[int]] = {name: set() for name in SR_LOADER_IMAGE_NAMES}
    for relocation in result.relocations:
        name = result.images[relocation.image_index].name
        audit = audits[name].get(relocation.target_rva)
        if audit is None:
            reasons.append(f"unexpected_relocation:{name}")
            continue
        seen[name].add(relocation.target_rva)
        counts[name]["relocations"] += 1
        expected_type = SR_LOADER_TYPE_NAMES[relocation.relocation_type]
        if audit.get("type") != expected_type or audit.get("symbol", "") != relocation.symbol_name:
            reasons.append(f"relocation_identity:{name}")
            continue
        relocation_class = audit.get("class")
        audit_word = audit.get("result")
        if not isinstance(audit_word, int):
            raise InputError("SR_LOADER_GATE: relocation audit result is invalid")
        if relocation_class == "G2G" and (
            relocation.provider_image_index == SR_LOADER_EXTERNAL_PROVIDER
        ):
            # A strong ARM32 import can be preempted by an earlier platform
            # provider even when SR deliberately closes the same symbol onto
            # another guest image (including the C1 support image).  The
            # address spaces cannot be compared directly.  Admit the SR-class
            # value only when dlsym independently reproduced the exact word
            # installed by Android's linker; an absent or merely-nearby symbol
            # remains a hard mismatch.
            if (
                relocation.resolution_flags & SR_LOADER_DLSYM_FOUND
                and relocation.resolution_flags & SR_LOADER_DLSYM_MATCH
            ):
                normalized = audit_word
                counts[name]["external_g2g_substitutions"] += 1
            else:
                reasons.append(f"g2g_external_resolution:{name}")
                normalized = 0
        elif relocation_class in {"R_ARM_RELATIVE", "G2G", "INTERNAL"}:
            if relocation.provider_image_index == SR_LOADER_EXTERNAL_PROVIDER:
                reasons.append(f"internal_provider:{name}")
                normalized = 0
            else:
                normalized = bases[relocation.provider_image_index] + relocation.provider_rva
        elif relocation_class == "WEAK_ABSENT":
            normalized = 0
            if not relocation.resolution_flags & SR_LOADER_WEAK_ABSENT:
                reasons.append(f"weak_resolution:{name}")
        elif relocation_class in {"IMPORT", "DATA"}:
            normalized = audit_word
            if not relocation.resolution_flags & SR_LOADER_DLSYM_FOUND:
                reasons.append(f"external_resolution:{name}")
        else:
            reasons.append(f"unknown_class:{name}")
            normalized = 0
        if normalized != audit_word:
            reasons.append(f"relocation_value:{name}")
        in_relro = bool(relocation.resolution_flags & SR_LOADER_IN_RELRO)
        expected_match = bool(relocation.resolution_flags & SR_LOADER_EXPECTED_MATCH)
        constructor_write = bool(relocation.resolution_flags & SR_LOADER_CONSTRUCTOR_WRITE)
        if in_relro:
            counts[name]["relro_relocations"] += 1
            if not expected_match or constructor_write:
                reasons.append(f"relro_loader_mismatch:{name}")
            offset = relocation.target_rva - image_by_name[name].relro_rva
            if offset < 0 or offset + 4 > len(normalized_relro[name]):
                reasons.append(f"relro_target_range:{name}")
            else:
                normalized_relro[name][offset:offset + 4] = audit_word.to_bytes(4, "little")
        elif constructor_write:
            counts[name]["constructor_writes"] += 1
            if len(constructor_samples) < 32:
                constructor_samples.append({
                    "library": name,
                    "offset": relocation.target_rva,
                    "symbol": relocation.symbol_name,
                })
        elif not expected_match:
            reasons.append(f"unexplained_nonrelro_mismatch:{name}")
        if relocation.resolution_flags & SR_LOADER_DLADDR_SYMBOL_MATCH:
            counts[name]["dladdr_symbol_matches"] += 1
    image_reports: list[dict[str, object]] = []
    for name in SR_LOADER_IMAGE_NAMES:
        device = image_by_name[name]
        missing = set(audits[name]) - seen[name]
        if missing:
            reasons.append(f"missing_relocations:{name}")
        srimg_relro = srimgs[name][device.relro_rva:device.relro_rva + device.relro_size]
        if bytes(normalized_relro[name]) != srimg_relro:
            reasons.append(f"relro_bytes:{name}")
        if counts[name]["constructor_writes"] != device.constructor_writes:
            reasons.append(f"constructor_count:{name}")
        image_reports.append({
            "library": name,
            **counts[name],
            "missing_relocations": len(missing),
            "relro_bytes": device.relro_size,
            "relro_equal": bytes(normalized_relro[name]) == srimg_relro,
        })
    return {
        "schema_version": 1,
        "decision": "PASS" if not reasons else "FAIL",
        "reasons": sorted(set(reasons)),
        "device_status": "OK",
        "status_detail": result.status_detail,
        "relocations": len(result.relocations),
        "constructor_writes": sum(item["constructor_writes"] for item in counts.values()),
        "images": image_reports,
        "constructor_write_samples": constructor_samples,
        "elapsed_seconds": round(result.elapsed_nanoseconds / 1e9, 3),
    }


class SrLoaderHttpClient:
    """Authenticated a32_loader_dump_v1 client using one blocking wait."""

    def __init__(self, endpoint: str, token: str):
        if not endpoint or not token:
            raise InputError("SR_LOADER_CLIENT: endpoint and token are required")
        from .sr_http_transport import worker_endpoint
        self.endpoint = worker_endpoint(endpoint)
        self.token = token
        self.capabilities = self._request("GET", "/v1/sr-loader/capabilities")
        limits = self.capabilities.get("limits")
        if (
            self.capabilities.get("provider_profile") != SR_LOADER_PROFILE
            or self.capabilities.get("loader_abi_version") != SR_LOADER_ABI_VERSION
            or self.capabilities.get("execution_semantics_version") != SR_LOADER_SEMANTICS_VERSION
            or self.capabilities.get("packaged_images") != list(SR_LOADER_IMAGE_NAMES)
            or not self.capabilities.get("job_submission_available")
            or not self.capabilities.get("native_child_available")
            or self.capabilities.get("readiness_code") != "READY"
            or not isinstance(limits, dict)
            or limits.get("max_batch_bytes") != 4096
            or limits.get("max_output_bytes") != SR_LOADER_MAX_OUTPUT_BYTES
        ):
            raise InputError("SR_LOADER_CLIENT: worker capability is stale or unavailable")

    def execute(self, batch: bytes, *, run_label: str) -> LoaderOracleResult:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_label):
            raise InputError("SR_LOADER_CLIENT: run label is invalid")
        header = _INPUT_HEADER.unpack_from(batch) if len(batch) >= _INPUT_HEADER.size else None
        if header is None or header[0] != SR_LOADER_INPUT_MAGIC or header[3] != len(batch):
            raise InputError("SR_LOADER_CLIENT: batch binding is invalid")
        limits = self.capabilities["limits"]
        if len(batch) > limits.get("max_batch_bytes", 0) or header[7] > limits.get(
            "max_output_bytes", 0,
        ):
            raise InputError("SR_LOADER_CLIENT: batch exceeds worker capability")
        identity = hashlib.sha256(batch).hexdigest()
        artifact_identity = f"sr-c2-loader-{identity}"
        self._request("POST", "/v1/artifacts", {
            "reference": {
                "kind": "runtime_artifact", "identity": artifact_identity,
                "size_bytes": len(batch), "content_hex": None,
            },
            "content_hex": batch.hex(),
        })
        wall = min(300_000, int(limits.get("max_wall_time_ms", 300_000)))
        body: dict[str, object] = {
            "schema_version": SR_LOADER_ABI_VERSION,
            "provider_profile": SR_LOADER_PROFILE,
            "provider_identity": self.capabilities["provider_identity"],
            "capability_identity": self.capabilities["capability_identity"],
            "worker_session_generation": self.capabilities["worker_session_generation"],
            "batch_artifact": {
                "kind": "runtime_artifact", "identity": artifact_identity,
                "size_bytes": len(batch),
            },
            "limits": {
                "max_batch_bytes": len(batch), "max_output_bytes": header[7],
                "max_wall_time_ms": wall,
            },
            "run_label": run_label,
        }
        body["request_identity"] = stable_digest(body)
        submission = self._request("POST", "/v1/sr-loader/jobs", body)
        job_id = submission.get("job_id")
        if submission.get("request_identity") != body["request_identity"] or not isinstance(
            job_id, str,
        ):
            raise InputError("SR_LOADER_CLIENT: job submission binding is invalid")
        terminal = self._request(
            "POST", f"/v1/sr-loader/jobs/{job_id}/wait", {"timeout_ms": wall + 5000},
            timeout=(wall + 15_000) / 1000,
        )
        if (
            terminal.get("request_identity") != body["request_identity"]
            or terminal.get("job_id") != job_id
            or terminal.get("status") != "completed"
            or not isinstance(terminal.get("output_hex"), str)
        ):
            raise InputError(
                f"SR_LOADER_CLIENT: job did not complete: "
                f"{terminal.get('reason_code', 'LOADER_JOB_FAILED')}",
            )
        try:
            raw = bytes.fromhex(terminal["output_hex"])
        except ValueError as failure:
            raise InputError("SR_LOADER_CLIENT: result encoding is invalid") from failure
        if terminal.get("output_bytes") != len(raw):
            raise InputError("SR_LOADER_CLIENT: result size binding is invalid")
        return parse_loader_output(raw)

    def _request(
        self, method: str, path: str, value: object | None = None, *, timeout: float = 20.0,
    ) -> dict[str, object]:
        data = None if value is None else json.dumps(
            value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
        ).encode("ascii")
        request = urllib.request.Request(
            self.endpoint + path, data=data, method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Content-Length": str(len(data or b"")),
            },
        )
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(SR_LOADER_HTTP_MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as failure:
            detail = failure.read().decode("utf-8", "replace")[:240]
            raise InputError(
                f"SR_LOADER_CLIENT: {method} {path} failed with HTTP {failure.code}: {detail}",
            ) from failure
        except (urllib.error.URLError, TimeoutError) as failure:
            raise InputError(
                f"SR_LOADER_CLIENT: transport failed after {time.monotonic() - started:.3f}s",
            ) from failure
        if len(raw) > SR_LOADER_HTTP_MAX_RESPONSE_BYTES:
            raise InputError("SR_LOADER_CLIENT: response exceeds the transport limit")
        try:
            result = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as failure:
            raise InputError("SR_LOADER_CLIENT: response is not JSON") from failure
        if not isinstance(result, dict):
            raise InputError("SR_LOADER_CLIENT: response is not an object")
        return result
