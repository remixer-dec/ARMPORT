#!/usr/bin/env python3
"""Qualify a frozen ARM exact-PC scope with retained independent decoders."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from elftools.elf.elffile import ELFFile


_DISASSEMBLY = re.compile(r"^\s*([0-9a-fA-F]+):\s*$")
_HEX_BYTES = re.compile(r"^[0-9a-fA-F]+$")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_sections(path: Path) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for index, section in enumerate(elf.iter_sections()):
            if int(section["sh_flags"]) & 0x4:
                result[index] = {
                    "name": section.name,
                    "address": int(section["sh_addr"]),
                    "size": int(section["sh_size"]),
                    "data": section.data(),
                }
    return result


def _load_exact_pcs(
    path: Path, sections: dict[int, dict[str, Any]]
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[tuple[int, int, str, int]] = set()
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            raw = json.loads(line)
            section_index = int(raw["section_index"])
            section_offset = int(raw["section_offset"])
            mode = str(raw["mode"])
            size = int(raw["size"])
            section = sections.get(section_index)
            if (
                section is None
                or mode not in {"arm", "thumb"}
                or size not in {2, 4}
                or mode == "arm" and size != 4
                or section_offset < 0
                or section_offset + size > int(section["size"])
                or int(raw["rva"])
                != int(section["address"]) + section_offset
            ):
                raise ValueError("exact-PC record is outside its executable section")
            key = (section_index, section_offset, mode, size)
            if key in seen:
                raise ValueError("exact-PC scope contains a duplicate")
            seen.add(key)
            records.append(
                {
                    "section_index": section_index,
                    "section_offset": section_offset,
                    "rva": int(raw["rva"]),
                    "mode": mode,
                    "size": size,
                }
            )
    records.sort(
        key=lambda item: (
            item["section_index"],
            item["section_offset"],
            item["mode"],
            item["size"],
        )
    )
    return records


def _gnu_instruction_sizes(objdump: Path, source: Path) -> dict[int, int]:
    process = subprocess.run(
        [str(objdump), "-d", str(source)],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    result: dict[int, int] = {}
    for line in process.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) < 3:
            continue
        match = _DISASSEMBLY.match(columns[0])
        encoded = "".join(columns[1].split())
        if match is None or not encoded or not _HEX_BYTES.fullmatch(encoded):
            continue
        if len(encoded) not in {4, 8}:
            continue
        result[int(match.group(1), 16)] = len(encoded) // 2
    return result


def _write_gzip(path: Path, records: Iterable[dict[str, Any]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with io.TextIOWrapper(compressed, encoding="utf-8") as text:
                for record in records:
                    text.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
                    text.write("\n")


def run(args: argparse.Namespace) -> dict[str, Any]:
    try:
        import archinfo
        import pyvex
    except ImportError as error:
        raise RuntimeError("pyvex and archinfo are required") from error

    if args.output_dir.exists():
        raise ValueError(f"output directory already exists: {args.output_dir}")
    sections = _load_sections(args.source_elf)
    exact_pcs = _load_exact_pcs(args.exact_pcs, sections)
    gnu_sizes = _gnu_instruction_sizes(args.objdump, args.source_elf)
    arch = archinfo.ArchARMEL()
    evidence: list[dict[str, Any]] = []
    engines: Counter[str] = Counter()
    cross: Counter[str] = Counter()
    failures: Counter[str] = Counter()

    for item in exact_pcs:
        section = sections[item["section_index"]]
        start = item["section_offset"]
        size = item["size"]
        body = section["data"][start : start + size]
        vex_ok = False
        try:
            address = item["rva"] | (1 if item["mode"] == "thumb" else 0)
            block = pyvex.IRSB(body, address, arch, num_inst=1, opt_level=0)
            vex_ok = int(block.size) == size
        except (TypeError, ValueError, pyvex.PyVEXError):
            vex_ok = False
        gnu_size = gnu_sizes.get(item["rva"])
        gnu_ok = gnu_size == size
        if vex_ok and gnu_ok:
            engine = "libvex"
            cross["overlap_agree"] += 1
        elif vex_ok:
            engine = "libvex"
            cross[
                "gnu_unavailable" if gnu_size is None else "overlap_size_disagreement"
            ] += 1
        elif gnu_ok:
            engine = "gnu_binutils_arm_objdump"
            cross["libvex_unavailable"] += 1
        else:
            failures[
                "both_unavailable" if gnu_size is None else "decoder_size_disagreement"
            ] += 1
            continue
        engines[engine] += 1
        evidence.append(
            {
                "schema_version": 1,
                **item,
                "engine": engine,
                "decision": "agree",
            }
        )

    status = "complete" if len(evidence) == len(exact_pcs) and not failures else "failed"
    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{args.output_dir.name}.", dir=args.output_dir.parent)
    )
    try:
        records_path = temporary / "decoder-consensus.jsonl.gz"
        _write_gzip(records_path, evidence)
        manifest = {
            "schema_version": 1,
            "status": status,
            "contract": "exact_mode_and_instruction_size_agreement",
            "source": {
                "size": args.source_elf.stat().st_size,
                "sha256": _sha256_file(args.source_elf),
            },
            "records": records_path.name,
            "records_count": len(evidence),
            "records_sha256": _sha256_file(records_path),
            "engines": dict(sorted(engines.items())),
            "cross_decoder": dict(sorted(cross.items())),
            "failures": dict(sorted(failures.items())),
        }
        (temporary / "decoder-consensus-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.rename(args.output_dir)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return manifest


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-elf", type=Path, required=True)
    parser.add_argument("--exact-pcs", type=Path, required=True)
    parser.add_argument(
        "--objdump", type=Path, default=Path("/usr/bin/arm-linux-gnueabihf-objdump")
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def main() -> int:
    result = run(_parser().parse_args())
    print(
        f"status={result['status']} records={result['records_count']} "
        f"engines={result['engines']} failures={result['failures']}"
    )
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
