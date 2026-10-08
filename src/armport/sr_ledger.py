"""SR-F1: build-bound F/S accounting, independent of every other backend.

Publication reuses B2 itself: historical B2 summaries did not bind their
streams or object bytes.  A count, an old PASS, or a successful B3 prefix is
therefore never an input to acceptance here. D is optional complete, build-bound
B3 evidence. A remains unavailable until E4 provides a canonical publisher.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .coverage_union import ExactPC, ensure_within_structural_set
from .errors import InputError
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_gzip_jsonl, write_json
from .sr_contract import SR_CONTRACT_ID
from .sr_function import EmitLibrary, product_registry
from .sr_f_tier import _product_identity
from .sr_range_optimizer import RangeOptimizerTemplateRegistry
from .sr_template_core import TemplateInstance
from .sr_verify_struct import verify_structural_library


SCHEMA = "armport_sr_ledger_v1"
TIERS = ("F", "S", "D", "A")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def require_identity(record: Mapping[str, Any], field: str, label: str) -> None:
    if record.get(field) != stable_digest({k: v for k, v in record.items() if k != field}):
        raise InputError(f"SR_LEDGER_IDENTITY: {label} differs")


def exact_key(row: Mapping[str, Any]) -> ExactPC:
    isa = row.get("isa", row.get("mode"))
    size, rva = row.get("size"), row.get("rva")
    normalized = {"A32": "arm", "arm": "arm", "ARM": "arm",
                  "T16": "thumb", "T32": "thumb", "thumb": "thumb",
                  "thumb1": "thumb", "thumb2": "thumb"}.get(isa) if isinstance(isa, str) else None
    if (type(rva) is not int or not 0 <= rva < 1 << 32
            or type(size) is not int or size not in {2, 4} or normalized is None
            or rva + size > 1 << 32 or rva % (4 if normalized == "arm" else 2)
            or normalized == "arm" and size != 4
            or isa == "T16" and size != 2 or isa == "T32" and size != 4):
        raise InputError("SR_LEDGER_KEY: invalid exact-PC coordinate")
    return rva, normalized, size


def _unique_rows(rows: Iterable[Mapping[str, Any]], library: str) -> dict[ExactPC, Mapping[str, Any]]:
    result = {}
    by_rva = {}
    for row in rows:
        if row.get("library", library) != library:
            raise InputError("SR_LEDGER_LIBRARY: stream names a different library")
        key = exact_key(row)
        if key in result or key[0] in by_rva:
            raise InputError("SR_LEDGER_DUPLICATE: repeated or conflicting exact PC")
        result[key] = row
        by_rva[key[0]] = key
    ordered = sorted(result)
    if any(right[0] < left[0] + left[2] for left, right in zip(ordered, ordered[1:])):
        raise InputError("SR_LEDGER_OVERLAP: structural instruction bytes overlap")
    return result


def join_tiers(*, library: str, structural: Iterable[Mapping[str, Any]],
               f_rows: Iterable[Mapping[str, Any]], s_rows: Iterable[Mapping[str, Any]],
               current_templates: Mapping[ExactPC, str],
               d_keys: frozenset[ExactPC] = frozenset()) -> tuple[list[dict], dict]:
    """Pure exact-key join; traps and stale templates cannot satisfy F ∧ S.

    Callers must validate provenance before using this accounting primitive.
    The public publisher below does that, including fresh B2 verification.
    """
    scope = _unique_rows(structural, library)
    f = _unique_rows(f_rows, library)
    s = _unique_rows(s_rows, library)
    for label, values in (("F", f), ("S", s), ("templates", current_templates)):
        ensure_within_structural_set(label, set(values), set(scope))
    ensure_within_structural_set("D", set(d_keys), set(s))
    for row in s.values():
        owners = row.get("owners")
        if (row.get("tier") != "S" or row.get("structural_status") != "PASS"
                or not isinstance(owners, list) or not owners
                or any(not isinstance(owner, str) or not owner for owner in owners)
                or len(owners) != len(set(owners))):
            raise InputError("SR_LEDGER_S: incomplete structural evidence")
    counts = Counter()
    reasons = Counter()
    rows = []
    for key in sorted(scope):
        qualified = f.get(key)
        f_ok = False
        reason = "NO_F_EVIDENCE"
        if qualified is not None:
            status = qualified.get("status")
            if status not in {"qualified", "waived", "trap"}:
                raise InputError("SR_LEDGER_F: unknown qualification disposition")
            if qualified.get("tier") != (None if status == "trap" else "F"):
                raise InputError("SR_LEDGER_F: disposition and tier disagree")
            template = qualified.get("template_hash")
            if not isinstance(template, str) or not _DIGEST.fullmatch(template):
                raise InputError("SR_LEDGER_F: missing template identity")
            f_ok = status != "trap" and current_templates.get(key) == template
            reason = ("QUALIFIED" if f_ok else "DECLARED_TRAP" if status == "trap"
                      else "NO_CURRENT_TEMPLATE" if key not in current_templates
                      else "TEMPLATE_CHANGED")
        tiers = {"F": f_ok, "S": key in s, "D": key in d_keys, "A": False}
        accepted = tiers["F"] and tiers["S"]
        counts.update(tier for tier in TIERS if tiers[tier])
        counts["accepted"] += int(accepted)
        reasons[reason] += 1
        rows.append({"library": library, "rva": key[0], "isa": key[1], "size": key[2],
                     "tiers": tiers, "accepted": accepted, "f_disposition": reason})
    return rows, {"denominator_exact_pcs": len(scope), "accepted_exact_pcs": counts["accepted"],
                  "tiers": {tier: counts[tier] for tier in TIERS},
                  "f_dispositions": dict(sorted(reasons.items()))}


def load_a9_publication(directory: Path) -> tuple[dict, dict]:
    """Validate existing artifact identities without rewriting any producer."""
    report = read_json(directory / "sr-a9-summary.json")
    ledger = read_json(directory / "form-ledger.json")
    require_identity(report, "report_id", "A9 report")
    require_identity(ledger, "form_ledger_id", "form ledger")
    if (report.get("gate") != "sr-a9-f-tier-publication" or report.get("decision") != "PASS"
            or ledger.get("sr_contract_id") != SR_CONTRACT_ID
            or report.get("artifacts", {}).get("form_ledger_id") != ledger["form_ledger_id"]
            or report.get("artifacts", {}).get("exact_pc_sha256")
            != sha256_file(directory / "sr-f-tier-exact-pcs.jsonl.gz")):
        raise InputError("SR_LEDGER_A9: incomplete or differently bound publication")
    return report, ledger


def emitted_bundle_identity(directory: Path) -> str:
    """One identity for the immutable emitter artifact, not per-object hashes."""
    paths = [directory / name for name in ("emit-summary.json", "entries.jsonl", "sr-map.jsonl.gz")]
    paths += sorted((directory / "functions").glob("*.s"))
    paths += sorted((directory / "functions").glob("*.o"))
    if not any(path.suffix == ".o" for path in paths):
        raise InputError("SR_LEDGER_EMISSION: missing function objects")
    digest = hashlib.sha256()
    for path in sorted(paths):
        name = path.relative_to(directory).as_posix().encode()
        digest.update(len(name).to_bytes(8, "little"))
        digest.update(name)
        digest.update(path.stat().st_size.to_bytes(8, "little"))
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()


def validate_emission_summary(directory: Path, *, library: str, image_base: int) -> dict:
    """Check B1's existing assembly-source identity, not the ARM32 ELF hash.

    The source ELF is bound separately by the census. B1's ``source_digest``
    has always described the generated .s files; keep that contract unchanged.
    """
    summary = read_json(directory / "emit-summary.json")
    sources = sorted((directory / "functions").glob("*.s"))
    if (type(image_base) is not int or not 0 <= image_base < 1 << 32
            or not sources or summary.get("library") != library or summary.get("decision") != "PASS"
            or summary.get("image_base") != image_base
            or summary.get("source_digest") != stable_digest({
                path.name: sha256_file(path) for path in sources
            })):
        raise InputError("SR_LEDGER_EMISSION: assembly sources or build binding differ")
    return summary


def validate_census_source(census: Path, *, library: str, source_sha256: str) -> dict:
    """Reuse the census's existing source/instance artifact trust boundary."""
    report = read_json(census.with_name("census-summary.json"))
    require_identity(report, "census_id", "census report")
    if (report.get("library") != library or report.get("sr_contract_id") != SR_CONTRACT_ID
            or report.get("gate", {}).get("decision") != "PASS"
            or report.get("inputs", {}).get("source", {}).get("sha256") != source_sha256
            or report.get("artifacts", {}).get("instances", {}).get("sha256") != sha256_file(census)):
        raise InputError("SR_LEDGER_CENSUS: source or instance binding differs")
    return report


@dataclass(frozen=True)
class LedgerLibrary:
    library: EmitLibrary
    structural: Path
    emitted: Path


def read_ledger_libraries(config: Path) -> list[LedgerLibrary]:
    """Share the config binding between F1 and opt-in B3 provenance capture."""
    base = config.resolve().parent
    result = []
    for row in read_json(config)["libraries"]:
        def path(field):
            return (base / row[field]).resolve()
        result.append(LedgerLibrary(
            EmitLibrary(row["name"], path("source"), path("packets"), path("census"),
                        row["image_base"], path("ownership")), path("structural"), path("emitted"),
        ))
    return result


def library_input_binding(item: LedgerLibrary) -> dict:
    library = item.library
    paths = {"source": library.source, "packets": library.packets, "census": library.census,
             "census_summary": library.census.with_name("census-summary.json"), "structural": item.structural}
    if library.executable_ownership is not None:
        paths["ownership"] = library.executable_ownership
    return {**{key: sha256_file(path) for key, path in paths.items()},
            "emitted_bundle": emitted_bundle_identity(item.emitted)}


def capture_function_build_binding(libraries: Sequence[LedgerLibrary], environment: str) -> dict:
    """One optional run binding; preserve existing cache identity algorithms."""
    names = [item.library.name for item in libraries]
    if (not names or len(names) != len(set(names)) or not isinstance(environment, str)
            or not _DIGEST.fullmatch(environment)):
        raise InputError("SR_LEDGER_D_BUILD: invalid library set or environment binding")
    inputs = {}
    for item in sorted(libraries, key=lambda value: value.library.name):
        before = library_input_binding(item)
        validate_emission_summary(item.emitted, library=item.library.name, image_base=item.library.image_base)
        census = validate_census_source(item.library.census, library=item.library.name, source_sha256=before["source"])
        for producer, key in (("packets", "packets"), ("structural_scope", "structural"),
                              ("executable_ownership", "ownership")):
            if key not in before or census.get("inputs", {}).get(producer, {}).get("sha256") != before[key]:
                raise InputError("SR_LEDGER_D_BUILD: census input binding differs")
        if before != library_input_binding(item):
            raise InputError("SR_LEDGER_INPUT_CHANGED: build changed during provenance capture")
        inputs[item.library.name] = before
    body = {"schema": "armport_sr_function_build_binding_v1", "sr_contract_id": SR_CONTRACT_ID,
            "environment_identity": environment, "libraries": inputs}
    return {**body, "artifact_identity": stable_digest(body)}


def verify_function_build_binding(context: Mapping[str, Any]) -> None:
    libraries = context.get("ledger_libraries")
    if libraries is not None:
        from .sr_work_cache import work_environment_identity
        environment = work_environment_identity(context["ledger_environment_paths"])
        if context.get("ledger_build_binding") != capture_function_build_binding(libraries, environment):
            raise InputError("SR_LEDGER_INPUT_CHANGED: campaign build changed after provenance capture; STOP")


def publish_sr_ledger(*, a9: Path, libraries: Sequence[LedgerLibrary], output: Path,
                      d_campaign=None) -> dict:
    """Revalidate the supplied build and publish in a new namespace.

    A failed gate preserves its diagnostics and publishes no ledger manifest.
    Neither device execution nor cache mutation takes place here.
    """
    names = [item.library.name for item in libraries]
    if (not names or len(names) != len(set(names))
            or any(not re.fullmatch(r"[A-Za-z0-9_.+-]+", name) or name in {".", ".."} for name in names)):
        raise InputError("SR_LEDGER_INPUT: libraries must be unique safe names")
    if output.exists():
        raise InputError("SR_LEDGER_OUTPUT: use a new output namespace")
    a9_report, form_ledger = load_a9_publication(a9)
    form_id = form_ledger["form_ledger_id"]
    del form_ledger
    f_path = a9 / "sr-f-tier-exact-pcs.jsonl.gz"
    output.mkdir(parents=True)
    inputs = {"a9_report_id": a9_report["report_id"], "libraries": {}}
    reports, artifacts = {}, {}
    s_owners = set()
    library_bindings = {}
    b2_reports = {}
    for item in sorted(libraries, key=lambda value: value.library.name):
        library = item.library
        before = library_input_binding(item)
        library_bindings[library.name] = before
        validate_emission_summary(item.emitted, library=library.name, image_base=library.image_base)
        census_report = validate_census_source(library.census, library=library.name,
                                               source_sha256=before["source"])
        expected_inputs = {"source": before["source"], "packets": before["packets"],
                           "structural_scope": before["structural"]}
        if "ownership" in before:
            expected_inputs["executable_ownership"] = before["ownership"]
        if (census_report.get("library") != library.name
                or census_report.get("sr_contract_id") != SR_CONTRACT_ID
                or census_report.get("gate", {}).get("decision") != "PASS"
                or census_report.get("artifacts", {}).get("instances", {}).get("sha256") != before["census"]
                or any(census_report.get("inputs", {}).get(key, {}).get("sha256") != value
                       for key, value in expected_inputs.items())):
            raise InputError("SR_LEDGER_CENSUS: source, structural scope or ownership binding differs")
        b2_dir = output / "structural-revalidation" / library.name
        b2 = verify_structural_library(library, item.emitted, b2_dir, f_tier=f_path)
        if b2.get("decision") != "PASS" or b2.get("s_tier_published") is not True:
            raise InputError("SR_LEDGER_S_GATE: structural revalidation failed; STOP")
        s_owners.update((library.name, row["function_id"])
                        for row in read_jsonl(b2_dir / "sr-s-tier-functions.jsonl"))
        b2_reports[library.name] = b2
        if before != library_input_binding(item):
            raise InputError("SR_LEDGER_INPUT_CHANGED: build changed during verification")
    d_owners = set()
    if d_campaign is not None:
        from .sr_ledger_d import load_d_campaign
        d_owners, binding = load_d_campaign(d_campaign, libraries=libraries,
                                            build_bindings=library_bindings, s_owners=s_owners)
        inputs["d_campaign"] = binding
    # Retain only one library's exact-PC accounting in memory at a time.
    for item in sorted(libraries, key=lambda value: value.library.name):
        library = item.library
        before = library_bindings[library.name]
        b2_dir = output / "structural-revalidation" / library.name
        if before != library_input_binding(item):
            raise InputError("SR_LEDGER_INPUT_CHANGED: build changed before accounting")
        census = {}
        for row in read_jsonl(library.census):
            instance = TemplateInstance.from_census_record(row)
            key = instance.isa, instance.encoding.hex(), instance.it_cond
            if key in census or instance.library != library.name:
                raise InputError("SR_LEDGER_CENSUS: duplicate instance or different library")
            census[key] = instance
        f_records = _unique_rows(
            (row for row in read_jsonl(f_path) if row.get("library") == library.name), library.name,
        )
        templates = {}
        owner_keys = defaultdict(set)
        emitted_templates = {}
        registry = product_registry()
        optimized = {}
        for row in read_jsonl(item.emitted / "sr-map.jsonl.gz"):
            key = exact_key(row)
            owner_keys[key].add((library.name, row["function"]))
            template = row.get("template_hash")
            if not isinstance(template, str) or not _DIGEST.fullmatch(template):
                raise InputError("SR_LEDGER_EMISSION: missing template identity")
            version = row.get("peephole", {}).get("version")
            emitted_template = template, version
            if key in emitted_templates:
                if emitted_templates[key] != emitted_template:
                    raise InputError("SR_LEDGER_EMISSION: shared owners disagree on template")
                continue
            emitted_templates[key] = emitted_template
            qualified = f_records.get(key)
            if qualified is None:
                continue  # Explicit fallback holdouts have no F evidence.
            value = qualified["instance"]
            instance = census.get((value["isa"], value["encoding"], value["it_cond"]))
            if instance is None:
                raise InputError("SR_LEDGER_CENSUS: F instance is absent")
            selected_registry = registry
            if version is not None:
                if version not in optimized:
                    optimized[version] = RangeOptimizerTemplateRegistry(registry, version)
                selected_registry = optimized[version]
            # Re-render identities only; this performs no assembly or execution.
            current = _product_identity(instance, row["guest_pc"], selected_registry)
            if key in templates and templates[key] != current:
                raise InputError("SR_LEDGER_EMISSION: shared owners disagree on current template")
            templates[key] = current
        s_records = list(read_jsonl(b2_dir / "sr-s-tier-exact-pcs.jsonl.gz"))
        d_keys = frozenset(key for key, owners in owner_keys.items() if owners and owners <= d_owners)
        rows, summary = join_tiers(
            library=library.name, structural=read_jsonl(item.structural),
            f_rows=f_records.values(),
            s_rows=s_records, current_templates=templates, d_keys=d_keys,
        )
        if summary["tiers"]["S"] != b2_reports[library.name]["promotion"]["exact_pcs"]["numerator"]:
            raise InputError("SR_LEDGER_S_GATE: exact-PC count differs; STOP")
        after = library_input_binding(item)
        if before != after:
            raise InputError("SR_LEDGER_INPUT_CHANGED: build changed during verification")
        inputs["libraries"][library.name] = {
            **before, "template_set_hash": stable_digest(sorted(set(templates.values()))),
        }
        reports[library.name] = summary
        name = item.library.name
        path = output / name / "exact-pcs.jsonl.gz"
        write_gzip_jsonl(path, rows)
        artifacts[name] = {"path": path.relative_to(output).as_posix(), "sha256": sha256_file(path)}
        del rows, f_records, s_records, templates, owner_keys, emitted_templates, census
    for item in libraries:
        if library_input_binding(item) != library_bindings[item.library.name]:
            raise InputError("SR_LEDGER_INPUT_CHANGED: build changed during final publication")
    if d_campaign is not None and inputs["d_campaign"]["artifacts"] != d_campaign.artifact_bindings():
        raise InputError("SR_LEDGER_INPUT_CHANGED: D evidence changed during final publication")
    # Do not combine evidence from an A9 publication that changed mid-join.
    if load_a9_publication(a9)[0]["report_id"] != a9_report["report_id"]:
        raise InputError("SR_LEDGER_INPUT_CHANGED: A9 changed during verification")
    body = {"schema": SCHEMA, "backend": "sr_a32", "decision": "PASS",
            "acceptance_rule": "F_AND_S", "sr_contract_id": SR_CONTRACT_ID,
            "form_ledger_id": form_id, "inputs": inputs,
            "tier_availability": {"F": "PROVIDED", "S": "REVALIDATED",
                                  "D": "REVALIDATED_B3" if d_campaign is not None else "NOT_PROVIDED", "A": "NOT_PROVIDED"},
            "libraries": reports, "artifacts": artifacts}
    report = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "sr-ledger.json", report)
    return report


def load_sr_ledger(path: Path, *, library: str, structural: set[ExactPC],
                   source_sha256: str | None = None) -> dict[str, set[ExactPC]]:
    """P1 adapter. D/A are columns, never alternative acceptance rules."""
    report = read_json(path)
    require_identity(report, "artifact_identity", "SR ledger")
    if (report.get("schema") != SCHEMA or report.get("backend") != "sr_a32"
            or report.get("decision") != "PASS" or report.get("acceptance_rule") != "F_AND_S"
            or report.get("sr_contract_id") != SR_CONTRACT_ID or library not in report.get("artifacts", {})):
        raise InputError("SR_LEDGER_INPUT: incompatible ledger")
    availability = report.get("tier_availability", {})
    if (set(availability) != set(TIERS) or availability.get("F") != "PROVIDED"
            or availability.get("S") != "REVALIDATED" or availability.get("A") != "NOT_PROVIDED"
            or availability.get("D") not in {"NOT_PROVIDED", "REVALIDATED_B3"}
            or (availability.get("D") == "REVALIDATED_B3") != ("d_campaign" in report.get("inputs", {}))):
        raise InputError("SR_LEDGER_TIERS: unsupported tier producer contract")
    if (source_sha256 is not None
            and report["inputs"]["libraries"][library]["source"] != source_sha256):
        raise InputError("SR_LEDGER_SOURCE: scoreboard source differs")
    binding = report["artifacts"][library]
    stream = (path.parent / binding["path"]).resolve()
    if not stream.is_relative_to(path.parent.resolve()) or sha256_file(stream) != binding["sha256"]:
        raise InputError("SR_LEDGER_STREAM: exact-PC artifact differs")
    result = {tier: set() for tier in (*TIERS, "accepted")}
    rows = _unique_rows(read_jsonl(stream), library)
    # A scoreboard may deliberately use a narrower historical denominator.
    # That requires an explicit new ledger, never silent intersection.
    if set(rows) != structural:
        raise InputError("SR_LEDGER_SCOPE: scoreboard structural set differs")
    for key, row in rows.items():
        tiers = row.get("tiers", {})
        if set(tiers) != set(TIERS) or any(type(value) is not bool for value in tiers.values()):
            raise InputError("SR_LEDGER_TIERS: invalid tier flags")
        if any(tiers[tier] and report.get("tier_availability", {}).get(tier) == "NOT_PROVIDED" for tier in TIERS):
            raise InputError("SR_LEDGER_TIERS: unavailable tier cannot contain evidence")
        if tiers["D"] and not tiers["S"]:
            raise InputError("SR_LEDGER_TIERS: D requires the verified source owner cohort")
        if type(row.get("accepted")) is not bool or row["accepted"] != (tiers["F"] and tiers["S"]):
            raise InputError("SR_LEDGER_ACCEPTANCE: expected F AND S")
        for tier in TIERS:
            if tiers[tier]:
                result[tier].add(key)
        if row["accepted"]:
            result["accepted"].add(key)
    summary = report["libraries"][library]
    if (summary["denominator_exact_pcs"] != len(rows)
            or summary["accepted_exact_pcs"] != len(result["accepted"])
            or summary["tiers"] != {tier: len(result[tier]) for tier in TIERS}):
        raise InputError("SR_LEDGER_COUNTS: summary differs from exact evidence")
    return result


def compare_sr_publications(first: Path, second: Path) -> dict:
    """Read-only determinism gate over two independently published namespaces.

    Validate each artifact before comparing it. Same counts, decompressed rows,
    or a shared output path are insufficient to prove deterministic publication.
    B2 diagnostic timing is deliberately outside the published ledger boundary.
    """
    if first.resolve().parent == second.resolve().parent:
        raise InputError("SR_LEDGER_DETERMINISM: independent publication namespaces required")
    reports = []
    for path in (first, second):
        report = read_json(path)
        require_identity(report, "artifact_identity", "SR ledger")
        names = set(report.get("libraries", {}))
        if not names or names != set(report.get("artifacts", {})) or names != set(report.get("inputs", {}).get("libraries", {})):
            raise InputError("SR_LEDGER_DETERMINISM: inconsistent library set")
        for name in sorted(names):
            stream = (path.parent / report["artifacts"][name]["path"]).resolve()
            if not stream.is_relative_to(path.parent.resolve()):
                raise InputError("SR_LEDGER_STREAM: exact-PC artifact escapes publication")
            scope = set(_unique_rows(read_jsonl(stream), name))
            load_sr_ledger(path, library=name, structural=scope,
                           source_sha256=report["inputs"]["libraries"][name]["source"])
        reports.append(report)
    if reports[0] != reports[1] or first.read_bytes() != second.read_bytes():
        raise InputError("SR_LEDGER_DETERMINISM: publication bytes or build evidence differ; STOP")
    # Validated equal stream digests bind the gzip bytes as well as their rows.
    return {"decision": "PASS", "gate": "sr-f1-publication-determinism",
            "libraries": len(reports[0]["libraries"]),
            "denominator_exact_pcs": sum(value["denominator_exact_pcs"] for value in reports[0]["libraries"].values()),
            "accepted_exact_pcs": sum(value["accepted_exact_pcs"] for value in reports[0]["libraries"].values())}
