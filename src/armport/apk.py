"""Fail-closed APK inventory, native-library translation, and repackaging."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from elftools.elf.elffile import ELFFile

from .config import load_run_config
from .contracts import APK_PLAN_SCHEMA_VERSION, APK_REPORT_SCHEMA_VERSION
from .errors import InputError, ToolchainError
from .io import read_json, sha256_file, stable_digest, write_json
from .release import command_identity

_MAX_ENTRIES = 100_000
_MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024
_MAX_COMPRESSION_RATIO = 500
_SUPPORTED_COMPRESSION = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
_SIGNATURE_SUFFIXES = (".RSA", ".DSA", ".EC", ".SF")
_AOSP_TESTKEY_SHA256 = {
    "private_key": "495675d32e89a149d5abe191f4e9c0e218b9068714e9b53a7c91e164a0741a23",
    "certificate": "a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde",
}

Progress = Callable[[str, dict[str, Any]], None]
LibraryRunner = Callable[
    [Path, Path, Path, list[Path]], dict[str, Any]
]


def translate_apk(
    input_apk: Path,
    *,
    config_path: Path,
    output_apk: Path,
    work_dir: Path | None = None,
    zipalign_command: str | None = None,
    apksigner_command: str | None = None,
    keystore: Path | None = None,
    key_alias: str | None = None,
    keystore_password_env: str | None = None,
    key_password_env: str | None = None,
    private_key: Path | None = None,
    certificate: Path | None = None,
    allow_unsigned: bool | None = None,
    validation_command: str | None = None,
    validation_timeout: int | None = None,
    preserve_existing_arm64: bool | None = None,
    library_runner: LibraryRunner | None = None,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """Translate missing ARM64 libraries and produce a verified APK."""

    emit = progress or (lambda _stage, _detail: None)
    source_apk = input_apk.resolve()
    if not source_apk.is_file():
        raise InputError(f"APK input does not exist: {input_apk}")
    if source_apk.suffix.casefold() != ".apk":
        raise InputError("APK input must use the .apk extension")
    config = load_run_config(config_path)
    destination = output_apk.resolve()
    root = (work_dir or destination.parent / f"{destination.stem}-armport-work").resolve()
    apk_settings = config.settings
    keystore = keystore or apk_settings.get("apk_keystore")
    key_alias = key_alias or apk_settings.get("apk_key_alias")
    keystore_password_env = (
        keystore_password_env or apk_settings.get("apk_keystore_password_env")
    )
    key_password_env = key_password_env or apk_settings.get("apk_key_password_env")
    private_key = private_key or apk_settings.get("apk_private_key")
    certificate = certificate or apk_settings.get("apk_certificate")
    development_key = False
    if keystore is None and private_key is None and certificate is None:
        default_pair = _discover_workspace_testkey(config.path, root)
        if default_pair is not None:
            private_key, certificate = default_pair
            development_key = bool(
                sha256_file(private_key) == _AOSP_TESTKEY_SHA256["private_key"]
                and sha256_file(certificate) == _AOSP_TESTKEY_SHA256["certificate"]
            )
    if allow_unsigned is None:
        allow_unsigned = bool(apk_settings.get("apk_allow_unsigned", False))
    validation_command = (
        validation_command or apk_settings.get("apk_validation_command")
    )
    if validation_timeout is None:
        validation_timeout = int(apk_settings.get("apk_validation_timeout", 300))
    if preserve_existing_arm64 is None:
        preserve_existing_arm64 = bool(
            apk_settings.get("apk_preserve_existing_arm64", True)
        )
    root.mkdir(parents=True, exist_ok=True)
    paths = {
        "inventory": root / "apk-inventory.json",
        "plan": root / "apk-plan.json",
        "report": root / "apk-report.json",
        "source_libraries": root / "source-libraries",
        "runs": root / "library-runs",
        "staged_arm64": root / "staged-arm64",
        "unsigned": root / "unsigned.apk",
        "aligned": root / "aligned.apk",
        "signed": root / "signed.apk",
    }
    for directory in (paths["source_libraries"], paths["runs"], paths["staged_arm64"]):
        directory.mkdir(parents=True, exist_ok=True)

    emit("apk_inventory", {"input": source_apk.name})
    inventory = inventory_apk(source_apk)
    write_json(paths["inventory"], inventory)
    v7 = {
        item["soname"]: item
        for item in inventory["native_libraries"]
        if item["abi"] == "armeabi-v7a"
    }
    arm64 = {
        item["soname"]: item
        for item in inventory["native_libraries"]
        if item["abi"] == "arm64-v8a"
    }
    if not v7:
        raise InputError("APK contains no lib/armeabi-v7a shared libraries")

    source_paths: dict[str, Path] = {}
    preserved: dict[str, Path] = {}
    with zipfile.ZipFile(source_apk) as archive:
        for soname, item in sorted(v7.items()):
            target = paths["source_libraries"] / "armeabi-v7a" / soname
            _write_zip_member(archive, str(item["path"]), target)
            _require_elf(target, machine="EM_ARM", elfclass=32)
            source_paths[soname] = target
        for soname, item in sorted(arm64.items()):
            target = paths["source_libraries"] / "arm64-v8a" / soname
            _write_zip_member(archive, str(item["path"]), target)
            _require_elf(target, machine="EM_AARCH64", elfclass=64)
            if preserve_existing_arm64 and soname in v7:
                staged = paths["staged_arm64"] / soname
                shutil.copyfile(target, staged)
                preserved[soname] = staged

    missing = sorted(set(v7) - set(preserved))
    order, cycles = _translation_order(source_paths, missing)
    plan_body = {
        "schema_version": APK_PLAN_SCHEMA_VERSION,
        "input_sha256": inventory["input_sha256"],
        "config_sha256": config.sha256,
        "preserve_existing_arm64": preserve_existing_arm64,
        "libraries": [
            {
                "soname": soname,
                "source": v7[soname]["path"],
                "action": "preserve_existing_arm64" if soname in preserved else "translate",
                "target": f"lib/arm64-v8a/{soname}",
            }
            for soname in sorted(v7)
        ],
        "translation_order": order,
        "dependency_cycles": cycles,
        "existing_arm64_without_v7_peer": sorted(set(arm64) - set(v7)),
    }
    plan = {**plan_body, "plan_id": "apk-plan-" + stable_digest(plan_body)[:20]}
    write_json(paths["plan"], plan)

    runner = library_runner or _run_library_pipeline
    library_results: list[dict[str, Any]] = []
    incomplete_libraries: list[str] = []
    translated: dict[str, Path] = {}
    library_paths = [paths["staged_arm64"], *config.settings.get("library_paths", [])]
    for ordinal, soname in enumerate(order, 1):
        emit(
            "apk_translate",
            {"library": soname, "ordinal": ordinal, "total": len(order)},
        )
        run_dir = paths["runs"] / _safe_library_directory(soname)
        result = runner(source_paths[soname], run_dir, config.path, library_paths)
        summary_path = run_dir / "summary.json"
        summary = read_json(summary_path) if summary_path.is_file() else result
        output_value = summary.get("output_library")
        output = Path(output_value).resolve() if isinstance(output_value, str) else None
        accepted = bool(
            output
            and output.is_file()
            and summary.get("pre_release") is True
            and summary.get("status") == "linked"
        )
        pipeline_status = str(summary.get("status") or "unknown")
        diagnostic_status = (
            "translated"
            if accepted
            else "partial_translation"
            if pipeline_status == "partial_translation"
            else "failed"
        )
        summary_counts = summary.get("counts", {})
        translation = summary.get("translation", {})
        translation_counts = (
            translation.get("counts", {})
            if isinstance(translation, dict)
            else {}
        )
        eligibility = summary.get("module_eligibility", {})
        artifacts = summary.get("artifacts", {})
        library_result = {
            "soname": soname,
            "status": diagnostic_status,
            "run_directory": str(run_dir),
            "pipeline_status": pipeline_status,
            "pre_release": bool(summary.get("pre_release")),
            "input_sha256": sha256_file(source_paths[soname]),
            "output_sha256": sha256_file(output) if accepted and output else None,
            "counts": dict(summary_counts) if isinstance(summary_counts, dict) else {},
            "instruction_coverage": (
                dict(translation_counts)
                if isinstance(translation_counts, dict)
                else {}
            ),
            "module_eligibility": {
                "status": eligibility.get("status"),
                "counts": eligibility.get("counts", {}),
            }
            if isinstance(eligibility, dict)
            else {},
            "diagnostic_artifacts": {
                key: artifacts[key]
                for key in (
                    "partial_translation_report",
                    "translation_coverage",
                    "engine_summary",
                    "functions",
                    "rejected_decode",
                )
                if isinstance(artifacts, dict) and artifacts.get(key)
            },
        }
        library_results.append(library_result)
        if not accepted or output is None:
            incomplete_libraries.append(soname)
            continue
        _require_elf(output, machine="EM_AARCH64", elfclass=64)
        staged = paths["staged_arm64"] / soname
        shutil.copyfile(output, staged)
        translated[soname] = staged

    if incomplete_libraries:
        listed = ", ".join(incomplete_libraries)
        return _write_failed_report(
            paths["report"],
            source_apk=source_apk,
            destination=destination,
            inventory=inventory,
            plan=plan,
            library_results=library_results,
            reason_code="APK_LIBRARY_TRANSLATION_INCOMPLETE",
            reason=(
                f"{len(incomplete_libraries)} planned libraries did not produce "
                f"pre-release AArch64 output: {listed}"
            ),
        )

    replacements = {**preserved, **translated}
    emit("apk_repack", {"libraries": len(replacements)})
    _repack_apk(source_apk, paths["unsigned"], replacements)

    signing = _package_apk(
        unsigned=paths["unsigned"],
        aligned=paths["aligned"],
        signed=paths["signed"],
        zipalign_command=zipalign_command,
        apksigner_command=apksigner_command,
        keystore=keystore,
        key_alias=key_alias,
        keystore_password_env=keystore_password_env,
        key_password_env=key_password_env,
        private_key=private_key,
        certificate=certificate,
        development_key=development_key,
        allow_unsigned=allow_unsigned,
    )
    packaged = Path(signing["output"]).resolve()
    _verify_packaged_libraries(packaged, set(v7))
    validation = (
        _run_apk_validation(
            validation_command,
            apk=packaged,
            source_apk=source_apk,
            timeout=validation_timeout,
        )
        if validation_command
        else {"status": "not_run", "execution_evidence_complete": False}
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_output = destination.with_name(f".{destination.name}.armport-tmp")
    shutil.copyfile(packaged, temporary_output)
    os.replace(temporary_output, destination)
    output_digest = sha256_file(destination)
    release_ready = bool(
        signing["status"] == "signed_and_verified"
        and signing.get("development_key") is not True
        and all(item["status"] == "translated" for item in library_results)
        and validation.get("status") == "passed"
        and validation.get("execution_evidence_complete") is True
    )
    report = {
        "schema_version": APK_REPORT_SCHEMA_VERSION,
        "status": "packaged" if signing["status"] == "signed_and_verified" else "unsigned_diagnostic",
        "release_ready": release_ready,
        "input": {"path": str(source_apk), "sha256": inventory["input_sha256"]},
        "output": {
            "path": str(destination),
            "sha256": output_digest,
            "size_bytes": destination.stat().st_size,
        },
        "plan_id": plan["plan_id"],
        "diagnostic_library_results": library_results,
        "config_sha256": config.sha256,
        "libraries": {
            "preserved_existing_arm64": [
                {"soname": name, "sha256": sha256_file(path)}
                for name, path in sorted(preserved.items())
            ],
            "translated": library_results,
            "counts": {
                "source_armv7": len(v7),
                "preserved_existing_arm64": len(preserved),
                "translated": len(translated),
            },
        },
        "packaging": signing,
        "validation": validation,
        "artifacts": {key: str(value) for key, value in paths.items()},
    }
    write_json(paths["report"], report)
    emit("apk_complete", {"status": report["status"], "release_ready": release_ready})
    return report


def inventory_apk(path: Path) -> dict[str, Any]:
    """Inventory an APK without extracting untrusted paths."""

    names: set[str] = set()
    native = []
    total = 0
    signature_entries = []
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ENTRIES:
            raise InputError(f"APK has more than {_MAX_ENTRIES} entries")
        for info in infos:
            name = _safe_member_name(info)
            if name in names:
                raise InputError(f"APK contains duplicate entry {name!r}")
            names.add(name)
            if info.flag_bits & 0x1:
                raise InputError(f"APK contains encrypted entry {name!r}")
            if info.compress_type not in _SUPPORTED_COMPRESSION:
                raise InputError(f"APK uses unsupported compression for {name!r}")
            total += info.file_size
            if total > _MAX_UNCOMPRESSED_BYTES:
                raise InputError("APK uncompressed size exceeds the safety limit")
            if info.compress_size and info.file_size / info.compress_size > _MAX_COMPRESSION_RATIO:
                raise InputError(f"APK entry {name!r} exceeds the compression-ratio limit")
            parts = PurePosixPath(name).parts
            if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                native.append(
                    {
                        "path": name,
                        "abi": parts[1],
                        "soname": parts[2],
                        "sha256": _zip_member_sha256(archive, info),
                        "size_bytes": info.file_size,
                        "compression": "stored" if info.compress_type == zipfile.ZIP_STORED else "deflated",
                    }
                )
            if _is_signature_entry(name):
                signature_entries.append(name)
    native.sort(key=lambda item: (str(item["abi"]), str(item["soname"])))
    return {
        "schema_version": 1,
        "status": "inventoried",
        "input": str(path.resolve()),
        "input_sha256": sha256_file(path),
        "entries": len(names),
        "uncompressed_bytes": total,
        "abis": sorted({str(item["abi"]) for item in native}),
        "native_libraries": native,
        "existing_signature_entries": sorted(signature_entries),
        "android": _androguard_metadata(path),
    }


def _translation_order(
    sources: dict[str, Path], selected: list[str]
) -> tuple[list[str], list[list[str]]]:
    dependencies = {
        name: _elf_needed(sources[name]) & set(selected) for name in selected
    }
    order: list[str] = []
    pending = {name: set(values) for name, values in dependencies.items()}
    while pending:
        ready = sorted(name for name, values in pending.items() if not values)
        if not ready:
            break
        for name in ready:
            order.append(name)
            pending.pop(name)
        for values in pending.values():
            values.difference_update(ready)
    cycles = [sorted(pending)] if pending else []
    order.extend(sorted(pending))
    return order, cycles


def _run_library_pipeline(
    source: Path,
    run_dir: Path,
    config: Path,
    library_paths: list[Path],
) -> dict[str, Any]:
    command = [
        sys.executable,
        "-m",
        "armport",
        "run",
        str(source),
        "--config",
        str(config),
        "--output-dir",
        str(run_dir),
    ]
    for path in library_paths:
        command.extend(["-L", str(path)])
    completed = subprocess.run(command, text=True, capture_output=True, check=False)
    if (run_dir / "summary.json").is_file():
        return read_json(run_dir / "summary.json")
    return {"status": "process_failed", "exit_code": completed.returncode}


def _repack_apk(source: Path, output: Path, replacements: dict[str, Path]) -> None:
    output.unlink(missing_ok=True)
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(
        output, "w", allowZip64=True
    ) as rebuilt:
        replacement_names = {f"lib/arm64-v8a/{name}" for name in replacements}
        for info in original.infolist():
            name = _safe_member_name(info)
            if _is_signature_entry(name) or name in replacement_names:
                continue
            data = original.read(info)
            rebuilt.writestr(_cloned_info(info), data)
        v7_infos = {
            PurePosixPath(info.filename).name: info
            for info in original.infolist()
            if info.filename.startswith("lib/armeabi-v7a/")
        }
        for soname, path in sorted(replacements.items()):
            target = f"lib/arm64-v8a/{soname}"
            template = v7_infos.get(soname)
            info = zipfile.ZipInfo(target, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = template.compress_type if template else zipfile.ZIP_STORED
            info.external_attr = (0o100644 & 0xFFFF) << 16
            rebuilt.writestr(info, path.read_bytes())


def _discover_workspace_testkey(
    config_path: Path, work_dir: Path
) -> tuple[Path, Path] | None:
    """Find the UI workspace's public AOSP development signing pair."""

    searched: set[Path] = set()
    for start in (config_path.resolve().parent, work_dir.resolve()):
        for ancestor in (start, *start.parents):
            if ancestor in searched:
                continue
            searched.add(ancestor)
            key = ancestor / "keys" / "testkey.pk8"
            certificate = ancestor / "keys" / "testkey.x509.pem"
            if key.is_file() and certificate.is_file():
                return key, certificate
    return None


def _package_apk(
    *,
    unsigned: Path,
    aligned: Path,
    signed: Path,
    zipalign_command: str | None,
    apksigner_command: str | None,
    keystore: Path | None,
    key_alias: str | None,
    keystore_password_env: str | None,
    key_password_env: str | None,
    private_key: Path | None,
    certificate: Path | None,
    development_key: bool,
    allow_unsigned: bool,
) -> dict[str, Any]:
    if allow_unsigned:
        return {
            "status": "unsigned_diagnostic",
            "output": str(unsigned),
            "zipalign": None,
            "apksigner": None,
            "signature_verified": False,
            "development_key": False,
        }
    zipalign_command = zipalign_command or _discover_android_tool("zipalign")
    apksigner_command = apksigner_command or _discover_android_tool("apksigner")
    required = {
        "zipalign_command": zipalign_command,
        "apksigner_command": apksigner_command,
    }
    if keystore is not None:
        required.update(
            {
                "key_alias": key_alias,
                "keystore_password_env": keystore_password_env,
            }
        )
    else:
        required.update({"private_key": private_key, "certificate": certificate})
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise InputError("signed APK output requires " + ", ".join(missing))
    assert zipalign_command and apksigner_command
    for label, path in (
        ("keystore", keystore),
        ("private key", private_key),
        ("certificate", certificate),
    ):
        if path is not None and not path.is_file():
            raise InputError(f"APK signing {label} does not exist: {path}")
    zipalign = _tool_arguments(zipalign_command, "zipalign")
    apksigner = _tool_arguments(apksigner_command, "apksigner")
    aligned.unlink(missing_ok=True)
    signed.unlink(missing_ok=True)
    _run_tool([*zipalign, "-f", "-P", "16", "4", str(unsigned), str(aligned)], "zipalign")
    sign = [*apksigner, "sign", "--out", str(signed)]
    if keystore is not None:
        assert key_alias and keystore_password_env
        if keystore_password_env not in os.environ:
            raise InputError(f"signing password environment variable {keystore_password_env!r} is unset")
        if key_password_env and key_password_env not in os.environ:
            raise InputError(f"key password environment variable {key_password_env!r} is unset")
        sign.extend(
            [
                "--ks",
                str(keystore.resolve()),
                "--ks-key-alias",
                key_alias,
                "--ks-pass",
                f"env:{keystore_password_env}",
            ]
        )
        if key_password_env:
            sign.extend(["--key-pass", f"env:{key_password_env}"])
    else:
        assert private_key and certificate
        sign.extend(
            ["--key", str(private_key.resolve()), "--cert", str(certificate.resolve())]
        )
    sign.append(str(aligned))
    _run_tool(sign, "apksigner sign")
    verification = _run_tool(
        [*apksigner, "verify", "--verbose", "--print-certs", str(signed)],
        "apksigner verify",
    )
    _run_tool([*zipalign, "-c", "-P", "16", "4", str(signed)], "zipalign verify")
    return {
        "status": "signed_and_verified",
        "output": str(signed),
        "signature_verified": True,
        "development_key": development_key,
        "zipalign": command_identity(zipalign_command, fallback_clang=False),
        "apksigner": command_identity(apksigner_command, fallback_clang=False),
        "verification_summary": _bounded_tool_output(verification.stdout),
        "keystore_sha256": sha256_file(keystore) if keystore else None,
        "key_alias_digest": stable_digest(key_alias) if key_alias else None,
        "private_key_sha256": sha256_file(private_key) if private_key else None,
        "certificate_sha256": sha256_file(certificate) if certificate else None,
    }


def _run_apk_validation(
    command: str,
    *,
    apk: Path,
    source_apk: Path,
    timeout: int,
) -> dict[str, Any]:
    if timeout <= 0:
        raise InputError("APK validation timeout must be positive")
    request = {
        "schema_version": 1,
        "task": "validate_rebuilt_apk",
        "source_apk": {"path": str(source_apk), "sha256": sha256_file(source_apk)},
        "translated_apk": {"path": str(apk), "sha256": sha256_file(apk)},
        "required_abi": "arm64-v8a",
    }
    try:
        completed = subprocess.run(
            shlex.split(command),
            input=json.dumps(request),
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"status": "failed", "execution_evidence_complete": False, "reason": str(error)}
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError:
        response = {}
    if not isinstance(response, dict):
        response = {}
    passed = bool(
        completed.returncode == 0
        and response.get("status") == "passed"
        and response.get("execution_evidence_complete") is True
    )
    return {
        "schema_version": 1,
        "status": "passed" if passed else "failed",
        "execution_evidence_complete": passed,
        "runner": command_identity(command, fallback_clang=False),
        "evidence": response.get("evidence") if passed else None,
        "reason": None if passed else str(response.get("reason") or "APK validation runner did not return complete passing evidence"),
    }


def _verify_packaged_libraries(path: Path, required: set[str]) -> None:
    inventory = inventory_apk(path)
    actual = {
        str(item["soname"])
        for item in inventory["native_libraries"]
        if item["abi"] == "arm64-v8a"
    }
    missing = sorted(required - actual)
    if missing:
        raise ToolchainError("rebuilt APK is missing ARM64 libraries: " + ", ".join(missing))
    with zipfile.ZipFile(path) as archive:
        for soname in sorted(required):
            temporary = path.parent / f".verify-{_safe_library_directory(soname)}"
            _write_zip_member(archive, f"lib/arm64-v8a/{soname}", temporary)
            try:
                _require_elf(temporary, machine="EM_AARCH64", elfclass=64)
            finally:
                temporary.unlink(missing_ok=True)


def _write_failed_report(
    report_path: Path,
    *,
    source_apk: Path,
    destination: Path,
    inventory: dict[str, Any],
    plan: dict[str, Any],
    library_results: list[dict[str, Any]],
    reason_code: str,
    reason: str,
) -> dict[str, Any]:
    report = {
        "schema_version": APK_REPORT_SCHEMA_VERSION,
        "status": "incomplete",
        "release_ready": False,
        "input": {"path": str(source_apk), "sha256": inventory["input_sha256"]},
        "output": None,
        "requested_output": str(destination),
        "plan_id": plan["plan_id"],
        "libraries": {"translated": library_results},
        "diagnostic_library_results": library_results,
        "failure": {"reason_code": reason_code, "reason": reason},
    }
    write_json(report_path, report)
    return report


def _safe_member_name(info: zipfile.ZipInfo) -> str:
    name = info.filename
    pure = PurePosixPath(name)
    if not name or "\\" in name or pure.is_absolute() or ".." in pure.parts:
        raise InputError(f"APK contains unsafe entry path {name!r}")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise InputError(f"APK contains symbolic-link entry {name!r}")
    return str(pure)


def _is_signature_entry(name: str) -> bool:
    upper = name.upper()
    if not upper.startswith("META-INF/"):
        return False
    leaf = upper.rsplit("/", 1)[-1]
    return leaf == "MANIFEST.MF" or leaf.endswith(_SIGNATURE_SUFFIXES)


def _cloned_info(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    cloned = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    cloned.compress_type = info.compress_type
    cloned.comment = info.comment
    cloned.extra = info.extra
    cloned.internal_attr = info.internal_attr
    cloned.external_attr = info.external_attr
    cloned.create_system = info.create_system
    cloned.flag_bits = info.flag_bits & ~0x1
    return cloned


def _write_zip_member(archive: zipfile.ZipFile, name: str, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with archive.open(name) as source, output.open("wb") as target:
        shutil.copyfileobj(source, target)


def _zip_member_sha256(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    import hashlib

    digest = hashlib.sha256()
    with archive.open(info) as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _require_elf(path: Path, *, machine: str, elfclass: int) -> None:
    try:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            actual_machine = str(elf.header["e_machine"])
            actual_class = int(elf.elfclass)
    except Exception as error:
        raise InputError(f"{path} is not a readable ELF: {error}") from error
    if actual_machine != machine or actual_class != elfclass:
        raise InputError(
            f"{path} must be ELF{elfclass} {machine}, got ELF{actual_class} {actual_machine}"
        )


def _elf_needed(path: Path) -> set[str]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic is None:
            return set()
        return {
            str(tag.needed)
            for tag in dynamic.iter_tags()
            if tag.entry.d_tag == "DT_NEEDED"
        }


def _tool_arguments(command: str, label: str) -> list[str]:
    try:
        values = shlex.split(command)
    except ValueError as error:
        raise InputError(f"invalid {label} command: {error}") from error
    if not values:
        raise InputError(f"{label} command is empty")
    return values


def _run_tool(arguments: Sequence[str], label: str) -> subprocess.CompletedProcess[str]:
    try:
        completed = subprocess.run(
            list(arguments), text=True, capture_output=True, check=False, timeout=300
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ToolchainError(f"{label} failed to execute: {error}") from error
    if completed.returncode != 0:
        diagnostic = _bounded_tool_output(completed.stderr or completed.stdout)
        raise ToolchainError(f"{label} failed ({completed.returncode}): {diagnostic}")
    return completed


def _bounded_tool_output(value: str) -> str:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    return " | ".join(lines[:12])[:2000]


def _safe_library_directory(soname: str) -> str:
    return "".join(character if character.isalnum() or character in "._-" else "_" for character in soname)


def _discover_android_tool(name: str) -> str | None:
    discovered = shutil.which(name)
    if discovered:
        return discovered
    executable_names = [name, f"{name}.exe", f"{name}.bat"]
    roots = [
        Path(value).expanduser()
        for variable in ("ANDROID_SDK_ROOT", "ANDROID_HOME")
        if (value := os.environ.get(variable))
    ]
    roots.extend(
        path
        for path in (
            Path.home() / "Android" / "Sdk",
            Path.home() / "Library" / "Android" / "sdk",
        )
        if path.is_dir()
    )
    candidates = []
    for root in roots:
        build_tools = root / "build-tools"
        if not build_tools.is_dir():
            continue
        for version in build_tools.iterdir():
            if not version.is_dir():
                continue
            for executable in executable_names:
                candidate = version / executable
                if candidate.is_file():
                    candidates.append(candidate)
    return str(max(candidates, key=_android_tool_version_key)) if candidates else None


def _android_tool_version_key(path: Path) -> tuple[tuple[int, ...], str]:
    numbers = tuple(
        int(part) for part in path.parent.name.replace("-", ".").split(".")
        if part.isdigit()
    )
    return numbers, path.parent.name


def _androguard_metadata(path: Path) -> dict[str, Any]:
    try:
        from androguard.core.apk import APK
    except ImportError:
        return {
            "status": "not_installed",
            "install_extra": "armport[apk]",
        }
    try:
        apk = APK(str(path))
        certificates = []
        for certificate in apk.get_certificates():
            digest = getattr(certificate, "sha256", None)
            certificates.append(
                {
                    "sha256": digest.hex() if isinstance(digest, bytes) else str(digest),
                    "subject": str(getattr(getattr(certificate, "subject", None), "human_friendly", "")),
                    "issuer": str(getattr(getattr(certificate, "issuer", None), "human_friendly", "")),
                }
            )
        return {
            "status": "parsed",
            "package": apk.get_package(),
            "app_name": apk.get_app_name(),
            "version_code": apk.get_androidversion_code(),
            "version_name": apk.get_androidversion_name(),
            "min_sdk": apk.get_min_sdk_version(),
            "target_sdk": apk.get_target_sdk_version(),
            "signed": bool(apk.is_signed()),
            "signature_schemes": {
                "v1": bool(apk.is_signed_v1()),
                "v2": bool(apk.is_signed_v2()),
                "v3": bool(apk.is_signed_v3()),
            },
            "certificates": certificates,
            "integrity_verification": "delegated_to_apksigner",
        }
    except Exception as error:
        return {
            "status": "parse_failed",
            "reason": str(error),
        }
