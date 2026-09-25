"""Strict release-profile loading for the one-command pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .address_profile import resolve_address_profile
from .errors import InputError
from .io import read_json, sha256_file

CONFIG_SCHEMA_VERSION = 1

_ROOT_KEYS = {
    "schema_version",
    "output_dir",
    "target_profile",
    "target_reference_elf",
    "provider",
    "analysis",
    "translation",
    "toolchain",
    "validation",
    "release",
    "apk",
}
_SECTION_KEYS = {
    "analysis": {"prototypes", "max_instructions"},
    "translation": {
        "layouts",
        "target_style",
        "route",
        "address_profile",
        "mproj_cache",
        "mproj_pretranslator",
        "dynarmic_helper",
        "dynarmic_lock",
        "dynarmic_limits",
        "jobs",
        "model_jobs",
        "model_request_limit",
        "resource_budget",
        "allow_partial",
        "force",
    },
    "toolchain": {
        "assembler",
        "runtime_compiler",
        "linker",
        "target",
        "sysroot",
        "allow_non_android_toolchain",
        "library_paths",
        "libraries",
        "linker_arguments",
    },
    "validation": {"loader", "differential", "application"},
    "release": {"reproducibility_runs"},
    "apk": {
        "keystore",
        "key_alias",
        "keystore_password_env",
        "key_password_env",
        "private_key",
        "certificate",
        "allow_unsigned",
        "validation_command",
        "validation_timeout",
        "preserve_existing_arm64",
    },
}
_TRANSLATION_RESOURCE_KEYS = {
    "estimated_worker_bytes",
    "memory_reserve_bytes",
    "memory_headroom_percent",
    "memory_limit_bytes",
}
_RUNNER_KEYS = {"command", "timeout"}
_SUITE_RUNNER_KEYS = {"suite", "command", "timeout"}
_TARGET_STYLES = {"debug", "speed", "size", "unknown_production"}


@dataclass(frozen=True, slots=True)
class LoadedRunConfig:
    path: Path
    sha256: str
    settings: dict[str, Any]
    provider: dict[str, Any] | None


def load_run_config(path: Path) -> LoadedRunConfig:
    """Load and validate one release profile without accepting unknown fields."""

    resolved = path.resolve()
    value = read_json(resolved)
    _reject_unknown("config", value, _ROOT_KEYS)
    if value.get("schema_version") != CONFIG_SCHEMA_VERSION:
        raise InputError(
            f"{resolved}: schema_version must be {CONFIG_SCHEMA_VERSION}"
        )

    settings: dict[str, Any] = {}
    base = resolved.parent
    if "output_dir" in value:
        settings["output_dir"] = _path(
            value["output_dir"], base, "config.output_dir"
        )
    if "target_profile" in value:
        settings["target_profile"] = _path(
            value["target_profile"], base, "config.target_profile"
        )
    if "target_reference_elf" in value:
        settings["target_reference_elf"] = _path(
            value["target_reference_elf"],
            base,
            "config.target_reference_elf",
        )

    for section_name in _SECTION_KEYS:
        section = value.get(section_name, {})
        _mapping(section, f"config.{section_name}")
        _reject_unknown(
            f"config.{section_name}", section, _SECTION_KEYS[section_name]
        )

    analysis = value.get("analysis", {})
    if "prototypes" in analysis:
        settings["prototypes"] = _path(
            analysis["prototypes"], base, "config.analysis.prototypes"
        )
    if "max_instructions" in analysis:
        settings["max_instructions"] = _positive_int(
            analysis["max_instructions"], "config.analysis.max_instructions"
        )

    translation = value.get("translation", {})
    if "layouts" in translation:
        settings["layouts"] = _path(
            translation["layouts"], base, "config.translation.layouts"
        )
    if "target_style" in translation:
        style = _string(
            translation["target_style"], "config.translation.target_style"
        )
        if style not in _TARGET_STYLES:
            raise InputError(
                "config.translation.target_style must be debug, speed, size, "
                "or unknown_production"
            )
        settings["target_style"] = style
    if "route" in translation:
        settings["translation_route"] = _translation_route(
            translation["route"], "config.translation.route"
        )
    if "address_profile" in translation:
        if translation["address_profile"] is None:
            raise InputError(
                "config.translation.address_profile must be compat32 or wide_data64"
            )
        settings["address_profile"] = resolve_address_profile(
            translation["address_profile"]
        )
    for key in (
        "mproj_cache", "mproj_pretranslator", "dynarmic_helper", "dynarmic_lock",
        "dynarmic_limits",
    ):
        if key in translation:
            settings[key] = _path(
                translation[key], base, f"config.translation.{key}"
            )
    if "mproj_cache" in translation and "mproj_pretranslator" in translation:
        raise InputError(
            "config.translation must choose mproj_cache or mproj_pretranslator, not both"
        )
    if "jobs" in translation:
        settings["jobs"] = _positive_int(
            translation["jobs"], "config.translation.jobs"
        )
    for key in ("model_jobs", "model_request_limit"):
        if key in translation:
            settings[key] = _positive_int(
                translation[key], f"config.translation.{key}"
            )
    if "resource_budget" in translation:
        resource_budget = _mapping(
            translation["resource_budget"],
            "config.translation.resource_budget",
        )
        _reject_unknown(
            "config.translation.resource_budget",
            resource_budget,
            _TRANSLATION_RESOURCE_KEYS,
        )
        required = {
            "estimated_worker_bytes",
            "memory_reserve_bytes",
            "memory_headroom_percent",
        }
        missing = sorted(required - set(resource_budget))
        if missing:
            raise InputError(
                "config.translation.resource_budget is missing field: "
                + missing[0]
            )
        headroom = resource_budget["memory_headroom_percent"]
        if (
            isinstance(headroom, bool)
            or not isinstance(headroom, (int, float))
            or not 0 <= float(headroom) < 100
        ):
            raise InputError(
                "config.translation.resource_budget.memory_headroom_percent "
                "must be a number in [0, 100)"
            )
        reserve = resource_budget["memory_reserve_bytes"]
        if isinstance(reserve, bool) or not isinstance(reserve, int) or reserve < 0:
            raise InputError(
                "config.translation.resource_budget.memory_reserve_bytes "
                "must be a nonnegative integer"
            )
        parsed_resource_budget: dict[str, Any] = {
            "estimated_worker_bytes": _positive_int(
                resource_budget["estimated_worker_bytes"],
                "config.translation.resource_budget.estimated_worker_bytes",
            ),
            "memory_reserve_bytes": reserve,
            "memory_headroom_percent": float(headroom),
        }
        if "memory_limit_bytes" in resource_budget:
            parsed_resource_budget["memory_limit_bytes"] = _positive_int(
                resource_budget["memory_limit_bytes"],
                "config.translation.resource_budget.memory_limit_bytes",
            )
        settings["translation_resource_budget"] = parsed_resource_budget
    for key in ("allow_partial", "force"):
        if key in translation:
            settings[key] = _boolean(
                translation[key], f"config.translation.{key}"
            )

    toolchain = value.get("toolchain", {})
    for key in ("assembler", "runtime_compiler", "linker", "target"):
        if key in toolchain:
            settings[key] = _string(
                toolchain[key], f"config.toolchain.{key}"
            )
    if "sysroot" in toolchain:
        settings["sysroot"] = _path(
            toolchain["sysroot"], base, "config.toolchain.sysroot"
        )
    if "allow_non_android_toolchain" in toolchain:
        settings["allow_non_android_toolchain"] = _boolean(
            toolchain["allow_non_android_toolchain"],
            "config.toolchain.allow_non_android_toolchain",
        )
    if "library_paths" in toolchain:
        settings["library_paths"] = [
            _path(item, base, f"config.toolchain.library_paths[{index}]")
            for index, item in enumerate(
                _list(toolchain["library_paths"], "config.toolchain.library_paths")
            )
        ]
    for key in ("libraries", "linker_arguments"):
        if key in toolchain:
            settings[key] = [
                _string(item, f"config.toolchain.{key}[{index}]")
                for index, item in enumerate(
                    _list(toolchain[key], f"config.toolchain.{key}")
                )
            ]

    validation = value.get("validation", {})
    for name, setting_prefix, suite_required in (
        ("loader", "loader", False),
        ("differential", "validation", True),
        ("application", "application", True),
    ):
        if name not in validation:
            continue
        runner = validation[name]
        _mapping(runner, f"config.validation.{name}")
        _reject_unknown(
            f"config.validation.{name}",
            runner,
            _SUITE_RUNNER_KEYS if suite_required else _RUNNER_KEYS,
        )
        if "command" not in runner:
            raise InputError(f"config.validation.{name}.command is required")
        settings[f"{setting_prefix}_command"] = _string(
            runner["command"], f"config.validation.{name}.command"
        )
        if suite_required:
            if "suite" not in runner:
                raise InputError(f"config.validation.{name}.suite is required")
            settings[f"{setting_prefix}_suite"] = _path(
                runner["suite"], base, f"config.validation.{name}.suite"
            )
        if "timeout" in runner:
            settings[f"{setting_prefix}_timeout"] = _positive_int(
                runner["timeout"], f"config.validation.{name}.timeout"
            )

    release = value.get("release", {})
    if "reproducibility_runs" in release:
        runs = _positive_int(
            release["reproducibility_runs"],
            "config.release.reproducibility_runs",
        )
        if runs < 2:
            raise InputError(
                "config.release.reproducibility_runs must be at least 2"
            )
        settings["reproducibility_runs"] = runs

    apk = value.get("apk", {})
    for key in ("keystore", "private_key", "certificate"):
        if key in apk:
            settings[f"apk_{key}"] = _path(
                apk[key], base, f"config.apk.{key}"
            )
    for key in (
        "key_alias",
        "keystore_password_env",
        "key_password_env",
        "validation_command",
    ):
        if key in apk:
            settings[f"apk_{key}"] = _string(
                apk[key], f"config.apk.{key}"
            )
    if "validation_timeout" in apk:
        settings["apk_validation_timeout"] = _positive_int(
            apk["validation_timeout"], "config.apk.validation_timeout"
        )
    for key in ("allow_unsigned", "preserve_existing_arm64"):
        if key in apk:
            settings[f"apk_{key}"] = _boolean(
                apk[key], f"config.apk.{key}"
            )

    provider = _provider(value.get("provider"), base)
    return LoadedRunConfig(
        path=resolved,
        sha256=sha256_file(resolved),
        settings=settings,
        provider=provider,
    )


def _provider(value: Any, base: Path) -> dict[str, Any] | None:
    if value is None:
        return None
    _mapping(value, "config.provider")
    kind = _string(value.get("kind"), "config.provider.kind")
    common = {"kind", "timeout"}
    if kind == "command":
        allowed = common | {"command"}
        required = "command"
    elif kind == "http":
        allowed = common | {"url", "token_env"}
        required = "url"
    elif kind == "record":
        allowed = common | {"directory"}
        required = "directory"
    else:
        raise InputError(
            "config.provider.kind must be command, http, or record"
        )
    _reject_unknown("config.provider", value, allowed)
    if required not in value:
        raise InputError(f"config.provider.{required} is required")

    result: dict[str, Any] = {"kind": kind}
    if kind == "command":
        result["command"] = _string(
            value["command"], "config.provider.command"
        )
    elif kind == "http":
        result["url"] = _string(value["url"], "config.provider.url")
        if "token_env" in value:
            result["token_env"] = _string(
                value["token_env"], "config.provider.token_env"
            )
    else:
        result["directory"] = _path(
            value["directory"], base, "config.provider.directory"
        )
    if "timeout" in value:
        result["timeout"] = _positive_int(
            value["timeout"], "config.provider.timeout"
        )
    return result


def _mapping(value: Any, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"{location} must be an object")
    return value


def _list(value: Any, location: str) -> list[Any]:
    if not isinstance(value, list):
        raise InputError(f"{location} must be an array")
    return value


def _reject_unknown(
    location: str, value: dict[str, Any], allowed: set[str]
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise InputError(f"{location} has unknown field: {unknown[0]}")


def _string(value: Any, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{location} must be a non-empty string")
    return value


def _positive_int(value: Any, location: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise InputError(f"{location} must be a positive integer")
    return value


def _boolean(value: Any, location: str) -> bool:
    if not isinstance(value, bool):
        raise InputError(f"{location} must be a boolean")
    return value


def _translation_route(value: Any, location: str) -> list[str]:
    route = [
        _string(item, f"{location}[{index}]")
        for index, item in enumerate(_list(value, location))
    ]
    if not route:
        raise InputError(f"{location} must contain at least one engine")
    if len(route) != len(set(route)):
        raise InputError(f"{location} cannot contain duplicate engines")
    return route


def _path(value: Any, base: Path, location: str) -> Path:
    path = Path(_string(value, location)).expanduser()
    return path if path.is_absolute() else (base / path).resolve()
