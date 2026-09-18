"""Strict Milestone-M target profiles and AArch64 dependency resolution."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import re
from typing import Any

from .errors import InputError
from .io import read_json, sha256_file, stable_digest

TARGET_PROFILE_SCHEMA_VERSION = 1
DEPENDENCY_RESOLUTION_SCHEMA_VERSION = 4
DEFAULT_PAGE_COMPATIBILITY = {
    "supported_host_page_sizes": [4096],
    "required_elf_load_alignment": 4096,
    "required_apk_native_entry_alignment": 4096,
    "apk_native_libraries_uncompressed": False,
}
_PROFILE_KEYS = {
    "schema_version",
    "name",
    "source_abi",
    "target_abi",
    "android_api_level",
    "ndk_sysroot_identity",
    "link_time_library_roots",
    "runtime_library_roots",
    "soname_aliases",
    "symbol_aliases",
    "symbol_contracts",
    "approved_adapter_shims",
    "device_runtime_validation_identity",
    "page_compatibility",
}
_REQUIRED_PROFILE_KEYS = _PROFILE_KEYS - {"symbol_contracts", "page_compatibility"}
_SHIM_KINDS = {
    "indirect_tail_call",
    "indirect_call",
    "jump_table_dispatch",
    "native_tls_pointer",
    "reviewed_syscall",
    "arm_helper_memory_barrier",
    "native_aapcs_frame",
    "symbol_adapter",
}
_IDENTITY_KEYS = {
    "ndk_sysroot_identity": {"name", "revision", "sysroot", "sha256"},
    "device_runtime_validation_identity": {
        "name",
        "fingerprint",
        "api_level",
        "architecture",
    },
}
_CONTRACT_KEYS = {"target_symbol", "source_signature", "target_signature", "wide_call"}
_WIDE_BOUNDARY_CLASSES = {
    "native_pointer_only", "native_layout_adapter", "bounded_low_copy_or_handle",
}
_WIDE_CONVERSIONS = {
    "identity64", "zero_extend32", "sign_extend32", "source_to_native",
    "native_to_source", "bounded_copy", "handle_lookup", "none",
}
_WIDE_ROLES = {
    "pointer", "data_pointer64", "signed_integer", "unsigned_integer",
    "size", "native_size", "void",
}
_WIDE_FAILURE_POLICIES = {
    "never", "negative_status_preserves_source", "null_preserves_source",
}
_WIDE_LOGICAL_EFFECTS = {
    "read_source", "write_source", "read_opaque", "write_opaque",
}
_WIDE_C_TYPES = {
    "int": "signed_integer",
    "int32_t": "signed_integer",
    "unsigned int": "unsigned_integer",
    "uint32_t": "unsigned_integer",
    "size_t": "size",
    "void": "void",
}
_RUNTIME_SUBDIRECTORIES = (
    "",
    "lib64",
    "system/lib64",
    "system_ext/lib64",
    "product/lib64",
    "vendor/lib64",
)
_NDK_BUILTIN_LIBRARIES: dict[str, dict[str, Any]] = {
    "libc.so": {"family": "bionic", "minimum_api_level": 1},
    "libm.so": {"family": "bionic_math", "minimum_api_level": 1},
    "libdl.so": {"family": "bionic_dynamic_linker", "minimum_api_level": 1},
    "liblog.so": {"family": "android_logging", "minimum_api_level": 3},
    "libz.so": {"family": "zlib", "minimum_api_level": 3},
    "libGLESv1_CM.so": {"family": "opengl_es_1", "minimum_api_level": 4},
    "libGLESv2.so": {"family": "opengl_es_2", "minimum_api_level": 5},
    "libEGL.so": {"family": "egl", "minimum_api_level": 9},
    "libandroid.so": {"family": "android_native_app", "minimum_api_level": 9},
    "libOpenSLES.so": {"family": "opensl_es", "minimum_api_level": 9},
    "libjnigraphics.so": {"family": "android_bitmap", "minimum_api_level": 8},
    "libOpenMAXAL.so": {"family": "openmax_al", "minimum_api_level": 14},
    "libGLESv3.so": {"family": "opengl_es_3", "minimum_api_level": 18},
    "libmediandk.so": {"family": "android_media", "minimum_api_level": 21},
    "libvulkan.so": {"family": "vulkan", "minimum_api_level": 24},
    "libcamera2ndk.so": {"family": "android_camera", "minimum_api_level": 24},
    "libaaudio.so": {"family": "aaudio", "minimum_api_level": 26},
    "libnativewindow.so": {"family": "android_native_window", "minimum_api_level": 26},
    "libsync.so": {"family": "android_sync", "minimum_api_level": 26},
    "libneuralnetworks.so": {
        "family": "android_neural_networks",
        "minimum_api_level": 27,
    },
    "libbinder_ndk.so": {"family": "android_binder", "minimum_api_level": 29},
}


def load_target_profile(path: Path) -> dict[str, Any]:
    """Load a strict profile and resolve its declared host-side paths."""

    resolved = path.resolve()
    value = read_json(resolved)
    if not isinstance(value, dict):
        raise InputError("target profile must be an object")
    unknown = sorted(set(value) - _PROFILE_KEYS)
    if unknown:
        raise InputError(f"target profile has unknown field: {unknown[0]}")
    missing = sorted(_REQUIRED_PROFILE_KEYS - set(value))
    if missing:
        raise InputError(f"target profile is missing field: {missing[0]}")
    if value.get("schema_version") != TARGET_PROFILE_SCHEMA_VERSION:
        raise InputError(
            f"target profile schema_version must be {TARGET_PROFILE_SCHEMA_VERSION}"
        )
    for key, expected in (
        ("source_abi", "armeabi-v7a"),
        ("target_abi", "arm64-v8a"),
    ):
        if value.get(key) != expected:
            raise InputError(f"target profile {key} must be {expected}")
    api = value.get("android_api_level")
    if isinstance(api, bool) or not isinstance(api, int) or api < 21:
        raise InputError(
            "target profile android_api_level must be at least 21 for AArch64"
        )
    name = value.get("name")
    if not isinstance(name, str) or not name.strip():
        raise InputError("target profile name must be a non-empty string")

    base = resolved.parent
    result = dict(value)
    for key in ("link_time_library_roots", "runtime_library_roots"):
        roots = value.get(key)
        if not isinstance(roots, list) or not all(
            isinstance(item, str) and item for item in roots
        ):
            raise InputError(f"target profile {key} must be an array of paths")
        result[key] = [_resolved_path(item, base) for item in roots]

    for key, allowed in _IDENTITY_KEYS.items():
        identity = value.get(key)
        if not isinstance(identity, dict):
            raise InputError(f"target profile {key} must be an object")
        extra = sorted(set(identity) - allowed)
        if extra:
            raise InputError(f"target profile {key} has unknown field: {extra[0]}")
        identity_name = identity.get("name")
        if not isinstance(identity_name, str) or not identity_name.strip():
            raise InputError(f"target profile {key}.name must be a non-empty string")
        normalized = dict(identity)
        if key == "ndk_sysroot_identity" and "sysroot" in normalized:
            normalized["sysroot"] = _resolved_path(normalized["sysroot"], base)
        if "sha256" in normalized and not _is_sha256(normalized["sha256"]):
            raise InputError(f"target profile {key}.sha256 must be a SHA-256 digest")
        result[key] = normalized

    validation_identity = result["device_runtime_validation_identity"]
    validation_arch = validation_identity.get("architecture")
    if validation_arch is not None and validation_arch not in {"aarch64", "arm64-v8a"}:
        raise InputError(
            "target profile device_runtime_validation_identity.architecture "
            "must be aarch64 or arm64-v8a"
        )
    validation_api = validation_identity.get("api_level")
    if validation_api is not None and validation_api != api:
        raise InputError(
            "target profile runtime validation API level must match android_api_level"
        )

    for key in ("soname_aliases", "symbol_aliases"):
        mapping = value.get(key)
        if not isinstance(mapping, dict) or not all(
            isinstance(source, str)
            and source
            and isinstance(target, str)
            and target
            for source, target in mapping.items()
        ):
            raise InputError(f"target profile {key} must map names to names")
        result[key] = dict(sorted(mapping.items()))

    contracts = value.get("symbol_contracts", {})
    if not isinstance(contracts, dict):
        raise InputError("target profile symbol_contracts must be an object")
    normalized_contracts: dict[str, dict[str, Any]] = {}
    for source, contract in contracts.items():
        if not isinstance(source, str) or not source or not isinstance(contract, dict):
            raise InputError("target profile symbol contracts must be named objects")
        extra = sorted(set(contract) - _CONTRACT_KEYS)
        if extra:
            raise InputError(
                f"target profile symbol contract {source!r} has unknown field: {extra[0]}"
            )
        required = {"target_symbol", "source_signature", "target_signature"} - set(contract)
        if required or not all(
            isinstance(contract.get(key), str) and contract[key].strip()
            for key in required | {"target_symbol", "source_signature", "target_signature"}
        ):
            raise InputError(
                f"target profile symbol contract {source!r} requires target_symbol, "
                "source_signature, and target_signature"
            )
        normalized_contracts[source] = {
            key: str(contract[key])
            for key in ("source_signature", "target_signature", "target_symbol")
        }
        if "wide_call" in contract:
            normalized_contracts[source]["wide_call"] = normalize_wide_call_contract(
                contract["wide_call"], source_symbol=source,
                target_symbol=contract["target_symbol"],
            )
            wide = normalized_contracts[source]["wide_call"]
            if (
                _wide_c_signature(contract["source_signature"], target=False)
                != wide["source_signature"]
                or _wide_c_signature(contract["target_signature"], target=True)
                != wide["target_signature"]
            ):
                raise InputError(
                    f"target profile wide call {source!r} disagrees with its C signatures"
                )
    result["symbol_contracts"] = dict(sorted(normalized_contracts.items()))

    shims = value.get("approved_adapter_shims")
    if not isinstance(shims, dict):
        raise InputError("target profile approved_adapter_shims must be an object")
    for symbol, shim in shims.items():
        if not isinstance(symbol, str) or not symbol or not isinstance(shim, dict):
            raise InputError("target profile adapter shims must be named objects")
        if shim.get("kind") not in _SHIM_KINDS:
            raise InputError(f"target profile shim {symbol!r} has unsupported kind")
        signature = shim.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            raise InputError(f"target profile shim {symbol!r} needs a signature")
        if shim.get("kind") == "symbol_adapter" and not isinstance(
            shim.get("target_symbol"), str
        ):
            raise InputError(
                f"target profile symbol adapter {symbol!r} needs target_symbol"
            )
        wide_call = normalized_contracts.get(symbol, {}).get("wide_call")
        if wide_call is not None and (
            wide_call["boundary_class"] != "native_pointer_only"
            and (shim.get("kind") != "symbol_adapter"
                 or shim.get("target_symbol") != wide_call["target_symbol"])
        ):
            raise InputError(
                f"target profile shim {symbol!r} disagrees with its wide call target"
            )
        if wide_call is not None and wide_call["boundary_class"] != "native_pointer_only" and (
            _wide_c_signature(signature, target=True) != wide_call["target_signature"]
        ):
            raise InputError(f"target profile shim {symbol!r} has the wrong target signature")
    for symbol, contract in normalized_contracts.items():
        wide_call = contract.get("wide_call")
        if wide_call is not None and wide_call["boundary_class"] != "native_pointer_only" and symbol not in shims:
            raise InputError(
                f"target profile wide call {symbol!r} requires a named approved adapter shim"
            )
    result["approved_adapter_shims"] = {
        shim_name: dict(record) for shim_name, record in sorted(shims.items())
    }
    result["page_compatibility"] = normalize_page_compatibility(
        value.get("page_compatibility")
    )
    result["profile_path"] = str(resolved)
    result["profile_sha256"] = sha256_file(resolved)
    result["profile_id"] = stable_digest(
        {key: result.get(key) for key in sorted(_PROFILE_KEYS)}
    )
    return result


def _wide_c_signature(value: str, *, target: bool) -> dict[str, Any]:
    """Parse only the unambiguous C subset admitted by wide call contracts."""

    match = re.fullmatch(r"\s*([^(),]+?)\s*\(\s*([^()]*)\s*\)\s*", value)
    if match is None:
        raise InputError("wide call has an unsupported C signature")
    result_type, arguments_text = match.groups()

    def role(type_text: str) -> str:
        item = " ".join(type_text.strip().split())
        if item.endswith("*"):
            base = item[:-1].strip()
            if re.fullmatch(
                r"(?:(?:const|volatile) )*(?:void|char|unsigned char|"
                r"struct [A-Za-z_][A-Za-z_0-9]*)", base,
            ):
                return "data_pointer64" if target else "pointer"
        found = _WIDE_C_TYPES.get(item)
        if found is not None:
            return "native_size" if target and found == "size" else found
        raise InputError("wide call has an unsupported C type")

    arguments = [] if arguments_text.strip() in {"", "void"} else [
        role(item) for item in arguments_text.split(",")
    ]
    if "void" in arguments or len(arguments) > 4:
        raise InputError("wide call has an unsupported C argument")
    returned = role(result_type)
    return {"arguments": arguments, "return_role": None if returned == "void" else returned}


def normalize_wide_call_contract(
    value: Any, *, source_symbol: str, target_symbol: str,
) -> dict[str, Any]:
    """Validate one reviewed, typed external wide call without inferring an ABI."""

    keys = {
        "adapter_id", "operation", "boundary_class", "source_signature", "target_signature",
        "argument_rules", "return_rule", "families", "direction", "failure",
        "runtime_requirements", "may_retain_pointer", "may_invoke_callback",
        "logical_effects", "size_argument", "max_bytes",
    }
    if not isinstance(value, dict) or set(value) != keys:
        raise InputError(f"wide call {source_symbol!r} requires the complete typed contract")
    if not isinstance(value["boundary_class"], str) or value["boundary_class"] not in _WIDE_BOUNDARY_CLASSES:
        raise InputError(f"wide call {source_symbol!r} has an unsupported boundary class")
    if not isinstance(value["adapter_id"], str) or not value["adapter_id"]:
        raise InputError(f"wide call {source_symbol!r} needs an adapter ID")
    if not isinstance(value["operation"], str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z_0-9]*", value["operation"]
    ):
        raise InputError(f"wide call {source_symbol!r} needs a named operation")
    signatures = {}
    for key in ("source_signature", "target_signature"):
        signature = value[key]
        if (not isinstance(signature, dict) or set(signature) != {"arguments", "return_role"}
                or not isinstance(signature["arguments"], list)
                or len(signature["arguments"]) > 4
                or any(not isinstance(role, str) or role not in _WIDE_ROLES - {"void"}
                       for role in signature["arguments"])
                or (signature["return_role"] is not None and (
                    not isinstance(signature["return_role"], str)
                    or signature["return_role"] not in _WIDE_ROLES))):
            raise InputError(f"wide call {source_symbol!r} has an invalid {key}")
        signatures[key] = {
            "arguments": list(signature["arguments"]),
            "return_role": signature["return_role"],
        }
    source = signatures["source_signature"]
    target = signatures["target_signature"]
    rules = value["argument_rules"]
    if (not isinstance(rules, list)
            or len(rules) != len(source["arguments"])
            or len(rules) != len(target["arguments"])):
        raise InputError(f"wide call {source_symbol!r} has incomplete argument rules")
    normalized_rules = []
    for index, (rule, source_role, target_role) in enumerate(zip(
        rules, source["arguments"], target["arguments"]
    )):
        if (not isinstance(rule, dict)
                or set(rule) != {"source_width", "target_width", "conversion", "ownership", "nullable", "alias"}
                or type(rule["source_width"]) is not int
                or rule["source_width"] != 32
                or type(rule["target_width"]) is not int
                or rule["target_width"] != (64 if target_role in {"data_pointer64", "native_size"} else 32)
                or not isinstance(rule["conversion"], str)
                or rule["conversion"] not in _WIDE_CONVERSIONS
                or not isinstance(rule["ownership"], str)
                or rule["ownership"] not in {"borrowed", "transferred", "none"}
                or type(rule["nullable"]) is not bool
                or not isinstance(rule["alias"], str)
                or rule["alias"] not in {"preserved", "none"}):
            raise InputError(f"wide call {source_symbol!r} has an invalid argument rule {index}")
        if source_role == "pointer":
            if (target_role != "data_pointer64" or rule["conversion"] != "identity64"
                    or rule["ownership"] != "borrowed" or rule["alias"] != "preserved"):
                raise InputError(f"wide call {source_symbol!r} would lose a pointer at argument {index}")
        elif source_role == "size":
            if (target_role != "native_size" or rule["conversion"] != "zero_extend32"
                    or rule["ownership"] != "none" or rule["nullable"]
                    or rule["alias"] != "none"):
                raise InputError(f"wide call {source_symbol!r} has an unproved size conversion")
        elif (source_role != target_role or rule["conversion"] != "none"
              or rule["ownership"] != "none" or rule["nullable"]
              or rule["alias"] != "none"):
            raise InputError(f"wide call {source_symbol!r} changes a scalar argument")
        normalized_rules.append(dict(rule))
    returned = value["return_rule"]
    if source["return_role"] in {None, "void"}:
        if returned is not None or target["return_role"] not in {None, "void"}:
            raise InputError(f"wide call {source_symbol!r} has an unexpected return")
    elif (not isinstance(returned, dict)
          or set(returned) != {"source_width", "target_width", "conversion", "ownership", "nullable", "alias"}
          or type(returned["source_width"]) is not int or returned["source_width"] != 32
          or type(returned["target_width"]) is not int
          or returned["target_width"] != (64 if target["return_role"] in {"data_pointer64", "native_size"} else 32)
          or not isinstance(returned["conversion"], str)
          or returned["conversion"] not in _WIDE_CONVERSIONS
          or not isinstance(returned["ownership"], str)
          or returned["ownership"] not in {"borrowed", "transferred", "none"}
          or type(returned["nullable"]) is not bool
          or not isinstance(returned["alias"], str)
          or returned["alias"] not in {"preserved", "none"}):
        raise InputError(f"wide call {source_symbol!r} has an invalid return rule")
    elif source["return_role"] == "pointer":
        if (target["return_role"] != "data_pointer64"
                or returned["conversion"] != "identity64"
                or returned["ownership"] != "borrowed"
                or returned["alias"] != "preserved"):
            raise InputError(f"wide call {source_symbol!r} would truncate its return")
    elif (source["return_role"] != target["return_role"]
          or returned["conversion"] != "none"
          or returned["ownership"] != "none" or returned["nullable"]
          or returned["alias"] != "none"):
        raise InputError(f"wide call {source_symbol!r} changes a scalar return")

    families = value["families"]
    if (not isinstance(families, list) or not families
            or any(not isinstance(item, str) or not item for item in families)
            or families != sorted(set(families))):
        raise InputError(f"wide call {source_symbol!r} needs ordered layout families")
    boundary_class = value["boundary_class"]
    direction = value["direction"]
    if (not isinstance(direction, str)
            or direction not in {"none", "source_to_native", "native_to_source", "bidirectional"}
            or (boundary_class == "native_pointer_only" and direction != "none")
            or (boundary_class == "native_layout_adapter" and direction == "none")):
        raise InputError(f"wide call {source_symbol!r} has no exact conversion direction")
    if boundary_class == "bounded_low_copy_or_handle":
        raise InputError(f"wide call {source_symbol!r} needs a separately verified low-copy adapter")
    if boundary_class == "native_layout_adapter" and len(families) != 1:
        raise InputError(f"wide call {source_symbol!r} must name one layout family")
    if (type(value["may_retain_pointer"]) is not bool
            or value["may_retain_pointer"]
            or type(value["may_invoke_callback"]) is not bool
            or value["may_invoke_callback"]):
        raise InputError(f"wide call {source_symbol!r} may retain or call back through a wide pointer")
    if (not isinstance(value["failure"], str)
            or value["failure"] not in _WIDE_FAILURE_POLICIES
            or not isinstance(value["runtime_requirements"], list)
            or any(not isinstance(item, str) or not item for item in value["runtime_requirements"])
            or value["runtime_requirements"] != sorted(set(value["runtime_requirements"]))
            or not isinstance(value["logical_effects"], list)
            or not value["logical_effects"]
            or any(not isinstance(item, str) or item not in _WIDE_LOGICAL_EFFECTS
                   for item in value["logical_effects"])
            or value["logical_effects"] != sorted(set(value["logical_effects"]))):
        raise InputError(f"wide call {source_symbol!r} has incomplete failure or effect policy")
    effects = set(value["logical_effects"])
    if (boundary_class == "native_layout_adapter" and (
            direction in {"source_to_native", "bidirectional"} and "read_source" not in effects
            or direction in {"native_to_source", "bidirectional"} and "write_source" not in effects
            or effects - {"read_source", "write_source"}
    )):
        raise InputError(f"wide call {source_symbol!r} has effects inconsistent with conversion")
    if boundary_class == "native_pointer_only" and effects - {"read_opaque", "write_opaque"}:
        raise InputError(f"wide call {source_symbol!r} inspects an opaque layout")
    if value["failure"] == "negative_status_preserves_source" and source["return_role"] != "signed_integer":
        raise InputError(f"wide call {source_symbol!r} has no negative status return")
    size_argument = value["size_argument"]
    max_bytes = value["max_bytes"]
    if (type(max_bytes) is not int or not 0 < max_bytes <= 0xffffffff
            or (size_argument is None and boundary_class != "native_layout_adapter")
            or (size_argument is not None and (
                type(size_argument) is not int
                or not 0 <= size_argument < len(source["arguments"])
                or source["arguments"][size_argument] != "size"))):
        raise InputError(f"wide call {source_symbol!r} has no bounded source length")
    return {
        "adapter_id": value["adapter_id"],
        "operation": value["operation"],
        "target": source_symbol,
        "target_symbol": target_symbol,
        "boundary_class": boundary_class,
        **signatures,
        "argument_rules": normalized_rules,
        "return_rule": dict(returned) if returned is not None else None,
        "families": list(families),
        "direction": direction,
        "failure": value["failure"],
        "runtime_requirements": list(value["runtime_requirements"]),
        "may_retain_pointer": False,
        "may_invoke_callback": False,
        "logical_effects": list(value["logical_effects"]),
        "size_argument": size_argument,
        "max_bytes": max_bytes,
    }


def normalize_page_compatibility(value: Any = None) -> dict[str, Any]:
    """Validate and normalize the produced-file page compatibility policy.

    An omitted policy retains the existing 4 KiB behavior.  The policy is
    about declared output properties; it never reports the current host page
    size and never changes the guest address contract.
    """

    if value is None:
        return {
            key: (list(item) if isinstance(item, list) else item)
            for key, item in DEFAULT_PAGE_COMPATIBILITY.items()
        }
    if not isinstance(value, dict):
        raise InputError("target profile page_compatibility must be an object")
    allowed = set(DEFAULT_PAGE_COMPATIBILITY)
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise InputError(
            f"target profile page_compatibility has unknown field: {unknown[0]}"
        )
    missing = sorted(allowed - set(value))
    if missing:
        raise InputError(
            f"target profile page_compatibility is missing field: {missing[0]}"
        )

    supported = value.get("supported_host_page_sizes")
    if not isinstance(supported, list) or not supported:
        raise InputError(
            "target profile page_compatibility.supported_host_page_sizes "
            "must be a non-empty array"
        )
    normalized_supported: list[int] = []
    for size in supported:
        _validate_page_size(size, "supported host page size")
        normalized_supported.append(size)
    if normalized_supported != sorted(set(normalized_supported)):
        raise InputError(
            "target profile page_compatibility.supported_host_page_sizes "
            "must be sorted and duplicate-free"
        )

    required_elf = value.get(
        "required_elf_load_alignment",
        DEFAULT_PAGE_COMPATIBILITY["required_elf_load_alignment"],
    )
    required_apk = value.get(
        "required_apk_native_entry_alignment",
        DEFAULT_PAGE_COMPATIBILITY["required_apk_native_entry_alignment"],
    )
    _validate_page_size(required_elf, "required ELF load alignment")
    _validate_page_size(required_apk, "required APK native-entry alignment")
    strongest_host = normalized_supported[-1]
    if required_elf < strongest_host or required_apk < strongest_host:
        raise InputError(
            "target profile page_compatibility requirements must cover the "
            "strongest supported host page size"
        )
    uncompressed = value.get(
        "apk_native_libraries_uncompressed",
        DEFAULT_PAGE_COMPATIBILITY["apk_native_libraries_uncompressed"],
    )
    if type(uncompressed) is not bool:
        raise InputError(
            "target profile page_compatibility.apk_native_libraries_uncompressed "
            "must be boolean"
        )
    return {
        "supported_host_page_sizes": normalized_supported,
        "required_elf_load_alignment": required_elf,
        "required_apk_native_entry_alignment": required_apk,
        "apk_native_libraries_uncompressed": uncompressed,
    }


def _validate_page_size(value: Any, label: str) -> None:
    if (
        type(value) is not int
        or value <= 0
        or value & (value - 1)
        or value > 1024 * 1024
    ):
        raise InputError(f"{label} must be a power-of-two size no larger than 1 MiB")


def resolve_target_dependencies(
    *,
    source_inventory: dict[str, Any],
    profile: dict[str, Any],
    target_reference_elf: Path | None = None,
) -> dict[str, Any]:
    """Resolve the complete logical graph only to approved AArch64 ELFs."""

    source_dependencies = [
        str(item) for item in source_inventory.get("dynamic", {}).get("needed", [])
    ]
    aliases = dict(profile.get("soname_aliases", {}))
    link_roots = _candidate_roots(profile, runtime=False)
    runtime_roots = _candidate_roots(profile, runtime=True)
    logical_graph = _logical_source_graph(source_inventory, source_dependencies)
    target_reference = (
        _audit_target_reference(
            source_inventory=source_inventory,
            target_reference_elf=target_reference_elf,
            aliases=aliases,
        )
        if target_reference_elf is not None
        else {"status": "not_configured"}
    )

    dependency_by_target: dict[str, dict[str, Any]] = {}
    source_to_target: dict[str, str] = {}
    pending: deque[tuple[str, str | None, bool]] = deque(
        (str(aliases.get(name, name)), name, True) for name in source_dependencies
    )
    while pending:
        target_name, source_name, direct = pending.popleft()
        if source_name is not None:
            source_to_target[source_name] = target_name
        existing = dependency_by_target.get(target_name)
        if existing is not None:
            if direct:
                existing["direct"] = True
                if source_name not in existing["source_dependencies"]:
                    existing["source_dependencies"].append(source_name)
            continue
        resolution = _resolve_one_dependency(
            source_name=source_name,
            target_name=target_name,
            direct=direct,
            link_roots=link_roots,
            runtime_roots=runtime_roots,
            target_reference=target_reference,
            android_api_level=int(profile["android_api_level"]),
        )
        dependency_by_target[target_name] = resolution
        chosen = resolution.get("chosen_link")
        if resolution["status"] != "resolved" or not isinstance(chosen, dict):
            continue
        for needed in chosen.get("needed", []):
            transitive_name = str(aliases.get(str(needed), str(needed)))
            resolution["target_dependencies"].append(transitive_name)
            pending.append((transitive_name, None, False))

    dependencies = sorted(
        dependency_by_target.values(),
        key=lambda item: (not bool(item["direct"]), str(item["target_dependency"])),
    )
    selected = [
        item["chosen_link"] for item in dependencies if item.get("status") == "resolved"
    ]
    runtime_selected = [
        item["chosen_runtime"]
        for item in dependencies
        if item.get("status") == "resolved" and item.get("chosen_runtime")
    ]
    target_graph = _target_dependency_graph(dependencies)

    symbol_resolutions = _resolve_symbols(
        source_inventory=source_inventory,
        profile=profile,
        dependencies=dependencies,
        selected=selected,
        source_to_target=source_to_target,
    )
    unresolved_dependencies = [
        item for item in dependencies if item["status"] != "resolved"
    ]
    unresolved_symbols = [
        item for item in symbol_resolutions if item["status"] == "unresolved"
    ]
    status = (
        "resolved"
        if not unresolved_dependencies and not unresolved_symbols
        else "unresolved"
    )
    result = {
        "schema_version": DEPENDENCY_RESOLUTION_SCHEMA_VERSION,
        "status": status,
        "profile": {
            "name": profile["name"],
            "id": profile["profile_id"],
            "sha256": profile["profile_sha256"],
            "source_abi": profile["source_abi"],
            "target_abi": profile["target_abi"],
            "android_api_level": profile["android_api_level"],
            "ndk_sysroot_identity": profile.get("ndk_sysroot_identity", {}),
            "device_runtime_validation_identity": profile.get(
                "device_runtime_validation_identity", {}
            ),
        },
        "logical_source_graph": logical_graph,
        "target_reference": target_reference,
        "target_dependency_graph": target_graph,
        "dependencies": dependencies,
        "ndk_builtin_dependencies": [
            {
                "target_dependency": item["target_dependency"],
                "status": item["status"],
                **item["library_classification"],
            }
            for item in dependencies
            if item["library_classification"]["kind"] == "android_ndk_builtin"
        ],
        "symbols": symbol_resolutions,
        "direct_target_sonames": [
            source_to_target[name]
            for name in source_dependencies
            if source_to_target.get(name) in dependency_by_target
            and dependency_by_target[source_to_target[name]]["status"] == "resolved"
        ],
        "selected_library_paths": sorted({item["path"] for item in selected}),
        "selected_library_roots": sorted(
            {str(Path(item["path"]).parent) for item in selected}
        ),
        "selected_sonames": sorted(
            {str(item.get("soname") or Path(item["path"]).name) for item in selected}
        ),
        "runtime_libraries": sorted(runtime_selected, key=lambda item: item["path"]),
        "approved_adapter_shims": dict(profile.get("approved_adapter_shims", {})),
        "user_overrides": {
            "soname_aliases": dict(profile.get("soname_aliases", {})),
            "symbol_aliases": dict(profile.get("symbol_aliases", {})),
            "symbol_contracts": dict(profile.get("symbol_contracts", {})),
        },
        "counts": {
            "direct_dependencies": len(source_dependencies),
            "target_dependencies": len(dependencies),
            "resolved_dependencies": len(dependencies) - len(unresolved_dependencies),
            "unresolved_dependencies": len(unresolved_dependencies),
            "ndk_builtin_dependencies": sum(
                item["library_classification"]["kind"] == "android_ndk_builtin"
                for item in dependencies
            ),
            "resolved_or_adapted_symbols": len(symbol_resolutions)
            - len(unresolved_symbols),
            "unresolved_symbols": len(unresolved_symbols),
        },
        "wrong_architecture_is_never_a_candidate": True,
        "unresolved_imports_fail_closed": True,
        "logical_graph_precedes_target_selection": True,
    }
    result["resolution_id"] = stable_digest(result)
    return result


def target_profile_import_lowerings(
    resolution: dict[str, Any],
) -> dict[str, dict[str, str]]:
    """Expose reviewed target aliases/adapters through the shared engine contract."""

    result: dict[str, dict[str, str]] = {}
    for item in resolution.get("symbols", []):
        source = str(item.get("source_symbol", ""))
        target = str(item.get("target_symbol", ""))
        reason = item.get("reason_code")
        if not source or not target or source == target:
            continue
        if item.get("status") not in {"resolved", "adapter"}:
            continue
        result[source] = {
            "kind": (
                "target_symbol_alias"
                if reason == "TARGET_REVIEWED_SYMBOL_ALIAS"
                else "target_profile_adapter"
            ),
            "target": target,
        }
    return dict(sorted(result.items()))


def wide_call_adapters_for_resolution(
    resolution: dict[str, Any],
) -> list[dict[str, Any]]:
    """Expose only exact, resolved reviewed wide call boundaries to closure."""

    return [
        dict(item["wide_call"])
        for item in resolution.get("symbols", [])
        if item.get("status") in {"resolved", "adapter"}
        and isinstance(item.get("wide_call"), dict)
    ]


def bind_runtime_symbols(
    resolution: dict[str, Any], *, runtime_name: str, symbols: list[str]
) -> dict[str, Any]:
    """Bind a generated runtime's imports to exactly one resolved target ELF.

    Generated support objects are not part of the ARM32 source inventory, so
    their imports cannot be silently inferred by ``_resolve_symbols``.  This
    adjacent gate applies the same exact-provider policy to their declared
    symbol set without changing the source dependency graph.
    """

    required = sorted(set(symbols))
    if not runtime_name or not required or len(required) != len(symbols):
        raise InputError("runtime symbol binding requires unique named symbols")
    if resolution.get("status") == "not_configured":
        return {
            "schema_version": 1,
            "runtime": runtime_name,
            "status": "not_configured",
            "resolved": 0,
            "required": len(required),
            "reason_counts": {"TARGET_PROFILE_NOT_CONFIGURED": len(required)},
            "symbols": [],
        }
    providers: dict[str, set[str]] = {}
    for dependency in resolution.get("dependencies", []):
        if dependency.get("status") != "resolved":
            continue
        library = dependency.get("chosen_link")
        if not isinstance(library, dict):
            continue
        soname = str(
            library.get("soname") or Path(str(library.get("path", ""))).name
        )
        for symbol in library.get("exports", []):
            providers.setdefault(str(symbol), set()).add(soname)
    records = []
    reason_counts: dict[str, int] = {}
    for symbol in required:
        matches = sorted(providers.get(symbol, set()))
        if len(matches) == 1:
            status = "resolved"
            reason = "TARGET_EXACT_AARCH64_SYMBOL"
        elif matches:
            status = "unresolved"
            reason = "TARGET_SYMBOL_PROVIDER_AMBIGUOUS"
        else:
            status = "unresolved"
            reason = "TARGET_SYMBOL_NOT_FOUND"
        if status != "resolved":
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
        records.append({
            "symbol": symbol,
            "status": status,
            "reason_code": reason,
            "providers": matches,
        })
    resolved = sum(item["status"] == "resolved" for item in records)
    return {
        "schema_version": 1,
        "runtime": runtime_name,
        "status": "resolved" if resolved == len(required) else "unresolved",
        "resolved": resolved,
        "required": len(required),
        "reason_counts": dict(sorted(reason_counts.items())),
        "symbols": records,
    }


def _audit_target_reference(
    *,
    source_inventory: dict[str, Any],
    target_reference_elf: Path,
    aliases: dict[str, str],
) -> dict[str, Any]:
    """Corroborate dependency names against a paired AArch64 consumer ELF.

    The reference is evidence about the target build's dependency surface.  It
    is deliberately never returned as a dependency provider: an application
    library which needs libEGL.so is not an implementation of libEGL.so.
    """

    resolved = target_reference_elf.resolve()
    if not resolved.is_file():
        raise InputError(f"target reference ELF does not exist: {resolved}")
    inspected = _inspect_aarch64_library(resolved)
    source_dynamic = source_inventory.get("dynamic", {})
    source_soname = source_dynamic.get("soname")
    expected_target_soname = (
        str(aliases.get(str(source_soname), str(source_soname)))
        if source_soname
        else None
    )
    target_soname = inspected.get("soname") or resolved.name
    if expected_target_soname and target_soname != expected_target_soname:
        raise InputError(
            "TARGET_REFERENCE_SONAME_MISMATCH: "
            f"expected {expected_target_soname}, found {target_soname}"
        )

    target_dependencies = set(str(item) for item in inspected.get("needed", []))
    mappings: list[dict[str, Any]] = []
    mapped_targets: set[str] = set()
    for source_name in source_dynamic.get("needed", []):
        source_dependency = str(source_name)
        target_dependency = str(aliases.get(source_dependency, source_dependency))
        mapped_targets.add(target_dependency)
        confirmed = target_dependency in target_dependencies
        mappings.append(
            {
                "source_dependency": source_dependency,
                "target_dependency": target_dependency,
                "status": "confirmed" if confirmed else "not_observed",
                "reason_code": (
                    "TARGET_REFERENCE_EXACT_DEPENDENCY"
                    if confirmed and source_dependency == target_dependency
                    else (
                        "TARGET_REFERENCE_REVIEWED_ALIAS"
                        if confirmed
                        else "TARGET_REFERENCE_DEPENDENCY_NOT_OBSERVED"
                    )
                ),
            }
        )

    source_imports = {
        str(item.get("name", "")).split("@", 1)[0]
        for item in (
            source_inventory.get("symbols", {}).get("imports", [])
            + source_inventory.get("symbols", {}).get("undefined", [])
        )
        if item.get("name")
    }
    target_imports = set(str(item) for item in inspected.get("imports", []))
    return {
        "status": "accepted",
        "role": "paired_aarch64_consumer_evidence",
        "path": inspected["path"],
        "sha256": inspected["sha256"],
        "machine": inspected["machine"],
        "source_soname": source_soname,
        "target_soname": target_soname,
        "dependency_mappings": mappings,
        "target_only_dependencies": sorted(target_dependencies - mapped_targets),
        "source_only_mapped_dependencies": sorted(mapped_targets - target_dependencies),
        "import_comparison": {
            "shared": sorted(source_imports & target_imports),
            "source_only": sorted(source_imports - target_imports),
            "target_only": sorted(target_imports - source_imports),
            "counts": {
                "source": len(source_imports),
                "target": len(target_imports),
                "shared": len(source_imports & target_imports),
            },
        },
        "is_dependency_provider": False,
        "reference_is_corroborating_evidence_not_resolution_truth": True,
    }


def _target_reference_dependency_evidence(
    *,
    source_name: str | None,
    target_name: str,
    target_reference: dict[str, Any],
) -> dict[str, Any]:
    if target_reference.get("status") != "accepted":
        return {"status": "not_configured"}
    if source_name is None:
        return {
            "status": "not_applicable",
            "reason_code": "TARGET_REFERENCE_TRANSITIVE_DEPENDENCY",
        }
    for mapping in target_reference.get("dependency_mappings", []):
        if (
            mapping.get("source_dependency") == source_name
            and mapping.get("target_dependency") == target_name
        ):
            return dict(mapping)
    return {
        "status": "not_observed",
        "source_dependency": source_name,
        "target_dependency": target_name,
        "reason_code": "TARGET_REFERENCE_DEPENDENCY_NOT_OBSERVED",
    }


def _resolve_one_dependency(
    *,
    source_name: str | None,
    target_name: str,
    direct: bool,
    link_roots: list[tuple[Path, str]],
    runtime_roots: list[tuple[Path, str]],
    target_reference: dict[str, Any],
    android_api_level: int,
) -> dict[str, Any]:
    classification = _library_classification(target_name, android_api_level)
    link_candidates = _inspect_candidates(target_name, link_roots)
    runtime_candidates = _inspect_candidates(target_name, runtime_roots)
    for candidate in link_candidates + runtime_candidates:
        candidate["library_classification"] = classification
    valid_link = [item for item in link_candidates if item.get("status") == "accepted"]
    valid_runtime = [
        item for item in runtime_candidates if item.get("status") == "accepted"
    ]
    if not classification["api_level_compatible"]:
        reason = "TARGET_NDK_LIBRARY_UNAVAILABLE_AT_API"
    elif len(valid_link) != 1:
        reason = "TARGET_LIBRARY_NOT_FOUND" if not valid_link else "TARGET_LIBRARY_AMBIGUOUS"
    elif len(valid_runtime) != 1:
        reason = (
            "TARGET_RUNTIME_LIBRARY_NOT_FOUND"
            if not valid_runtime
            else "TARGET_RUNTIME_LIBRARY_AMBIGUOUS"
        )
    else:
        reason = (
            "TARGET_EXACT_AARCH64_SONAME"
            if source_name in {None, target_name}
            else "TARGET_REVIEWED_SONAME_ALIAS"
        )
    resolved = (
        classification["api_level_compatible"]
        and len(valid_link) == 1
        and len(valid_runtime) == 1
    )
    result: dict[str, Any] = {
        "source_dependency": source_name,
        "source_dependencies": [source_name] if source_name is not None else [],
        "target_dependency": target_name,
        "direct": direct,
        "status": "resolved" if resolved else "unresolved",
        "reason_code": reason,
        "library_classification": classification,
        "link_candidates": link_candidates,
        "runtime_candidates": runtime_candidates,
        "target_dependencies": [],
        "abi_notes": [
            "source dependency name is evidence only",
            "selected files are ELF64 little-endian AArch64",
            (
                "NDK library-level API availability is checked here; exact "
                "symbol availability comes from the selected API stub"
                if classification["kind"] == "android_ndk_builtin"
                else "non-builtin dependency requires explicit profile roots"
            ),
        ],
        "target_reference_evidence": _target_reference_dependency_evidence(
            source_name=source_name,
            target_name=target_name,
            target_reference=target_reference,
        ),
    }
    # Compatibility with the initial M report shape.
    result["candidates"] = link_candidates
    if resolved:
        result["chosen"] = valid_link[0]
        result["chosen_link"] = valid_link[0]
        result["chosen_runtime"] = valid_runtime[0]
    return result


def _library_classification(name: str, android_api_level: int) -> dict[str, Any]:
    builtin = _NDK_BUILTIN_LIBRARIES.get(name)
    if builtin is None:
        return {
            "kind": "profile_library",
            "api_level": android_api_level,
            "api_level_compatible": True,
        }
    minimum = int(builtin["minimum_api_level"])
    return {
        "kind": "android_ndk_builtin",
        "family": str(builtin["family"]),
        "minimum_api_level": minimum,
        "api_level": android_api_level,
        "api_level_compatible": android_api_level >= minimum,
        "link_name": name.removeprefix("lib").removesuffix(".so"),
        "library_minimum_is_not_symbol_availability": True,
    }


def _inspect_candidates(
    name: str, roots: list[tuple[Path, str]]
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for root, origin in roots:
        candidate = root / name
        if not candidate.is_file():
            continue
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            inspected = _inspect_aarch64_library(candidate)
            if inspected.get("soname") not in {None, name}:
                raise InputError("TARGET_SONAME_MISMATCH")
            inspected["origin"] = origin
            candidates.append(inspected)
        except (InputError, OSError) as error:
            candidates.append(
                {
                    "path": str(resolved),
                    "status": "rejected",
                    "reason_code": str(error),
                    "origin": origin,
                }
            )
    return candidates


def _candidate_roots(
    profile: dict[str, Any], *, runtime: bool
) -> list[tuple[Path, str]]:
    roots: list[tuple[Path, str]] = []
    if runtime:
        for configured in profile.get("runtime_library_roots", []):
            root = Path(configured)
            for relative in _RUNTIME_SUBDIRECTORIES:
                roots.append((root / relative, "runtime_root"))
    else:
        for configured in profile.get("link_time_library_roots", []):
            roots.append((Path(configured), "explicit_link_root"))
        sysroot_value = profile.get("ndk_sysroot_identity", {}).get("sysroot")
        if sysroot_value:
            sysroot = Path(str(sysroot_value))
            api = int(profile["android_api_level"])
            roots.extend(
                [
                    (
                        sysroot / "usr/lib/aarch64-linux-android" / str(api),
                        "ndk_sysroot_api",
                    ),
                    (
                        sysroot / "usr/lib/aarch64-linux-android",
                        "ndk_sysroot_common",
                    ),
                ]
            )
    result: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for root, origin in roots:
        resolved = root.resolve()
        if resolved not in seen:
            seen.add(resolved)
            result.append((resolved, origin))
    return result


def _resolve_symbols(
    *,
    source_inventory: dict[str, Any],
    profile: dict[str, Any],
    dependencies: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    source_to_target: dict[str, str],
) -> list[dict[str, Any]]:
    providers: dict[str, list[dict[str, Any]]] = {}
    for library in selected:
        for symbol in library.get("exports", []):
            providers.setdefault(str(symbol), []).append(library)
    aliases = dict(profile.get("symbol_aliases", {}))
    contracts = dict(profile.get("symbol_contracts", {}))
    shims = dict(profile.get("approved_adapter_shims", {}))
    source_records: dict[str, dict[str, Any]] = {}
    for item in (
        source_inventory.get("symbols", {}).get("imports", [])
        + source_inventory.get("symbols", {}).get("undefined", [])
    ):
        if item.get("name"):
            source_records.setdefault(str(item["name"]).split("@", 1)[0], item)

    results: list[dict[str, Any]] = []
    for source_symbol, source_record in sorted(source_records.items()):
        contract = contracts.get(source_symbol)
        configured_target = (
            str(contract["target_symbol"])
            if contract is not None
            else str(aliases.get(source_symbol, source_symbol))
        )
        shim = shims.get(source_symbol)
        target_symbol = (
            str(shim.get("target_symbol"))
            if isinstance(shim, dict)
            and shim.get("kind") == "symbol_adapter"
            and shim.get("target_symbol")
            else configured_target
        )
        matches = list(providers.get(target_symbol, []))
        version = source_record.get("version", {})
        provider_hint = version.get("library") if isinstance(version, dict) else None
        target_hint = source_to_target.get(str(provider_hint)) if provider_hint else None
        if target_hint:
            hinted = [
                item
                for item in matches
                if (item.get("soname") or Path(item["path"]).name) == target_hint
            ]
            if hinted:
                matches = hinted

        wide_call = contract.get("wide_call") if isinstance(contract, dict) else None
        wide_shim = (
            isinstance(shim, dict)
            and shim.get("kind") == "symbol_adapter"
            and shim.get("target_symbol") == target_symbol
        )
        wide_signature_matches = True
        if wide_call is not None:
            try:
                wide_signature_matches = (
                    _wide_c_signature(contract["source_signature"], target=False)
                    == wide_call["source_signature"]
                    and _wide_c_signature(contract["target_signature"], target=True)
                    == wide_call["target_signature"]
                    and (
                        not wide_shim
                        or _wide_c_signature(shim["signature"], target=True)
                        == wide_call["target_signature"]
                    )
                )
            except (InputError, KeyError, TypeError):
                wide_signature_matches = False
        if wide_call is not None and (
            wide_call["target_symbol"] != target_symbol
            or not wide_signature_matches
            or (wide_call["boundary_class"] != "native_pointer_only" and not wide_shim)
        ):
            status = "unresolved"
            reason = "TARGET_WIDE_ADAPTER_CONTRACT_MISMATCH"
        elif contract is not None and contract["source_signature"] != contract["target_signature"] and wide_call is None:
            status = "unresolved"
            reason = "TARGET_SYMBOL_CALLING_CONTRACT_MISMATCH"
        elif len(matches) > 1:
            status = "unresolved"
            reason = "TARGET_SYMBOL_PROVIDER_AMBIGUOUS"
        elif len(matches) == 1 and isinstance(shim, dict) and shim.get("kind") == "symbol_adapter":
            status = "adapter"
            reason = "TARGET_APPROVED_ABI_ADAPTER"
        elif len(matches) == 1:
            status = "resolved"
            reason = (
                "TARGET_EXACT_AARCH64_SYMBOL"
                if target_symbol == source_symbol
                else "TARGET_REVIEWED_SYMBOL_ALIAS"
            )
        else:
            status = "unresolved"
            reason = (
                "TARGET_ADAPTER_IMPLEMENTATION_NOT_FOUND"
                if source_symbol in shims
                else "TARGET_SYMBOL_NOT_FOUND"
            )
        record: dict[str, Any] = {
            "source_symbol": source_symbol,
            "target_symbol": target_symbol,
            "status": status,
            "reason_code": reason,
            "providers": [
                {
                    "soname": item.get("soname") or Path(item["path"]).name,
                    "path": item["path"],
                    "sha256": item["sha256"],
                    "library_classification": item.get(
                        "library_classification", {"kind": "profile_library"}
                    ),
                }
                for item in matches
            ],
        }
        if contract is not None:
            record["calling_contract"] = contract
            if wide_call is not None:
                record["wide_call"] = wide_call
        if source_symbol in shims:
            record["adapter"] = shims[source_symbol]
        results.append(record)
    return results


def _logical_source_graph(
    inventory: dict[str, Any], dependencies: list[str]
) -> dict[str, Any]:
    module_id = str(inventory.get("module_id", "source-module"))
    nodes = [{"id": module_id, "kind": "source_module"}]
    edges: list[dict[str, Any]] = []
    for name in dependencies:
        node_id = f"source-dependency:{name}"
        nodes.append({"id": node_id, "kind": "source_dependency", "soname": name})
        edges.append({"from": module_id, "to": node_id, "kind": "DT_NEEDED"})
    imports = sorted(
        {
            str(item.get("name", "")).split("@", 1)[0]
            for item in (
                inventory.get("symbols", {}).get("imports", [])
                + inventory.get("symbols", {}).get("undefined", [])
            )
            if item.get("name")
        }
    )
    for name in imports:
        node_id = f"source-symbol:{name}"
        nodes.append({"id": node_id, "kind": "source_import", "symbol": name})
        edges.append({"from": module_id, "to": node_id, "kind": "undefined_symbol"})
    return {
        "nodes": sorted(nodes, key=lambda item: item["id"]),
        "edges": sorted(edges, key=lambda item: (item["from"], item["to"])),
    }


def _target_dependency_graph(dependencies: list[dict[str, Any]]) -> dict[str, Any]:
    nodes = [
        {
            "id": f"target-dependency:{item['target_dependency']}",
            "kind": "target_dependency",
            "soname": item["target_dependency"],
            "status": item["status"],
            **(
                {
                    "path": item["chosen_link"]["path"],
                    "sha256": item["chosen_link"]["sha256"],
                }
                if item.get("chosen_link")
                else {}
            ),
        }
        for item in dependencies
    ]
    edges = [
        {
            "from": f"target-dependency:{item['target_dependency']}",
            "to": f"target-dependency:{needed}",
            "kind": "DT_NEEDED",
        }
        for item in dependencies
        for needed in item.get("target_dependencies", [])
    ]
    return {
        "nodes": sorted(nodes, key=lambda item: item["id"]),
        "edges": sorted(edges, key=lambda item: (item["from"], item["to"])),
    }


def _inspect_aarch64_library(path: Path) -> dict[str, Any]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover
        raise InputError("pyelftools is required for target resolution") from error

    with path.open("rb") as handle:
        try:
            elf = ELFFile(handle)
        except Exception as error:
            raise InputError("TARGET_NOT_ELF") from error
        if elf.elfclass != 64 or not elf.little_endian:
            raise InputError("TARGET_WRONG_ELF_CLASS_OR_ENDIAN")
        machine = elf.header["e_machine"]
        if machine not in {"EM_AARCH64", 183}:
            raise InputError("TARGET_WRONG_MACHINE")
        dynamic = elf.get_section_by_name(".dynamic")
        soname: str | None = None
        needed: list[str] = []
        if dynamic is not None:
            for tag in dynamic.iter_tags():
                if tag.entry.d_tag == "DT_SONAME":
                    soname = str(tag.soname)
                elif tag.entry.d_tag == "DT_NEEDED":
                    needed.append(str(tag.needed))
        exports: set[str] = set()
        imports: set[str] = set()
        dynamic_symbols = elf.get_section_by_name(".dynsym")
        if dynamic_symbols is not None:
            for symbol in dynamic_symbols.iter_symbols():
                if not symbol.name:
                    continue
                name = symbol.name.split("@", 1)[0]
                if symbol["st_shndx"] == "SHN_UNDEF":
                    imports.add(name)
                else:
                    exports.add(name)
    return {
        "status": "accepted",
        "path": str(path.resolve()),
        "sha256": sha256_file(path.resolve()),
        "elf_class": 64,
        "little_endian": True,
        "machine": "AArch64",
        "soname": soname,
        "needed": sorted(set(needed)),
        "exports": sorted(exports),
        "imports": sorted(imports),
    }


def _resolved_path(value: Any, base: Path) -> str:
    if not isinstance(value, str) or not value:
        raise InputError("target profile path must be a non-empty string")
    path = Path(value).expanduser()
    return str(path.resolve() if path.is_absolute() else (base / path).resolve())


def _is_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True
