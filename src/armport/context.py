"""Source-free function signatures from imports, JNI names, and user evidence."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .address_profile import resolve_address_profile
from .memory_calls import DEALLOCATOR_POINTER_ARGUMENTS

def _prototype(
    arguments: list[str],
    return_role: str,
    *,
    variadic: bool = False,
) -> dict[str, Any]:
    return {
        "arguments": [{"role": role} for role in arguments],
        "return_role": return_role,
        "variadic": variadic,
        "arguments_complete": True,
        "provenance": "builtin_android_bionic",
        "confidence": 1.0,
    }


_BUILTIN_PROTOTYPES = {
    "malloc": _prototype(["size"], "pointer"),
    "calloc": _prototype(["size", "size"], "pointer"),
    "realloc": _prototype(["pointer", "size"], "pointer"),
    "free": _prototype(["pointer"], "void"),
    "memalign": _prototype(["size", "size"], "pointer"),
    "aligned_alloc": _prototype(["size", "size"], "pointer"),
    "posix_memalign": _prototype(["pointer", "size", "size"], "signed_integer"),
    "memcpy": _prototype(["pointer", "pointer", "size"], "pointer"),
    "memmove": _prototype(["pointer", "pointer", "size"], "pointer"),
    "memset": _prototype(["pointer", "signed_integer", "size"], "pointer"),
    "memcmp": _prototype(["pointer", "pointer", "size"], "signed_integer"),
    "bcopy": _prototype(["pointer", "pointer", "size"], "void"),
    "bzero": _prototype(["pointer", "size"], "void"),
    "__memcpy_chk": _prototype(
        ["pointer", "pointer", "size", "size"], "pointer"
    ),
    "__memmove_chk": _prototype(
        ["pointer", "pointer", "size", "size"], "pointer"
    ),
    "__memset_chk": _prototype(
        ["pointer", "signed_integer", "size", "size"], "pointer"
    ),
    "__aeabi_memcpy": _prototype(["pointer", "pointer", "size"], "void"),
    "__aeabi_memcpy4": _prototype(["pointer", "pointer", "size"], "void"),
    "__aeabi_memcpy8": _prototype(["pointer", "pointer", "size"], "void"),
    "__aeabi_memmove": _prototype(["pointer", "pointer", "size"], "void"),
    "__aeabi_memmove4": _prototype(["pointer", "pointer", "size"], "void"),
    "__aeabi_memmove8": _prototype(["pointer", "pointer", "size"], "void"),
    "strlen": _prototype(["pointer"], "size"),
    "strnlen": _prototype(["pointer", "size"], "size"),
    "strcmp": _prototype(["pointer", "pointer"], "signed_integer"),
    "strncmp": _prototype(["pointer", "pointer", "size"], "signed_integer"),
    "strcpy": _prototype(["pointer", "pointer"], "pointer"),
    "strncpy": _prototype(["pointer", "pointer", "size"], "pointer"),
    "printf": _prototype(["pointer"], "signed_integer", variadic=True),
    "fprintf": _prototype(
        ["pointer", "pointer"], "signed_integer", variadic=True
    ),
    "sprintf": _prototype(
        ["pointer", "pointer"], "signed_integer", variadic=True
    ),
    "snprintf": _prototype(
        ["pointer", "size", "pointer"], "signed_integer", variadic=True
    ),
    "vsnprintf": _prototype(
        ["pointer", "size", "pointer", "pointer"], "signed_integer"
    ),
    "__android_log_print": _prototype(
        ["signed_integer", "pointer", "pointer"],
        "signed_integer",
        variadic=True,
    ),
    "__android_log_vprint": _prototype(
        ["signed_integer", "pointer", "pointer", "pointer"],
        "signed_integer",
    ),
    "_Znwj": _prototype(["size"], "pointer"),
    "_Znaj": _prototype(["size"], "pointer"),
    "_ZnwjRKSt9nothrow_t": _prototype(["size", "pointer"], "pointer"),
    "_ZnajRKSt9nothrow_t": _prototype(["size", "pointer"], "pointer"),
}

_WIDE_DEALLOCATOR_PROTOTYPES = {
    name: _prototype(
        ["pointer", *(["size"] if "Pvj" in name else []),
         *(["unsigned_integer"] if "align_val_t" in name else [])],
        "void",
    )
    for name in DEALLOCATOR_POINTER_ARGUMENTS
    if name != "free"
}


def build_signature_context(
    packets: list[dict[str, Any]],
    *,
    inventory: dict[str, Any] | None,
    user_prototypes: dict[str, Any] | None,
    address_profile: str | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Merge relevant built-ins, exact JNI evidence, then user overrides."""

    relevant = {
        _base_symbol(name)
        for packet in packets
        for name in [packet["symbol"], *packet.get("calls", [])]
    }
    if inventory:
        relevant.update(
            _base_symbol(item["name"])
            for item in (
                inventory.get("symbols", {}).get("imports", [])
                + inventory.get("symbols", {}).get("undefined", [])
            )
        )

    known = {
        name: deepcopy(prototype)
        for name, prototype in _BUILTIN_PROTOTYPES.items()
        if name in relevant
    }
    if resolve_address_profile(address_profile) == "wide_data64":
        known.update(
            {
                name: deepcopy(prototype)
                for name, prototype in _WIDE_DEALLOCATOR_PROTOTYPES.items()
                if name in relevant
            }
        )
    jni_records: list[dict[str, Any]] = []
    for packet in packets:
        parsed = parse_jni_symbol(packet["symbol"])
        if parsed is None:
            continue
        prototype, metadata = parsed
        known[packet["symbol"]] = prototype
        jni_records.append(
            {
                "function_id": packet["function_id"],
                "symbol": packet["symbol"],
                **metadata,
            }
        )

    registration_records = _registration_context(packets, inventory)
    for record in registration_records:
        target = record.get("function_id")
        signature = record.get("signature")
        if not target or not signature:
            continue
        parsed_arguments = _parse_jni_argument_descriptor(signature)
        if parsed_arguments is None:
            continue
        packet = next(
            (item for item in packets if item["function_id"] == target), None
        )
        if packet is None:
            continue
        known[packet["symbol"]] = {
            "arguments": [
                {"role": "pointer", "jni_role": "JNIEnv"},
                {"role": "pointer", "jni_role": "receiver"},
                *({"role": role} for role in parsed_arguments),
            ],
            "return_role": _jni_return_role(signature),
            "variadic": False,
            "arguments_complete": True,
            "provenance": "relocation_backed_jni_registration",
            "confidence": 1.0,
        }

    overrides = (user_prototypes or {}).get("functions", {})
    for name, raw in overrides.items():
        if not isinstance(raw, dict):
            raise ValueError(f"prototype for {name!r} must be an object")
        record = deepcopy(raw)
        record["provenance"] = "user_prototype"
        record.setdefault("confidence", 1.0)
        known[str(name)] = record

    evidence = {
        "builtin_registry": {
            "name": "android_bionic_minimal",
            "matched_symbols": sorted(
                name
                for name, value in known.items()
                if value.get("provenance") == "builtin_android_bionic"
            ),
        },
        "jni_exports": sorted(jni_records, key=lambda item: item["function_id"]),
        "jni_registrations": registration_records,
        "user_overrides": sorted(str(name) for name in overrides),
    }
    return dict(sorted(known.items())), evidence


def parse_jni_symbol(
    symbol: str,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Parse only information encoded by the conventional JNI symbol itself."""

    if symbol == "JNI_OnLoad":
        return (
            {
                "arguments": [
                    {"role": "pointer", "jni_role": "JavaVM"},
                    {"role": "pointer", "jni_role": "reserved"},
                ],
                "return_role": "signed_integer",
                "variadic": False,
                "arguments_complete": True,
                "provenance": "conventional_jni_export",
                "confidence": 1.0,
            },
            {"kind": "JNI_OnLoad", "arguments_encoded": True},
        )
    if symbol == "JNI_OnUnload":
        return (
            {
                "arguments": [
                    {"role": "pointer", "jni_role": "JavaVM"},
                    {"role": "pointer", "jni_role": "reserved"},
                ],
                "return_role": "void",
                "variadic": False,
                "arguments_complete": True,
                "provenance": "conventional_jni_export",
                "confidence": 1.0,
            },
            {"kind": "JNI_OnUnload", "arguments_encoded": True},
        )
    if not symbol.startswith("Java_"):
        return None

    body = symbol[5:]
    short_name, separator, encoded_arguments = body.partition("__")
    boundary = _last_unescaped_jni_separator(short_name)
    if boundary < 0:
        return None
    class_name = _decode_jni_name(short_name[:boundary])
    method_name = _decode_jni_name(short_name[boundary + 1 :])
    roles = (
        _parse_jni_argument_descriptor(
            f"({_decode_jni_name(encoded_arguments)})V"
        )
        if separator
        else None
    )
    arguments = [
        {"role": "pointer", "jni_role": "JNIEnv"},
        {"role": "pointer", "jni_role": "receiver"},
    ]
    if roles is not None:
        arguments.extend({"role": role} for role in roles)
    return (
        {
            "arguments": arguments,
            "return_role": "unknown",
            "variadic": False,
            "arguments_complete": roles is not None,
            "provenance": "conventional_jni_export",
            "confidence": 1.0 if roles is not None else 0.85,
        },
        {
            "kind": "native_method",
            "class_name": class_name,
            "method_name": method_name,
            "arguments_encoded": roles is not None,
        },
    )


def _registration_context(
    packets: list[dict[str, Any]], inventory: dict[str, Any] | None
) -> list[dict[str, Any]]:
    if not inventory:
        return []
    packet_by_location = {
        (
            item.get("extraction_evidence", {})
            .get("boundary", {})
            .get("section_index"),
            item.get("extraction_evidence", {})
            .get("boundary", {})
            .get("section_offset"),
        ): item["function_id"]
        for item in packets
    }
    result: list[dict[str, Any]] = []
    for raw in inventory.get("jni", {}).get("registered_methods", []):
        record = deepcopy(raw)
        location = record.get("target", {})
        record["function_id"] = packet_by_location.get(
            (location.get("section_index"), location.get("section_offset"))
        )
        result.append(record)
    return sorted(
        result,
        key=lambda item: (
            str(item.get("name")),
            str(item.get("signature")),
            str(item.get("function_id")),
        ),
    )


def _parse_jni_argument_descriptor(signature: str) -> list[str] | None:
    if signature.startswith("!"):
        signature = signature[1:]
    if not signature.startswith("(") or ")" not in signature:
        return None
    arguments, _, remainder = signature[1:].partition(")")
    if not remainder:
        return None
    roles: list[str] = []
    index = 0
    while index < len(arguments):
        role, index = _jni_type(arguments, index)
        if role is None:
            return None
        roles.append(role)
    return roles


def _jni_return_role(signature: str) -> str:
    if signature.startswith("!"):
        signature = signature[1:]
    if ")" not in signature:
        return "unknown"
    descriptor = signature.split(")", 1)[1]
    if descriptor == "V":
        return "void"
    role, end = _jni_type(descriptor, 0)
    return role if role is not None and end == len(descriptor) else "unknown"


def _jni_type(value: str, index: int) -> tuple[str | None, int]:
    if index >= len(value):
        return None, index
    marker = value[index]
    if marker in "ZBCSI":
        return (
            "unsigned_integer" if marker in {"Z", "C"} else "signed_integer"
        ), index + 1
    if marker == "J":
        return "signed_integer_64", index + 1
    if marker in "FD":
        return "floating_point", index + 1
    if marker == "L":
        end = value.find(";", index + 1)
        return ("pointer", end + 1) if end >= 0 else (None, index)
    if marker == "[":
        cursor = index + 1
        while cursor < len(value) and value[cursor] == "[":
            cursor += 1
        _, end = _jni_type(value, cursor)
        return ("pointer", end) if end > cursor else (None, index)
    return None, index


def _decode_jni_name(value: str) -> str:
    result: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "_":
            result.append(value[index])
            index += 1
            continue
        if value.startswith("_1", index):
            result.append("_")
            index += 2
        elif value.startswith("_2", index):
            result.append(";")
            index += 2
        elif value.startswith("_3", index):
            result.append("[")
            index += 2
        elif (
            value.startswith("_0", index)
            and index + 6 <= len(value)
            and all(character in "0123456789abcdefABCDEF"
                    for character in value[index + 2 : index + 6])
        ):
            result.append(chr(int(value[index + 2 : index + 6], 16)))
            index += 6
        else:
            result.append("/")
            index += 1
    return "".join(result)


def _last_unescaped_jni_separator(value: str) -> int:
    separators: list[int] = []
    index = 0
    while index < len(value):
        if value[index] != "_":
            index += 1
            continue
        if value.startswith(("_1", "_2", "_3"), index):
            index += 2
        elif (
            value.startswith("_0", index)
            and index + 6 <= len(value)
            and all(
                character in "0123456789abcdefABCDEF"
                for character in value[index + 2 : index + 6]
            )
        ):
            index += 6
        else:
            separators.append(index)
            index += 1
    return separators[-1] if separators else -1


def _base_symbol(value: str) -> str:
    return value.split("@", 1)[0]
