"""Small, explicit ARM EABI-to-AAPCS64 import lowering table."""

from __future__ import annotations

from typing import Any


# These are compatibility shims, not a general ARM runtime emulation layer.
# Each entry has a closed AAPCS32/AAPCS64 argument contract that can be emitted
# deterministically when the translated function keeps the source symbol.
IMPORT_LOWERINGS: dict[str, dict[str, str]] = {
    "__aeabi_memcpy": {"kind": "tail_call", "target": "memcpy"},
    "__aeabi_memcpy4": {"kind": "tail_call", "target": "memcpy"},
    "__aeabi_memcpy8": {"kind": "tail_call", "target": "memcpy"},
    "__aeabi_memmove": {"kind": "tail_call", "target": "memmove"},
    "__aeabi_memmove4": {"kind": "tail_call", "target": "memmove"},
    "__aeabi_memmove8": {"kind": "tail_call", "target": "memmove"},
    "__aeabi_memset": {"kind": "aeabi_memset", "target": "memset"},
    "__aeabi_memset4": {"kind": "aeabi_memset", "target": "memset"},
    "__aeabi_memset8": {"kind": "aeabi_memset", "target": "memset"},
    "__aeabi_memclr": {"kind": "aeabi_memclr", "target": "memset"},
    "__aeabi_memclr4": {"kind": "aeabi_memclr", "target": "memset"},
    "__aeabi_memclr8": {"kind": "aeabi_memclr", "target": "memset"},
    "__aeabi_atexit": {"kind": "aeabi_atexit", "target": "__cxa_atexit"},
    "_Znwj": {"kind": "tail_call", "target": "_Znwm"},
    "_Znaj": {"kind": "tail_call", "target": "_Znam"},
    "_ZnwjRKSt9nothrow_t": {
        "kind": "tail_call",
        "target": "_ZnwmRKSt9nothrow_t",
    },
    "_ZnajRKSt9nothrow_t": {
        "kind": "tail_call",
        "target": "_ZnamRKSt9nothrow_t",
    },
}


def import_lowerings_for(names: set[str]) -> dict[str, dict[str, str]]:
    """Return only exact, supported lowerings required by one module."""

    return {
        name: dict(IMPORT_LOWERINGS[name])
        for name in sorted(names)
        if name in IMPORT_LOWERINGS
    }


def equivalent_target(symbol: str) -> str:
    """Normalize a source helper to the native symbol a model may call."""

    lowering = IMPORT_LOWERINGS.get(symbol)
    if lowering and lowering["target"]:
        return lowering["target"]
    return symbol


def lowering_records(lowerings: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {"source": source, "kind": str(item["kind"]), "target": str(item["target"])}
        for source, item in sorted(lowerings.items())
    ]
