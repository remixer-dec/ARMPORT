"""Reviewed W31 record adapter used for admission and native behavior tests."""

from __future__ import annotations

from armport.target_profile import normalize_wide_call_contract


ADAPTER_SOURCE = r"""
#include <stdint.h>
#include <stddef.h>

struct wide_record {
    int32_t value;
    uint32_t padding;
    uint64_t pointer;
};

struct native_record {
    uint64_t pointer;
    int32_t value;
    uint32_t padding;
};

__attribute__((visibility("hidden")))
int fixture_native_mutate(struct native_record *record) {
    if (record->value < 0) return -1;
    record->value += 7;
    return 0;
}

__attribute__((visibility("default")))
int adapter_roundtrip_record(void *raw) {
    if (!raw) return -2;
    struct wide_record *wide = (struct wide_record *)raw;
    struct native_record native = {wide->pointer, wide->value, 0};
    int status = fixture_native_mutate(&native);
    if (status != 0) return status;
    wide->value = native.value;
    wide->pointer = native.pointer;
    return 0;
}

__attribute__((visibility("default")))
int adapter_read_bytes(void *raw, size_t size) {
    if (!raw || size > 64) return -1;
    const uint8_t *bytes = (const uint8_t *)raw;
    int sum = 0;
    for (size_t index = 0; index < size; ++index) sum += bytes[index];
    return sum;
}
"""


def reviewed_record_adapter(*, family: str = "record") -> dict:
    return normalize_wide_call_contract(
        {
            "adapter_id": "pilot.record_roundtrip",
            "operation": "roundtrip_record",
            "boundary_class": "native_layout_adapter",
            "source_signature": {
                "arguments": ["pointer"], "return_role": "signed_integer",
            },
            "target_signature": {
                "arguments": ["data_pointer64"], "return_role": "signed_integer",
            },
            "argument_rules": [{
                "source_width": 32, "target_width": 64,
                "conversion": "identity64", "ownership": "borrowed",
                "nullable": False, "alias": "preserved",
            }],
            "return_rule": {
                "source_width": 32, "target_width": 32,
                "conversion": "none", "ownership": "none",
                "nullable": False, "alias": "none",
            },
            "families": [family],
            "direction": "bidirectional",
            "failure": "negative_status_preserves_source",
            "runtime_requirements": [],
            "may_retain_pointer": False,
            "may_invoke_callback": False,
            "logical_effects": ["read_source", "write_source"],
            "size_argument": None,
            "max_bytes": 8,
        },
        source_symbol="consume",
        target_symbol="adapter_roundtrip_record",
    )


def reviewed_byte_adapter() -> dict:
    return normalize_wide_call_contract(
        {
            "adapter_id": "pilot.opaque_read",
            "operation": "read_bytes",
            "boundary_class": "native_pointer_only",
            "source_signature": {
                "arguments": ["pointer", "size"], "return_role": "signed_integer",
            },
            "target_signature": {
                "arguments": ["data_pointer64", "native_size"],
                "return_role": "signed_integer",
            },
            "argument_rules": [
                {"source_width": 32, "target_width": 64, "conversion": "identity64",
                 "ownership": "borrowed", "nullable": False, "alias": "preserved"},
                {"source_width": 32, "target_width": 64, "conversion": "zero_extend32",
                 "ownership": "none", "nullable": False, "alias": "none"},
            ],
            "return_rule": {
                "source_width": 32, "target_width": 32, "conversion": "none",
                "ownership": "none", "nullable": False, "alias": "none",
            },
            "families": ["opaque_payload"],
            "direction": "none",
            "failure": "negative_status_preserves_source",
            "runtime_requirements": [],
            "may_retain_pointer": False,
            "may_invoke_callback": False,
            "logical_effects": ["read_opaque"],
            "size_argument": 1,
            "max_bytes": 64,
        },
        source_symbol="byte_observe",
        target_symbol="adapter_read_bytes",
    )
