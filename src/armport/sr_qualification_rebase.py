"""Retain complete qualification facts only across identical replay contracts."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import InputError
from .sr_qualify import SrQualificationCase


@dataclass(frozen=True)
class QualificationExtension:
    carried_records: tuple[dict[str, Any], ...]
    fresh_cases: tuple[SrQualificationCase, ...]
    changed_weight_instances: int


def extend_qualified_records(
    baseline_cases: Sequence[SrQualificationCase],
    current_cases: Sequence[SrQualificationCase],
    validated_records: Mapping[int, Mapping[str, Any]],
) -> QualificationExtension:
    """Call only after the baseline ledger and current templates validate.

This changes census weights, never observations, replay IDs, seeds, templates
or cache keys. Waived or incomplete observations require fresh qualification.
New cases are statically declared, without consulting execution results.
"""
    old = {case.instance_id: case for case in baseline_cases}
    current = {case.instance_id: case for case in current_cases}
    if (len(old) != len(baseline_cases) or len(current) != len(current_cases)
            or set(validated_records) != set(old) or not set(old) <= set(current)):
        raise InputError('SR_QUALIFICATION_REBASE: incomplete or duplicate baseline')
    carried = []
    changed = 0
    for case in current_cases:
        before = old.get(case.instance_id)
        if before is None:
            continue
        if (before.oracle_instance() != case.oracle_instance()
                or before.host_landings != case.host_landings
                or dict(before.form_key) != dict(case.form_key)
                or before.template_instance.library != case.template_instance.library):
            raise InputError('SR_QUALIFICATION_REBASE: replay contract changed; fresh replay required')
        record = validated_records[case.instance_id]
        device, host = record.get('device_result_digest'), record.get('host_result_digest')
        if (record.get('status') != 'qualified' or record.get('vector_count') != before.vector_count
                or not isinstance(device, str) or len(device) != 64 or device != host
                or any(character not in '0123456789abcdef' for character in device)):
            raise InputError('SR_QUALIFICATION_REBASE: incomplete independent observations')
        changed += int((before.accepted_pc_count, before.fallback_pc_count) !=
                       (case.accepted_pc_count, case.fallback_pc_count))
        carried.append(dict(record, accepted_pc_count=case.accepted_pc_count,
                            fallback_pc_count=case.fallback_pc_count))
    return QualificationExtension(tuple(carried),
                                  tuple(case for case in current_cases if case.instance_id not in old),
                                  changed)
