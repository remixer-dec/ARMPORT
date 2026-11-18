"""Binary batch contract for the ARM32 SR device oracle."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .errors import InputError
from .io import read_jsonl
from .sr_target_exec import SR_OBSERVATION_BYTES, SrObservation


SR_ORACLE_ABI_VERSION: Final = 1
SR_MEMORY_PROFILE_INDEX_AXIS: Final = 7
SR_ORACLE_INPUT_MAGIC: Final = 0x314F5253
SR_ORACLE_OUTPUT_MAGIC: Final = 0x31524F53
SR_ORACLE_FLAG_FULL_OBSERVATIONS: Final = 1

SR_ORACLE_OK: Final = 0
SR_ORACLE_INPUT_INVALID: Final = 1
SR_ORACLE_ADDRESS_BUSY: Final = 2
SR_ORACLE_MAPPING_FAILED: Final = 3
SR_ORACLE_SIGNAL_SETUP_FAILED: Final = 4
SR_ORACLE_OUTPUT_LIMIT: Final = 5
SR_ORACLE_NONDETERMINISTIC: Final = 6
SR_ORACLE_INTERNAL_ERROR: Final = 7

SR_ORACLE_FAILURE_VECTOR_BITS: Final = 20
SR_ORACLE_FAILURE_VECTOR_MASK: Final = (1 << SR_ORACLE_FAILURE_VECTOR_BITS) - 1
SR_ORACLE_DIFFERENCE_CATEGORIES: Final = (
    "core",
    "flags",
    "fpscr",
    "vectors",
    "outcome",
    "signal",
    "trap_binding",
    "fault_address",
    "guest_pc",
    "control",
    "memory",
)
SR_ORACLE_DIFFERENCE_MASK: Final = (1 << len(SR_ORACLE_DIFFERENCE_CATEGORIES)) - 1

SR_ORACLE_PAGE_READ: Final = 1
SR_ORACLE_PAGE_WRITE: Final = 2
SR_ORACLE_PAGE_EXECUTE: Final = 4

SR_VECTOR_ISA_A32: Final = 1
SR_VECTOR_ISA_T16: Final = 2
SR_VECTOR_ISA_T32: Final = 3
# Execution semantics 11: a landing word that traps in both ARM and Thumb state.
SR_LANDING_ISA_DUAL: Final = 4
SR_CONTROL_PROFILE_KINDS: Final = frozenset({4, 5, 6})

_INPUT_HEADER = struct.Struct("<16I")
_INSTANCE = struct.Struct("<4I4s4BQII")
_PAGE = struct.Struct("<4I")
_LANDING = struct.Struct("<4I")
_OUTPUT_HEADER = struct.Struct("<12IQII")
_INSTANCE_RESULT = struct.Struct("<6I32s")
_OBSERVATION_RECORD = struct.Struct(f"<II{SR_OBSERVATION_BYTES}s")
_OBSERVATION = struct.Struct("<20I256s10I")
_MEMORY_CHANGE = struct.Struct("<IB3x")
_TRAMPOLINE_BYTES = bytes.fromhex(
    "1ff07ff5441090e5101ae1ee481080e2200bb1ec200bf1ec"
    "401090e501f02ce1ffff90e8"
)

if (
    _INPUT_HEADER.size != 64
    or _INSTANCE.size != 40
    or _OUTPUT_HEADER.size != 64
    or _INSTANCE_RESULT.size != 56
    or _OBSERVATION_RECORD.size != 384
):
    raise RuntimeError("SR device oracle ABI layout drift")


def valid_index_axis(value: int) -> bool:
    shift = value & 7
    amount = (value >> 3) & 63
    if not 0 <= value <= 0x7ff or shift > 4:
        return False
    if shift == 0:
        return amount == 0
    if shift in {2, 3}:
        return 1 <= amount <= 32
    return amount < 32


@dataclass(frozen=True, slots=True)
class SrOracleInstance:
    instance_id: int
    guest_pc: int
    isa: int
    encoding: bytes
    vector_seed: int
    vector_count: int
    it_condition: int | None = None
    it_mask: int = 0
    memory_profile_kind: int = 0
    memory_base_register: int = 0
    memory_index_register: int | None = None
    memory_index_value: int = 0
    memory_minimum_alignment: int = 1
    seed_exclusive_monitor: bool = False
    control_profile_kind: int = 0
    control_register_a: int = 0
    control_register_b: int | None = None
    control_isa_policy: int = 0

    def __post_init__(self) -> None:
        expected_size = 2 if self.isa == SR_VECTOR_ISA_T16 else 4
        if self.isa not in {SR_VECTOR_ISA_A32, SR_VECTOR_ISA_T16, SR_VECTOR_ISA_T32}:
            raise InputError("SR_ORACLE_INSTANCE: ISA is invalid")
        if len(self.encoding) != expected_size:
            raise InputError("SR_ORACLE_INSTANCE: encoding size does not match ISA")
        alignment = 4 if self.isa == SR_VECTOR_ISA_A32 else 2
        if self.instance_id <= 0 or not 0 <= self.instance_id <= 0xFFFF_FFFF:
            raise InputError("SR_ORACLE_INSTANCE: instance ID must be a nonzero uint32")
        if not 0 <= self.guest_pc <= 0xFFFF_FFFF or self.guest_pc % alignment:
            raise InputError("SR_ORACLE_INSTANCE: guest PC is invalid for ISA")
        if not 0 <= self.vector_seed <= 0xFFFF_FFFF_FFFF_FFFF:
            raise InputError("SR_ORACLE_INSTANCE: vector seed must fit uint64")
        if not 1 <= self.vector_count <= 1_000_000:
            raise InputError("SR_ORACLE_INSTANCE: vector count is outside the batch limit")
        if self.it_condition is None:
            if self.it_mask:
                raise InputError("SR_ORACLE_INSTANCE: IT mask requires an IT condition")
        elif self.isa == SR_VECTOR_ISA_A32 or not 0 <= self.it_condition <= 13 or not 1 <= self.it_mask <= 15:
            raise InputError("SR_ORACLE_INSTANCE: IT context is invalid")
        if self.memory_profile_kind == 0:
            if (
                self.memory_base_register != 0
                or self.memory_index_register is not None
                or self.memory_index_value != 0
                or self.memory_minimum_alignment != 1
            ):
                raise InputError("SR_ORACLE_INSTANCE: inactive memory profile is not empty")
        elif self.memory_profile_kind in {1, 2, 3, SR_MEMORY_PROFILE_INDEX_AXIS}:
            if self.memory_profile_kind == 3:
                if self.memory_base_register != 0xFF or self.memory_index_register is None:
                    raise InputError("SR_ORACLE_INSTANCE: PC-base memory profile is invalid")
            elif not 0 <= self.memory_base_register < 15:
                raise InputError("SR_ORACLE_INSTANCE: memory base register is invalid")
            if self.memory_index_register is not None and not 0 <= self.memory_index_register < 15:
                raise InputError("SR_ORACLE_INSTANCE: memory index register is invalid")
            if not 0 <= self.memory_index_value <= 0xFFFF:
                raise InputError("SR_ORACLE_INSTANCE: memory index value is invalid")
            if self.memory_minimum_alignment not in {1, 2, 4, 8, 16}:
                raise InputError("SR_ORACLE_INSTANCE: memory alignment is invalid")
            if (self.memory_profile_kind == 2) != (
                self.memory_index_register == self.memory_base_register
            ):
                raise InputError("SR_ORACLE_INSTANCE: memory alias profile is inconsistent")
            if self.memory_profile_kind == SR_MEMORY_PROFILE_INDEX_AXIS and (
                self.memory_index_register is None or self.seed_exclusive_monitor
                or self.memory_base_register >= 13 or self.memory_index_register >= 13
                or not valid_index_axis(self.memory_index_value)
            ):
                raise InputError("SR_ORACLE_INSTANCE: memory index axis is invalid")
        else:
            raise InputError("SR_ORACLE_INSTANCE: memory profile kind is invalid")
        if self.seed_exclusive_monitor and (
            self.isa != SR_VECTOR_ISA_A32 or self.memory_profile_kind == 0
        ):
            raise InputError("SR_ORACLE_INSTANCE: exclusive monitor seed is invalid")
        if self.seed_exclusive_monitor and (
            int.from_bytes(self.encoding, "little") & 0x0FF0_0FF0
        ) != 0x0180_0F90:
            raise InputError("SR_ORACLE_INSTANCE: exclusive monitor seed requires STREX")
        if self.control_profile_kind == 0:
            if self.control_register_a or self.control_register_b is not None or (
                self.control_isa_policy
            ):
                raise InputError("SR_ORACLE_INSTANCE: inactive control profile is not empty")
        else:
            if self.control_profile_kind not in SR_CONTROL_PROFILE_KINDS:
                raise InputError("SR_ORACLE_INSTANCE: control profile kind is invalid")
            if self.memory_profile_kind or self.seed_exclusive_monitor:
                raise InputError("SR_ORACLE_INSTANCE: memory and control profiles are exclusive")
            if not 0 <= self.control_register_a < 15 or (
                self.control_register_b is not None and not 0 <= self.control_register_b < 15
            ) or self.control_isa_policy not in {0, 1, 2}:
                raise InputError("SR_ORACLE_INSTANCE: control profile registers are invalid")
            if (self.control_profile_kind == 6) != (self.control_register_b is not None):
                raise InputError("SR_ORACLE_INSTANCE: only a sum profile names register B")


@dataclass(frozen=True, slots=True)
class SrOraclePage:
    guest_address: int
    contents: bytes
    permissions: int

    def __post_init__(self) -> None:
        if (
            not self.contents
            or self.guest_address % 4096
            or len(self.contents) % 4096
            or self.permissions not in range(1, 8)
        ):
            raise InputError("SR_ORACLE_PAGE: address, size, or permissions are invalid")
        end = self.guest_address + len(self.contents)
        in_low = 0x0001_0000 <= self.guest_address and end <= 0x0100_0000
        in_image = 0x1000_0000 <= self.guest_address and end <= 0x2C00_0000
        if end > 0x1_0000_0000 or not (in_low or in_image):
            raise InputError("SR_ORACLE_PAGE: page is outside the device-reproducible ranges")


@dataclass(frozen=True, slots=True)
class SrOracleLanding:
    """A device landing trap.

    ``owner_instance_id`` travels in the wire ``control_aux`` slot: 0 applies
    the landing to every instance of the batch, otherwise only to that
    instance (execution semantics 11).
    """

    guest_address: int
    isa: int
    outcome: int
    owner_instance_id: int = 0

    def __post_init__(self) -> None:
        if self.isa not in {
            SR_VECTOR_ISA_A32, SR_VECTOR_ISA_T16, SR_VECTOR_ISA_T32, SR_LANDING_ISA_DUAL,
        }:
            raise InputError("SR_ORACLE_LANDING: ISA is invalid")
        if self.outcome not in {4, 5, 6, 7}:
            raise InputError("SR_ORACLE_LANDING: outcome is not a control kind")
        address = self.guest_address & ~1
        alignment = 4 if self.isa in {SR_VECTOR_ISA_A32, SR_LANDING_ISA_DUAL} else 2
        if not 0 <= self.guest_address <= 0xFFFF_FFFF or address % alignment:
            raise InputError("SR_ORACLE_LANDING: address is invalid for ISA")
        if not 0 <= self.owner_instance_id <= 0xFFFF_FFFF:
            raise InputError("SR_ORACLE_LANDING: owner instance is not uint32")

    @property
    def size(self) -> int:
        return 4 if self.isa in {SR_VECTOR_ISA_A32, SR_LANDING_ISA_DUAL} else 2


@dataclass(frozen=True, slots=True)
class SrOracleInstanceResult:
    instance_id: int
    status: int
    observation_count: int
    memory_change_count: int
    observation_digest: bytes


@dataclass(frozen=True, slots=True)
class SrOracleObservation:
    instance_id: int
    vector_index: int
    observation: SrObservation


@dataclass(frozen=True, slots=True)
class SrOracleBatchResult:
    status: int
    elapsed_nanoseconds: int
    vector_runs: int
    failure_instance_id: int
    instances: tuple[SrOracleInstanceResult, ...]
    observations: tuple[SrOracleObservation, ...]
    failure_vector_index: int | None = None
    failure_difference_categories: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SrOracleCensusInstance:
    library: str
    isa: int
    encoding: bytes
    it_condition: int | None
    exemplar_pcs: tuple[int, ...]
    accepted_pc_count: int
    fallback_pc_count: int

    @property
    def qualification_class(self) -> str:
        if self.accepted_pc_count and self.fallback_pc_count:
            return "accepted_and_fallback"
        if self.accepted_pc_count:
            return "accepted"
        return "fallback_held_out"


_CONDITION_CODES = {
    name: code
    for code, name in enumerate(
        ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
    )
}


def load_oracle_census_instances(
    path: Path,
    *,
    accepted_only: bool = False,
) -> tuple[SrOracleCensusInstance, ...]:
    """Load census instances while preserving fallback PCs as a distinct class."""

    instances: list[SrOracleCensusInstance] = []
    for ordinal, raw in enumerate(read_jsonl(path), start=1):
        try:
            key = raw["instance_key"]
            library = raw["library"]
            isa_name = key["isa"]
            encoding = bytes.fromhex(key["encoding"])
            raw_condition = key["it_cond"]
            exemplars = tuple(raw["exemplar_pcs"])
            ownership = raw["ownership_pc_counts"]
        except (KeyError, TypeError, ValueError) as failure:
            raise InputError(f"SR_ORACLE_CENSUS: malformed record {ordinal}") from failure
        isa = {"A32": SR_VECTOR_ISA_A32, "T16": SR_VECTOR_ISA_T16, "T32": SR_VECTOR_ISA_T32}.get(isa_name)
        if isa is None or not isinstance(library, str) or not library or not exemplars:
            raise InputError(f"SR_ORACLE_CENSUS: invalid binding in record {ordinal}")
        if any(type(pc) is not int or not 0 <= pc <= 0xFFFF_FFFF for pc in exemplars):
            raise InputError(f"SR_ORACLE_CENSUS: invalid exemplar in record {ordinal}")
        if raw_condition is None:
            condition = None
        elif isinstance(raw_condition, str) and raw_condition.lower() in _CONDITION_CODES:
            condition = _CONDITION_CODES[raw_condition.lower()]
        else:
            raise InputError(f"SR_ORACLE_CENSUS: invalid IT condition in record {ordinal}")
        if not isinstance(ownership, dict) or any(
            not isinstance(label, str) or type(count) is not int or count < 0
            for label, count in ownership.items()
        ):
            raise InputError(f"SR_ORACLE_CENSUS: invalid ownership in record {ordinal}")
        fallback_count = ownership.get("fallback_lookup_qualified", 0)
        accepted_count = sum(ownership.values()) - fallback_count
        if accepted_count < 0 or accepted_count + fallback_count != raw.get("pc_count"):
            raise InputError(f"SR_ORACLE_CENSUS: PC counts do not reconcile in record {ordinal}")
        item = SrOracleCensusInstance(
            library=library,
            isa=isa,
            encoding=encoding,
            it_condition=condition,
            exemplar_pcs=exemplars,
            accepted_pc_count=accepted_count,
            fallback_pc_count=fallback_count,
        )
        expected_size = 2 if isa == SR_VECTOR_ISA_T16 else 4
        if len(encoding) != expected_size:
            raise InputError(f"SR_ORACLE_CENSUS: encoding size mismatch in record {ordinal}")
        if not accepted_only or accepted_count:
            instances.append(item)
    return tuple(instances)


def encode_oracle_batch(
    instances: tuple[SrOracleInstance, ...],
    pages: tuple[SrOraclePage, ...],
    *,
    landings: tuple[SrOracleLanding, ...] = (),
    full_observations: bool = False,
    max_output_bytes: int = 64 * 1024 * 1024,
) -> bytes:
    """Encode one admitted batch without introducing per-record identities."""

    if not instances or len(instances) > 4096 or len(pages) > 4096 or len(landings) > 4096:
        raise InputError("SR_ORACLE_BATCH: record count is outside the ABI limit")
    if sum(item.vector_count for item in instances) > 1_000_000:
        raise InputError("SR_ORACLE_BATCH: vector count exceeds the ABI limit")
    if len({item.instance_id for item in instances}) != len(instances):
        raise InputError("SR_ORACLE_BATCH: instance IDs must be unique")
    ordered_pages = tuple(sorted(pages, key=lambda page: page.guest_address))
    if pages != ordered_pages:
        raise InputError("SR_ORACLE_BATCH: pages must be in guest-address order")
    for left, right in zip(pages, pages[1:]):
        if left.guest_address + len(left.contents) > right.guest_address:
            raise InputError("SR_ORACLE_BATCH: pages overlap")
    if not 64 <= max_output_bytes <= 64 * 1024 * 1024:
        raise InputError("SR_ORACLE_BATCH: output limit is invalid")

    instances_offset = _INPUT_HEADER.size
    pages_offset = instances_offset + len(instances) * _INSTANCE.size
    landings_offset = pages_offset + len(pages) * _PAGE.size
    trampolines_offset = landings_offset + len(landings) * _LANDING.size
    arm_trampoline = _TRAMPOLINE_BYTES
    thumb_trampoline = _TRAMPOLINE_BYTES
    data_offset = trampolines_offset + len(arm_trampoline) + len(thumb_trampoline)
    content_offset = data_offset
    page_records: list[bytes] = []
    content = bytearray()
    for page in pages:
        page_records.append(
            _PAGE.pack(page.guest_address, len(page.contents), page.permissions, content_offset)
        )
        content.extend(page.contents)
        content_offset += len(page.contents)
    total_size = data_offset + len(content)
    if total_size > 16 * 1024 * 1024:
        raise InputError("SR_ORACLE_BATCH: encoded input exceeds the ABI limit")
    header = _INPUT_HEADER.pack(
        SR_ORACLE_INPUT_MAGIC,
        SR_ORACLE_ABI_VERSION,
        _INPUT_HEADER.size,
        total_size,
        SR_ORACLE_FLAG_FULL_OBSERVATIONS if full_observations else 0,
        len(instances),
        len(pages),
        len(landings),
        instances_offset,
        pages_offset,
        landings_offset,
        data_offset,
        max_output_bytes,
        trampolines_offset,
        len(arm_trampoline),
        len(thumb_trampoline),
    )
    instance_bytes = b"".join(
        _INSTANCE.pack(
            item.instance_id,
            item.guest_pc,
            item.isa,
            len(item.encoding),
            item.encoding.ljust(4, b"\0"),
            0xFF if item.it_condition is None else item.it_condition,
            item.it_mask,
            _profile_kind_byte(item),
            item.control_register_a if item.control_profile_kind else item.memory_base_register,
            item.vector_seed,
            item.vector_count,
            _profile_word(item),
        )
        for item in instances
    )
    landing_bytes = b"".join(
        _LANDING.pack(item.guest_address, item.isa, item.outcome, item.owner_instance_id)
        for item in landings
    )
    return b"".join((
        header,
        instance_bytes,
        *page_records,
        landing_bytes,
        arm_trampoline,
        thumb_trampoline,
        content,
    ))


def _profile_kind_byte(item: SrOracleInstance) -> int:
    if item.control_profile_kind:
        return item.control_profile_kind
    return item.memory_profile_kind | (0x80 if item.seed_exclusive_monitor else 0)


def _profile_word(item: SrOracleInstance) -> int:
    if item.control_profile_kind:
        register_b = 0xFF if item.control_register_b is None else item.control_register_b
        return register_b | (item.control_isa_policy << 8)
    if item.memory_profile_kind:
        return (
            (0xFF if item.memory_index_register is None else item.memory_index_register)
            | (item.memory_minimum_alignment << 8)
            | (item.memory_index_value << 16)
        )
    return 0


def parse_oracle_output(data: bytes) -> SrOracleBatchResult:
    """Parse and bounds-check a child result before it reaches the cache."""

    if len(data) < _OUTPUT_HEADER.size:
        raise InputError("SR_ORACLE_OUTPUT: header is truncated")
    fields = _OUTPUT_HEADER.unpack_from(data)
    (
        magic,
        version,
        header_size,
        total_size,
        status,
        instance_count,
        observation_count,
        memory_change_count,
        vector_runs,
        results_offset,
        observations_offset,
        changes_offset,
        elapsed_nanoseconds,
        failure_instance_id,
        reserved,
    ) = fields
    if (
        magic != SR_ORACLE_OUTPUT_MAGIC
        or version != SR_ORACLE_ABI_VERSION
        or header_size != _OUTPUT_HEADER.size
        or total_size != len(data)
        or status not in range(SR_ORACLE_INTERNAL_ERROR + 1)
        or (reserved != 0 and status != SR_ORACLE_NONDETERMINISTIC)
    ):
        raise InputError("SR_ORACLE_OUTPUT: header contract is invalid")
    failure_vector = reserved & SR_ORACLE_FAILURE_VECTOR_MASK
    difference_mask = reserved >> SR_ORACLE_FAILURE_VECTOR_BITS
    if status == SR_ORACLE_NONDETERMINISTIC and reserved != 0 and (
        not 1 <= failure_vector <= 1_000_000
        or difference_mask & ~SR_ORACLE_DIFFERENCE_MASK
    ):
        raise InputError("SR_ORACLE_OUTPUT: nondeterminism diagnostic is invalid")
    expected_results_end = results_offset + instance_count * _INSTANCE_RESULT.size
    expected_observations_end = observations_offset + observation_count * _OBSERVATION_RECORD.size
    expected_changes_end = changes_offset + memory_change_count * _MEMORY_CHANGE.size
    if (
        results_offset != _OUTPUT_HEADER.size
        or observations_offset != expected_results_end
        or changes_offset != expected_observations_end
        or expected_changes_end != len(data)
    ):
        raise InputError("SR_ORACLE_OUTPUT: section extents are invalid")
    if status != SR_ORACLE_OK and (instance_count or observation_count or memory_change_count):
        raise InputError("SR_ORACLE_OUTPUT: failed result contains reusable evidence")

    changes = tuple(
        _MEMORY_CHANGE.unpack_from(data, changes_offset + index * _MEMORY_CHANGE.size)[:2]
        for index in range(memory_change_count)
    )
    instance_results: list[SrOracleInstanceResult] = []
    instance_extents: list[tuple[int, int, int, int, int]] = []
    instance_ids: set[int] = set()
    expected_observation_offset = 0
    expected_change_offset = 0
    for index in range(instance_count):
        raw = _INSTANCE_RESULT.unpack_from(data, results_offset + index * _INSTANCE_RESULT.size)
        instance_id, instance_status, obs_offset, obs_count, change_offset, change_count, digest = raw
        if (
            instance_id == 0
            or instance_id in instance_ids
            or instance_status != SR_ORACLE_OK
            or obs_offset > observation_count
            or obs_count > vector_runs
        ):
            raise InputError("SR_ORACLE_OUTPUT: instance result is invalid")
        if change_offset > memory_change_count or change_count > memory_change_count - change_offset:
            raise InputError("SR_ORACLE_OUTPUT: instance memory extent is invalid")
        if observation_count and obs_offset != expected_observation_offset:
            raise InputError("SR_ORACLE_OUTPUT: observation extents are not canonical")
        if memory_change_count and change_offset != expected_change_offset:
            raise InputError("SR_ORACLE_OUTPUT: memory extents are not canonical")
        instance_ids.add(instance_id)
        instance_extents.append((instance_id, obs_offset, obs_count, change_offset, change_count))
        expected_observation_offset += obs_count if observation_count else 0
        expected_change_offset += change_count if memory_change_count else 0
        instance_results.append(
            SrOracleInstanceResult(instance_id, instance_status, obs_count, change_count, digest)
        )
    if observation_count and expected_observation_offset != observation_count:
        raise InputError("SR_ORACLE_OUTPUT: observations are not fully owned")
    if memory_change_count and expected_change_offset != memory_change_count:
        raise InputError("SR_ORACLE_OUTPUT: memory changes are not fully owned")

    observations: list[SrOracleObservation] = []
    for index in range(observation_count):
        instance_id, vector_index, raw = _OBSERVATION_RECORD.unpack_from(
            data, observations_offset + index * _OBSERVATION_RECORD.size
        )
        fixed = _OBSERVATION.unpack(raw)
        integers = fixed[:20]
        vector_bytes = fixed[20]
        trailing = fixed[21:]
        change_offset, change_count = trailing[6], trailing[7]
        if change_offset > len(changes) or change_count > len(changes) - change_offset:
            raise InputError("SR_ORACLE_OUTPUT: observation memory extent is invalid")
        observation = SrObservation(
            core=tuple(integers[:16]),
            nzcv=integers[16],
            fpscr=integers[17],
            q_flag=integers[18],
            ge_bits=integers[19],
            vectors=vector_bytes,
            outcome=trailing[0],
            signal_number=trailing[1],
            trap_code=trailing[2],
            instance_id=trailing[3],
            fault_guest_address=trailing[4],
            guest_pc=trailing[5],
            memory_delta=changes[change_offset : change_offset + change_count],
            control_target=trailing[8],
            control_aux=trailing[9],
        )
        observations.append(SrOracleObservation(instance_id, vector_index, observation))
    for instance_id, offset, count, _, _ in instance_extents:
        if any(item.instance_id != instance_id for item in observations[offset : offset + count]):
            raise InputError("SR_ORACLE_OUTPUT: observation owner binding is invalid")
    return SrOracleBatchResult(
        status=status,
        elapsed_nanoseconds=elapsed_nanoseconds,
        vector_runs=vector_runs,
        failure_instance_id=failure_instance_id,
        instances=tuple(instance_results),
        observations=tuple(observations),
        failure_vector_index=(
            failure_vector - 1
            if status == SR_ORACLE_NONDETERMINISTIC and reserved != 0
            else None
        ),
        failure_difference_categories=tuple(
            category
            for bit, category in enumerate(SR_ORACLE_DIFFERENCE_CATEGORIES)
            if difference_mask & (1 << bit)
        ),
    )
