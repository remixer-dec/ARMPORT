"""Native AArch64 executor and shared SR observation schema."""

from __future__ import annotations

import ctypes
import errno
import re
import shutil
import struct
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .errors import InputError, ToolchainError
from .sr_memory_delta import PackedMemoryDelta, validate_memory_delta
from .sr_template_core import TemplateResult
from .sr_template_lint import lint_template_text, require_template_lint


SR_EXEC_ABI_VERSION = 1
SR_STATE_BYTES = 384
SR_OBSERVATION_BYTES = 376
SR_VECTOR_BYTES = 256
SR_INVALID_GUEST_ADDRESS = 0xFFFF_FFFF
SR_LANDING_BRK_BASE = 0x8000
SR_DYNAMIC_LANDING_BRK_BASE = 0x8010
_R_AARCH64_CALL26 = 283


@dataclass(frozen=True, slots=True)
class SrExecutionState:
    core: tuple[int, ...]
    nzcv: int
    fpscr: int
    q_flag: int
    ge_bits: int
    vectors: bytes
    tpidruro: int = 0
    exclusive_address: int = 0
    exclusive_value: int = 0
    errno_slot_address: int = 0
    shadow_stack_pointer: int = 0
    exclusive_width: int = 0
    exclusive_valid: int = 0

    def __post_init__(self) -> None:
        if len(self.core) != 15 or any(not 0 <= value <= 0xFFFF_FFFF for value in self.core):
            raise InputError("SR_EXEC_STATE: core must contain fifteen uint32 values")
        if not 0 <= self.nzcv < 16:
            raise InputError("SR_EXEC_STATE: NZCV must fit four bits")
        for label, value in (("FPSCR", self.fpscr), ("Q", self.q_flag), ("GE", self.ge_bits)):
            if not 0 <= value <= 0xFFFF_FFFF:
                raise InputError(f"SR_EXEC_STATE: {label} must fit uint32")
        if len(self.vectors) != SR_VECTOR_BYTES:
            raise InputError("SR_EXEC_STATE: vector image must contain 256 bytes")
        for label, value in (
            ("TPIDRURO", self.tpidruro),
            ("exclusive address", self.exclusive_address),
            ("exclusive value", self.exclusive_value),
            ("errno slot", self.errno_slot_address),
            ("shadow stack", self.shadow_stack_pointer),
        ):
            if not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF:
                raise InputError(f"SR_EXEC_STATE: {label} must fit uint64")
        if self.exclusive_width not in {0, 1, 2, 4, 8} or self.exclusive_valid not in {0, 1}:
            raise InputError("SR_EXEC_STATE: exclusive monitor is invalid")


@dataclass(frozen=True, slots=True)
class SrObservation:
    core: tuple[int, ...]
    nzcv: int
    fpscr: int
    q_flag: int
    ge_bits: int
    vectors: bytes
    outcome: int
    signal_number: int
    trap_code: int
    instance_id: int
    fault_guest_address: int
    guest_pc: int
    memory_delta: Sequence[tuple[int, int]] = ()
    control_target: int = 0
    control_aux: int = 0

    def __post_init__(self) -> None:
        if len(self.core) != 16 or any(not 0 <= value <= 0xFFFF_FFFF for value in self.core):
            raise InputError("SR_OBSERVATION: core must contain sixteen uint32 values")
        if len(self.vectors) != SR_VECTOR_BYTES:
            raise InputError("SR_OBSERVATION: vector image must contain 256 bytes")
        scalar_fields = (
            self.nzcv, self.fpscr, self.q_flag, self.ge_bits, self.outcome,
            self.signal_number, self.trap_code, self.instance_id,
            self.fault_guest_address, self.guest_pc, self.control_target,
            self.control_aux,
        )
        if any(not 0 <= value <= 0xFFFF_FFFF for value in scalar_fields):
            raise InputError("SR_OBSERVATION: scalar field does not fit uint32")
        if not 0 <= self.nzcv < 16 or self.q_flag not in {0, 1} or not 0 <= self.ge_bits < 16:
            raise InputError("SR_OBSERVATION: architectural flags are invalid")
        validate_memory_delta(self.memory_delta, 'SR_OBSERVATION')

    def to_bytes(self) -> bytes:
        fixed = struct.pack(
            "<16I4I256s10I",
            *self.core,
            self.nzcv,
            self.fpscr,
            self.q_flag,
            self.ge_bits,
            self.vectors,
            self.outcome,
            self.signal_number,
            self.trap_code,
            self.instance_id,
            self.fault_guest_address,
            self.guest_pc,
            0,
            len(self.memory_delta),
            self.control_target,
            self.control_aux,
        )
        changes = self.memory_delta.to_bytes() if type(self.memory_delta) is PackedMemoryDelta else b"".join(
            struct.pack("<IB3x", address, value)
            for address, value in self.memory_delta
        )
        return fixed + changes


@dataclass(frozen=True, slots=True)
class SrMappedPage:
    guest_address: int
    contents: bytes
    readable: bool = True
    writable: bool = True


@dataclass(frozen=True, slots=True)
class AssembledTemplate:
    code: bytes
    template_size: int


@dataclass(frozen=True, slots=True)
class SrLandingPad:
    """A host capture stub for a guest control transfer.

    A static pad reports ``guest_target`` (the interworking value: bit 0 set
    for a Thumb target).  A dynamic pad reports the value the template left in
    ``w16``, so register-target transfers are observed exactly as computed.
    """

    symbol: str
    outcome: int
    guest_target: int
    control_aux: int = 0
    dynamic: bool = False

    def __post_init__(self) -> None:
        if not self.symbol or not self.symbol.replace("_", "a").isalnum():
            raise InputError("SR_EXEC_LANDING: symbol is not an assembler identifier")
        if self.outcome not in {4, 5, 6, 7}:
            raise InputError("SR_EXEC_LANDING: outcome is not a control landing kind")
        if not 0 <= self.guest_target <= 0xFFFF_FFFF:
            raise InputError("SR_EXEC_LANDING: guest target is not 32-bit")
        if not 0 <= self.control_aux <= 0xFFFF_FFFF:
            raise InputError("SR_EXEC_LANDING: control auxiliary value is not 32-bit")
        if self.dynamic and self.guest_target:
            raise InputError("SR_EXEC_LANDING: a dynamic pad has no static target")

    def lines(self, symbol: str | None = None) -> tuple[str, ...]:
        base = SR_DYNAMIC_LANDING_BRK_BASE if self.dynamic else SR_LANDING_BRK_BASE
        return (
            ".p2align 2",
            f"{symbol or self.symbol}:",
            f"brk #{base + self.outcome}",
            f".word 0x{self.guest_target:08x}",
            f".word 0x{self.control_aux:08x}",
        )


class _NativeState(ctypes.Structure):
    _fields_ = [
        ("core", ctypes.c_uint32 * 15),
        ("nzcv", ctypes.c_uint32),
        ("fpscr", ctypes.c_uint32),
        ("q_flag", ctypes.c_uint32),
        ("ge_bits", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("vectors", ctypes.c_uint8 * SR_VECTOR_BYTES),
        ("tpidruro", ctypes.c_uint64),
        ("exclusive_address", ctypes.c_uint64),
        ("exclusive_value", ctypes.c_uint64),
        ("errno_slot_address", ctypes.c_uint64),
        ("shadow_stack_pointer", ctypes.c_uint64),
        ("exclusive_width", ctypes.c_uint32),
        ("exclusive_valid", ctypes.c_uint32),
    ]


class _NativeObservation(ctypes.Structure):
    _fields_ = [
        ("core", ctypes.c_uint32 * 16),
        ("nzcv", ctypes.c_uint32),
        ("fpscr", ctypes.c_uint32),
        ("q_flag", ctypes.c_uint32),
        ("ge_bits", ctypes.c_uint32),
        ("vectors", ctypes.c_uint8 * SR_VECTOR_BYTES),
        ("outcome", ctypes.c_uint32),
        ("signal_number", ctypes.c_uint32),
        ("trap_code", ctypes.c_uint32),
        ("instance_id", ctypes.c_uint32),
        ("fault_guest_address", ctypes.c_uint32),
        ("guest_pc", ctypes.c_uint32),
        ("memory_change_offset", ctypes.c_uint32),
        ("memory_change_count", ctypes.c_uint32),
        ("control_target", ctypes.c_uint32),
        ("control_aux", ctypes.c_uint32),
    ]


class _NativePage(ctypes.Structure):
    _fields_ = [
        ("guest_address", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("permissions", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("bytes", ctypes.POINTER(ctypes.c_uint8)),
    ]


class _NativeMemoryChange(ctypes.Structure):
    _fields_ = [
        ("guest_address", ctypes.c_uint32),
        ("value", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8 * 3),
    ]


if ctypes.sizeof(_NativeState) != SR_STATE_BYTES:
    raise RuntimeError("SR native state ABI size mismatch")
if ctypes.sizeof(_NativeObservation) != SR_OBSERVATION_BYTES:
    raise RuntimeError("SR native observation ABI size mismatch")


def build_native_executor(output: Path) -> Path:
    """Build the host executor with the same ARMv8.0 floor as product code."""

    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_EXEC_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_form_exec"
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        compiler,
        "-shared",
        "-fPIC",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-march=armv8-a",
        "-I",
        str(native),
        str(native / "sr_form_exec.c"),
        str(native / "sr_form_exec.S"),
        "-o",
        str(output),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "native executor build failed",
        )
        raise ToolchainError(f"SR_EXEC_BUILD_FAILED: {detail}")
    return output


def assemble_template(
    result: TemplateResult,
    *,
    assembler: str = "aarch64-linux-gnu-as",
    landing_pads: Sequence[SrLandingPad] = (),
) -> AssembledTemplate:
    """Assemble once and retain the exact bytes before the executor landing RET."""

    return _assemble_template(
        result,
        assembler=assembler,
        landing_pads=landing_pads,
        allowed_external_calls=frozenset(),
    )


def assemble_template_identity(
    result: TemplateResult,
    *,
    allowed_external_calls: Iterable[str],
    assembler: str = "aarch64-linux-gnu-as",
    landing_pads: Sequence[SrLandingPad] = (),
) -> AssembledTemplate:
    """Assemble bytes for masked identity comparison, never execution.

    Only undefined AArch64 ``CALL26`` relocations to the explicitly named
    runtime boundaries are admitted.  The caller must mask the call
    displacement before comparing these relocatable bytes with linked product
    code.  All other relocation shapes remain construction failures.
    """

    allowed = frozenset(allowed_external_calls)
    if not allowed or any(not symbol for symbol in allowed):
        raise InputError("SR_EXEC_TEMPLATE_RELOCATION: external call policy is empty")
    return _assemble_template(
        result,
        assembler=assembler,
        landing_pads=landing_pads,
        allowed_external_calls=allowed,
    )


def _assemble_template(
    result: TemplateResult,
    *,
    assembler: str,
    landing_pads: Sequence[SrLandingPad],
    allowed_external_calls: frozenset[str],
) -> AssembledTemplate:
    require_template_lint(result, assembler=assembler)
    executable = shutil.which(assembler)
    if executable is None:
        raise ToolchainError(f"SR_EXEC_ASSEMBLER_MISSING: {assembler}")
    pad_lines: list[str] = []
    seen_symbols: set[str] = set()
    for pad in landing_pads:
        if pad.symbol in seen_symbols:
            raise InputError(f"SR_EXEC_LANDING: duplicate symbol {pad.symbol!r}")
        seen_symbols.add(pad.symbol)
        pad_lines.extend(pad.lines())
    source_text = "\n".join(
        (
            ".arch armv8-a",
            ".text",
            ".p2align 2",
            ".global sr_template_start",
            ".type sr_template_start, %function",
            "sr_template_start:",
            *result.lines,
            ".global sr_template_end",
            "sr_template_end:",
            "ret",
            *pad_lines,
            ".size sr_template_start, .-sr_template_start",
            '.section .note.GNU-stack,"",%progbits',
            "",
        )
    )
    with tempfile.TemporaryDirectory(prefix="armport-sr-assemble-") as temporary:
        root = Path(temporary)
        source = root / "template.S"
        output = root / "template.o"
        source.write_text(source_text, encoding="utf-8")
        completed = subprocess.run(
            [executable, "-march=armv8-a", "-o", str(output), str(source)],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode:
            detail = next(
                (line.strip() for line in completed.stderr.splitlines() if line.strip()),
                "template assembly failed",
            )
            raise ToolchainError(f"SR_EXEC_TEMPLATE_ASSEMBLY: {detail}")
        with output.open("rb") as handle:
            elf = ELFFile(handle)
            text = elf.get_section_by_name(".text")
            symbols = elf.get_section_by_name(".symtab")
            if text is None or symbols is None:
                raise ToolchainError("SR_EXEC_TEMPLATE_OBJECT: sections are incomplete")
            starts = symbols.get_symbol_by_name("sr_template_start") or ()
            ends = symbols.get_symbol_by_name("sr_template_end") or ()
            if len(starts) != 1 or len(ends) != 1:
                raise ToolchainError("SR_EXEC_TEMPLATE_OBJECT: boundary symbols are missing")
            start = int(starts[0]["st_value"])
            end = int(ends[0]["st_value"])
            code = text.data()[start:]
            for section in elf.iter_sections():
                if section["sh_type"] not in {"SHT_REL", "SHT_RELA"}:
                    continue
                for relocation in section.iter_relocations():
                    symbol_table = elf.get_section(section["sh_link"])
                    symbol = (
                        None if symbol_table is None
                        else symbol_table.get_symbol(relocation["r_info_sym"])
                    )
                    offset = int(relocation["r_offset"])
                    word = (
                        int.from_bytes(text.data()[offset:offset + 4], "little")
                        if 0 <= offset <= len(text.data()) - 4 else 0
                    )
                    allowed = (
                        allowed_external_calls
                        and int(section["sh_info"]) == elf.get_section_index(".text")
                        and int(relocation["r_info_type"]) == _R_AARCH64_CALL26
                        and start <= offset <= end - 4
                        and offset % 4 == 0
                        and (
                            not section.is_RELA()
                            or int(relocation["r_addend"]) == 0
                        )
                        and word & 0xFC00_0000 == 0x9400_0000  # BL immediate
                        and symbol is not None
                        and symbol.name in allowed_external_calls
                        and symbol["st_shndx"] == "SHN_UNDEF"
                    )
                    if not allowed:
                        raise ToolchainError(
                            "SR_EXEC_TEMPLATE_OBJECT: unresolved template relocation"
                        )
    if end <= start or len(code) < end - start + 4:
        raise ToolchainError("SR_EXEC_TEMPLATE_OBJECT: invalid template extent")
    return AssembledTemplate(code=code, template_size=end - start)


def assemble_template_group(
    results: Sequence[TemplateResult],
    *,
    assembler: str = "aarch64-linux-gnu-as",
    landing_pads: Sequence[Sequence[SrLandingPad]] | None = None,
) -> tuple[AssembledTemplate, ...]:
    """Assemble independent templates once in one object and split exact bytes.

    Each template may carry its own landing pads.  Pad symbols are renamed per
    template inside the group, so identical pad names in different templates
    never collide; the retained bytes are identical to a standalone assembly.
    """

    if not results:
        raise InputError("SR_EXEC_TEMPLATE_GROUP: no templates were supplied")
    if landing_pads is not None and len(landing_pads) != len(results):
        raise InputError("SR_EXEC_TEMPLATE_GROUP: landing pads do not match templates")
    executable = shutil.which(assembler)
    if executable is None:
        raise ToolchainError(f"SR_EXEC_ASSEMBLER_MISSING: {assembler}")
    source_lines = [".arch armv8-a", ".text"]
    for index, result in enumerate(results):
        issues = lint_template_text(result)
        if issues:
            first = issues[0]
            raise InputError(
                f"{first.reason_code}: line {first.line_number}: {first.label}"
            )
        start = f"sr_template_start_{index:08x}"
        end = f"sr_template_end_{index:08x}"
        pads = tuple(landing_pads[index]) if landing_pads is not None else ()
        if len({pad.symbol for pad in pads}) != len(pads):
            raise InputError("SR_EXEC_LANDING: duplicate symbol in a template")
        renamed = {pad.symbol: f"{pad.symbol}_{index:08x}" for pad in pads}
        lines = tuple(_rename_symbols(line, renamed) for line in result.lines)
        pad_lines = [line for pad in pads for line in pad.lines(renamed[pad.symbol])]
        source_lines.extend((
            ".p2align 2",
            f".global {start}",
            f".type {start}, %function",
            f"{start}:",
            *lines,
            f".global {end}",
            f"{end}:",
            "ret",
            *pad_lines,
            f".size {start}, .-{start}",
        ))
    source_lines.append('.section .note.GNU-stack,"",%progbits')
    with tempfile.TemporaryDirectory(prefix="armport-sr-assemble-group-") as temporary:
        root = Path(temporary)
        source = root / "templates.S"
        output = root / "templates.o"
        source.write_text("\n".join(source_lines) + "\n", encoding="utf-8")
        completed = subprocess.run(
            [executable, "-march=armv8-a", "-o", str(output), str(source)],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode:
            detail = next(
                (line.strip() for line in completed.stderr.splitlines() if line.strip()),
                "template group assembly failed",
            )
            raise ToolchainError(f"SR_EXEC_TEMPLATE_ASSEMBLY: {detail}")
        with output.open("rb") as handle:
            elf = ELFFile(handle)
            text = elf.get_section_by_name(".text")
            symbols = elf.get_section_by_name(".symtab")
            if text is None or symbols is None:
                raise ToolchainError("SR_EXEC_TEMPLATE_OBJECT: sections are incomplete")
            for section in elf.iter_sections():
                if section["sh_type"] in {"SHT_REL", "SHT_RELA"} and section.num_relocations():
                    raise ToolchainError(
                        "SR_EXEC_TEMPLATE_OBJECT: unresolved template relocation"
                    )
            data = text.data()
            boundaries = _symbol_values(elf, symbols, ("sr_template_start_", "sr_template_end_"))
            assembled: list[AssembledTemplate] = []
            for index in range(len(results)):
                starts = boundaries.get(f"sr_template_start_{index:08x}", ())
                ends = boundaries.get(f"sr_template_end_{index:08x}", ())
                if len(starts) != 1 or len(ends) != 1:
                    raise ToolchainError(
                        "SR_EXEC_TEMPLATE_OBJECT: boundary symbols are missing"
                    )
                start, end = starts[0], ends[0]
                if end <= start or len(data) < end + 4:
                    raise ToolchainError(
                        "SR_EXEC_TEMPLATE_OBJECT: invalid template extent"
                    )
                pad_bytes = 0
                if landing_pads is not None and landing_pads[index]:
                    # Pads follow the RET at 4-byte alignment, 12 bytes each.
                    pad_bytes = 12 * len(landing_pads[index])
                assembled.append(
                    AssembledTemplate(data[start:end + 4 + pad_bytes], end - start)
                )
    return tuple(assembled)


def _symbol_values(elf: ELFFile, symbols: SymbolTableSection, prefixes: tuple[str, ...]) -> dict[str, list[int]]:
    """Values of the prefixed symbols in one pass over the symbol table.

    pyelftools' per-name lookup parses every entry twice; group objects carry
    two symbols per template, so read ELF64 little-endian entries directly.
    """
    values: dict[str, list[int]] = defaultdict(list)
    if elf.elfclass != 64 or not elf.little_endian or symbols["sh_entsize"] != 24:
        for symbol in symbols.iter_symbols():
            if symbol.name.startswith(prefixes):
                values[symbol.name].append(int(symbol["st_value"]))
        return values
    strings = elf.get_section(symbols["sh_link"]).data()
    encoded = tuple(prefix.encode() for prefix in prefixes)
    for name, _, _, _, value, _ in struct.iter_unpack("<IBBHQQ", symbols.data()):
        if strings.startswith(encoded, name):
            values[strings[name:strings.index(b"\0", name)].decode()].append(value)
    return values


def _rename_symbols(line: str, renamed: Mapping[str, str]) -> str:
    if not renamed:
        return line
    return _SYMBOL.sub(lambda match: renamed.get(match.group(0), match.group(0)), line)


_SYMBOL = re.compile(r"(?<![A-Za-z0-9_.$])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_$])")


class NativeTargetExecutor:
    def __init__(self, library: Path):
        self.library = library.resolve()
        if not self.library.is_file():
            raise InputError(f"SR_EXEC_LIBRARY: file is missing: {self.library}")
        self._native = ctypes.CDLL(str(self.library))
        self._run = self._native.sr_exec_batch_v1
        self._run.restype = ctypes.c_int
        self._run.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.c_uint32,
            ctypes.c_uint32, ctypes.c_uint32,
            ctypes.POINTER(_NativeState), ctypes.POINTER(_NativeObservation),
            ctypes.c_size_t, ctypes.POINTER(_NativePage), ctypes.c_size_t,
            ctypes.POINTER(_NativeMemoryChange), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]

    def execute(
        self,
        template: AssembledTemplate,
        states: Sequence[SrExecutionState],
        *,
        guest_pc: int,
        guest_instruction_size: int,
        pages: Sequence[SrMappedPage] = (),
    ) -> tuple[SrObservation, ...]:
        if not states:
            raise InputError("SR_EXEC_BATCH: at least one vector is required")
        if not 0 <= guest_pc <= 0xFFFF_FFFF:
            raise InputError("SR_EXEC_BATCH: guest PC is not 32-bit")
        code_buffer = (ctypes.c_uint8 * len(template.code)).from_buffer_copy(template.code)
        native_states = (_NativeState * len(states))()
        for index, state in enumerate(states):
            for register, value in enumerate(state.core):
                native_states[index].core[register] = value
            native_states[index].nzcv = state.nzcv
            native_states[index].fpscr = state.fpscr
            native_states[index].q_flag = state.q_flag
            native_states[index].ge_bits = state.ge_bits
            native_states[index].vectors[:] = state.vectors
            native_states[index].tpidruro = state.tpidruro
            native_states[index].exclusive_address = state.exclusive_address
            native_states[index].exclusive_value = state.exclusive_value
            native_states[index].errno_slot_address = state.errno_slot_address
            native_states[index].shadow_stack_pointer = state.shadow_stack_pointer
            native_states[index].exclusive_width = state.exclusive_width
            native_states[index].exclusive_valid = state.exclusive_valid
        observations = (_NativeObservation * len(states))()
        native_pages = (_NativePage * len(pages))()
        page_buffers: list[ctypes.Array] = []
        for index, page in enumerate(pages):
            if page.guest_address % 4096 or len(page.contents) == 0 or len(page.contents) % 4096:
                raise InputError("SR_EXEC_PAGE: pages must be non-empty and 4 KiB aligned")
            buffer = (ctypes.c_uint8 * len(page.contents)).from_buffer_copy(page.contents)
            page_buffers.append(buffer)
            native_pages[index].guest_address = page.guest_address
            native_pages[index].size = len(page.contents)
            native_pages[index].permissions = (1 if page.readable else 0) | (2 if page.writable else 0)
            native_pages[index].bytes = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint8))
        maximum_change_capacity = len(states) * sum(len(page.contents) for page in pages)
        change_capacity = min(maximum_change_capacity, len(states) * 64)
        while True:
            changes = (
                (_NativeMemoryChange * change_capacity)()
                if change_capacity else None
            )
            change_count = ctypes.c_size_t(0)
            result = self._run(
                code_buffer,
                len(template.code),
                template.template_size,
                guest_pc,
                guest_instruction_size,
                native_states,
                observations,
                len(states),
                native_pages if pages else None,
                len(pages),
                changes,
                change_capacity,
                ctypes.byref(change_count),
            )
            if result != errno.ENOSPC or change_capacity >= maximum_change_capacity:
                break
            change_capacity = min(
                maximum_change_capacity, max(change_capacity * 2, 1),
            )
        if result:
            raise ToolchainError(f"SR_EXEC_NATIVE_FAILURE: errno={result}")
        return tuple(
            _observation(
                value,
                () if changes is None else tuple(
                    (changes[position].guest_address, changes[position].value)
                    for position in range(
                        value.memory_change_offset,
                        value.memory_change_offset + value.memory_change_count,
                    )
                ),
            )
            for value in observations
        )


def deterministic_selftest_state(index: int) -> SrExecutionState:
    """Temporary counter vectors for A2; SR-A4 replaces generation, not the ABI."""

    if index < 0:
        raise InputError("SR_EXEC_SELFTEST: vector index must be nonnegative")
    values: list[int] = []
    state = (index ^ 0x9E37_79B9) & 0xFFFF_FFFF
    for _ in range(15):
        state = (state * 1664525 + 1013904223) & 0xFFFF_FFFF
        values.append(state)
    vectors = bytearray(SR_VECTOR_BYTES)
    for offset in range(0, SR_VECTOR_BYTES, 4):
        state = (state * 1664525 + 1013904223) & 0xFFFF_FFFF
        vectors[offset:offset + 4] = state.to_bytes(4, "little")
    return SrExecutionState(
        core=tuple(values),
        nzcv=index & 0xF,
        fpscr=0x6000_0000 | (index & 0x1F),
        q_flag=(index >> 4) & 1,
        ge_bits=(index >> 5) & 0xF,
        vectors=bytes(vectors),
    )


def observation_stream(observations: Iterable[SrObservation]) -> bytes:
    return b"".join(item.to_bytes() for item in observations)


def _observation(
    value: _NativeObservation,
    memory_delta: tuple[tuple[int, int], ...],
) -> SrObservation:
    return SrObservation(
        core=tuple(value.core),
        nzcv=value.nzcv,
        fpscr=value.fpscr,
        q_flag=value.q_flag,
        ge_bits=value.ge_bits,
        vectors=bytes(value.vectors),
        outcome=value.outcome,
        signal_number=value.signal_number,
        trap_code=value.trap_code,
        instance_id=value.instance_id,
        fault_guest_address=value.fault_guest_address,
        guest_pc=value.guest_pc,
        memory_delta=memory_delta,
        control_target=value.control_target,
        control_aux=value.control_aux,
    )
