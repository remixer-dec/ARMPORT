"""PC-local feature-variant edits of linked translated text (FlagM).

docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §4. A rule replaces a fixed baseline
word sequence inside one guest PC's host range with variant words that leave
the same NZCV and the same registers at the end of the sequence, given a
precondition proved from the words before it. The tests execute every rule
over its whole input domain; this module only finds proved instances.

An instance is admitted only when:
- the sequence and the definitions it relies on lie in one host extent
  (hot body, cold body or observation part) of one guest PC;
- no extent start (a PC's patch word or re-entry point), cold entry, region
  guard or direct branch/ADR target lies after the first definition it relies
  on and up to its last word, so every path into the sequence passes the
  definitions;
- the instructions between a definition and the sequence decode, transfer no
  control and do not write the defined register.

The runtime re-checks every expected word before writing any (sr_variants.c).
"""
from __future__ import annotations

import gzip
import json
from bisect import bisect_left, bisect_right
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import capstone
from capstone import arm64_const

from .errors import InputError
from .sr_engine_observation import cold_extent, observation_records

FEATURE_FLAGM = 1
FEATURE_IDENTITY = 0x80000000
MAX_WORDS = 4

MRS_X13 = 0xd53b420d    # mrs x13, nzcv
MRS_X14 = 0xd53b420e    # mrs x14, nzcv
MSR_X13 = 0xd51b420d    # msr nzcv, x13
BFXIL_30 = 0xb34075cd   # bfxil x13, x14, #0, #30
BFXIL_29 = 0xb34071cd   # bfxil x13, x14, #0, #29
ORR_C = 0xaa0c75ad      # orr x13, x13, x12, lsl #29
NOP = 0xd503201f
RMIF_CV = 0xba0e05c3    # rmif x14, #28, #0b0011: C, V from x14 bits 29, 28
RMIF_V = 0xba0e05c1     # rmif x14, #28, #0b0001: V from x14 bit 28
RMIF_C = 0xba1f8582     # rmif x12, #63, #0b0010: C from x12 bit 0


@dataclass(frozen=True)
class Rule:
    """Baseline and variant words; ``needs`` names the proved preconditions."""
    name: str
    baseline: tuple[int, ...]
    variant: tuple[int, ...]
    needs: tuple[str, ...]


# R1: NZ from the current flags, C and V from x14 (an MRS NZCV value, so its
#     bits 27:0 and 63:32 are zero); x13 ends equal to the new NZCV.
# R2: as R1 but C comes from x12, a single extracted bit, and the current C
#     is zero (an ANDS-class operation sets the flags just before).
RULES = (
    Rule('nzcv-keep-cv', (MRS_X13, BFXIL_30, MSR_X13), (RMIF_CV, MRS_X13, NOP), ('x14',)),
    Rule('nzcv-keep-v-set-c', (MRS_X13, BFXIL_29, ORR_C, MSR_X13),
         (RMIF_V, RMIF_C, MRS_X13, NOP), ('x14', 'x12', 'ands')),
)


@dataclass(frozen=True)
class Edit:
    offset: int                 # bytes from the translated text start
    expected: tuple[int, ...]
    variant: tuple[int, ...]
    rule: str


def branch_targets(text: bytes, base: int = 0) -> set[int]:
    """Text offsets named by direct branches and ADR in ``text``.

    Data words decode as whatever they encode; a spurious target only
    rejects more instances.
    """
    targets = set()
    for index, (word,) in enumerate(struct.iter_unpack('<I', text[:len(text) // 4 * 4])):
        at = index * 4
        if word & 0x7c000000 == 0x14000000:                      # B, BL
            delta = (word & 0x3ffffff) << 2
            delta -= (1 << 28) if delta & (1 << 27) else 0
        elif word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
            delta = ((word >> 5) & 0x7ffff) << 2                 # B.cond, CBZ/CBNZ
            delta -= (1 << 21) if delta & (1 << 20) else 0
        elif word & 0x7e000000 == 0x36000000:                    # TBZ/TBNZ
            delta = ((word >> 5) & 0x3fff) << 2
            delta -= (1 << 16) if delta & (1 << 15) else 0
        elif word & 0x9f000000 == 0x10000000:                    # ADR
            delta = ((word >> 5) & 0x7ffff) << 2 | (word >> 29) & 3
            delta -= (1 << 21) if delta & (1 << 20) else 0
        else:
            continue
        targets.add(base + at + delta)
    return targets


def _ands_class(word: int) -> bool:
    """ANDS/BICS (shifted register) or ANDS (immediate), incl. TST: C=V=0."""
    return word & 0x7f000000 == 0x6a000000 or word & 0x7f800000 == 0x72000000


def _single_bit(word: int, register: int) -> bool:
    """UBFM writing ``register`` with imms == immr: a 0/1 result (LSR #31, UBFX #k, #1)."""
    if word & 0x7f800000 not in (0x53000000, 0x53400000) or word & 31 != register:
        return False
    sf, n = word >> 31, (word >> 22) & 1
    return sf == n and (word >> 16) & 63 == (word >> 10) & 63


_DECODER = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
_DECODER.detail = True
_CONTROL = {capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET,
            capstone.CS_GRP_INT, capstone.CS_GRP_IRET}
_WRITES = {12: (arm64_const.ARM64_REG_X12, arm64_const.ARM64_REG_W12),
           14: (arm64_const.ARM64_REG_X14, arm64_const.ARM64_REG_W14)}


def _neutral(word: int, register: int) -> bool:
    """Decodes, transfers no control, and does not write ``register``."""
    decoded = list(_DECODER.disasm(struct.pack('<I', word), 0))
    if len(decoded) != 1:
        return False
    instruction = decoded[0]
    if set(instruction.groups) & _CONTROL or instruction.mnemonic in {'brk', 'hlt', 'udf', 'svc'}:
        return False
    _, written = instruction.regs_access()
    return not set(written) & set(_WRITES[register])


def _definition(words: list[int], window: int, low: int, register: int, accept) -> int | None:
    """Index of the reaching definition of ``register`` before ``window``."""
    for index in range(window - 1, low - 1, -1):
        if accept(words[index]):
            return index
        if not _neutral(words[index], register):
            return None
    return None


def find_edits(text: bytes, extents: Iterable[tuple[int, int]], barriers: set[int],
               *, rules: tuple[Rule, ...] = RULES) -> tuple[list[Edit], dict[str, int]]:
    """Proved instances inside ``extents`` (text offsets, end exclusive).

    ``barriers`` holds every offset control may reach other than by falling
    through: extent starts, cold entries, region guards and branch targets.
    Returns the edits sorted by offset and rejection counts by reason.
    """
    words = [word for (word,) in struct.iter_unpack('<I', text[:len(text) // 4 * 4])]
    ordered = sorted(barriers)
    edits, rejected = [], {}
    for low, high in sorted(set(extents)):
        if low % 4 or high % 4 or not 0 <= low < high <= len(words) * 4:
            raise InputError('SR_FEATURE_VARIANTS: extent outside the translated text')
        first, last = low // 4, high // 4
        index = first + 1     # an extent's first word is never edited
        while index < last:
            rule = next((r for r in rules if tuple(words[index:index + len(r.baseline)]) == r.baseline
                         and index + len(r.baseline) <= last), None)
            if rule is None:
                index += 1
                continue
            end = index + len(rule.baseline)
            reason, start = None, index
            if 'ands' in rule.needs:
                if not _ands_class(words[index - 1]):
                    reason = 'flags-not-from-ands'
                start = index - 1
            for name in ('x14', 'x12'):
                if reason is None and name in rule.needs:
                    register = int(name[1:])
                    accept = ((lambda w: w == MRS_X14) if register == 14
                              else (lambda w: _single_bit(w, 12)))
                    found = _definition(words, index, first, register, accept)
                    if found is None:
                        reason = f'{name}-definition-unproved'
                    else:
                        start = min(start, found)
            if reason is None and bisect_right(ordered, start * 4) < bisect_left(ordered, end * 4):
                reason = 'entered-between-definition-and-window'
            if reason is not None:
                rejected[reason] = rejected.get(reason, 0) + 1
                index += 1
                continue
            edits.append(Edit(index * 4, rule.baseline, rule.variant, rule.name))
            index = end
    return edits, dict(sorted(rejected.items()))


def library_extents(rows: Iterable[dict], symbols: dict[str, int], text_begin: int,
                    text_size: int) -> tuple[list[tuple[int, int]], set[int]]:
    """Host extents and patch/entry words (text offsets) from emission map rows."""
    extents, entries = [], set()
    for row in rows:
        if row['symbol'] not in symbols:
            raise InputError('SR_FEATURE_VARIANTS: mapped symbol absent from the linked library')
        base = symbols[row['symbol']] - text_begin
        region = row.get('engine_region') or {}
        for part in observation_records(row):
            if part is None:
                continue
            low, high = base + part['host_start'], base + part['host_end']
            if not 0 <= low < high <= text_size:
                raise InputError('SR_FEATURE_VARIANTS: mapped extent outside the translated text')
            extents.append((low, high))
            entries.add(low)
        if region:
            entries.add(base + cold_extent(row)[0])
            if 'guard_offset' in region:
                entries.add(base + row['host_start'] + region['guard_offset'])
    return extents, entries


def linked_text(path: Path) -> tuple[bytes, int, dict[str, int]]:
    """Translated text bytes, their virtual address, and function symbols."""
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name('.symtab')
        if symtab is None:
            raise InputError('SR_FEATURE_VARIANTS: linked library symbols required')
        symbols, begins, ends = {}, [], []
        for symbol in symtab.iter_symbols():
            if symbol['st_shndx'] == 'SHN_UNDEF':
                continue
            name = symbol.name
            if name.startswith('sr_') and name.endswith('_text_begin'):
                begins.append(symbol['st_value'])
            elif name.startswith('sr_') and name.endswith('_text_end') and symbol['st_shndx'] != 'SHN_ABS':
                ends.append(symbol['st_value'])
            elif symbol['st_info']['type'] == 'STT_FUNC' and name.startswith('sr_f_'):
                symbols[name] = symbol['st_value']
        if len(begins) != 1 or len(ends) != 1 or not begins[0] < ends[0]:
            raise InputError('SR_FEATURE_VARIANTS: one translated text range required')
        section = elf.get_section_by_name('.text')
        offset = begins[0] - section['sh_addr']
        if offset < 0 or ends[0] - section['sh_addr'] > section['sh_size']:
            raise InputError('SR_FEATURE_VARIANTS: translated text outside .text')
        data = section.data()[offset:offset + ends[0] - begins[0]]
    return data, begins[0], symbols


def require_emission_binding(emission: Path, text: bytes, begin: int,
                             symbols: dict[str, int]) -> int:
    """Every emitted function's bytes, except relocated words, equal the linked
    text: the emission's map then describes this library's layout. Returns the
    number of functions compared."""
    from elftools.elf.elffile import ELFFile
    objects = sorted((emission / 'functions').glob('sr_f_*.o'))
    if not objects:
        raise InputError('SR_FEATURE_VARIANTS: emission function objects required')
    for path in objects:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            section = elf.get_section_by_name('.text')
            data = section.data()
            relocated = set()
            relocations = elf.get_section_by_name('.rela.text')
            if relocations is not None:
                relocated = {entry['r_offset'] // 4 for entry in relocations.iter_relocations()}
        start = symbols.get(path.stem, -1) - begin
        linked = text[start:start + len(data)] if start >= 0 else b''
        if len(linked) != len(data) or any(
                linked[i:i + 4] != data[i:i + 4] for i in range(0, len(data), 4)
                if i // 4 not in relocated):
            raise InputError('SR_FEATURE_VARIANTS: linked library differs from the emission: '
                             + path.stem)
    return len(objects)


def map_rows(emission: Path) -> list[dict]:
    with gzip.open(emission / 'sr-map.jsonl.gz', 'rt', encoding='utf-8') as stream:
        return [json.loads(line) for line in stream]


def library_edits(linked: Path, emission: Path) -> tuple[list[Edit], dict, int]:
    """Proved edits for one linked library; also its report and text size."""
    text, begin, symbols = linked_text(linked)
    require_emission_binding(emission, text, begin, symbols)
    extents, entries = library_extents(map_rows(emission), symbols, begin, len(text))
    edits, rejected = find_edits(text, extents, entries | branch_targets(text))
    pages = {(edit.offset + 4 * i) // 16384 for edit in edits for i in range(len(edit.expected))}
    counts = {}
    for edit in edits:
        counts[edit.rule] = counts.get(edit.rule, 0) + 1
    return edits, dict(edits=len(edits), rules=dict(sorted(counts.items())), rejected=rejected,
                       dirty_16k_pages=len(pages), text_bytes=len(text)), len(text)


def identity(edits: list[Edit]) -> list[Edit]:
    """The same sites with variant words equal to the baseline (smoke tables)."""
    return [Edit(edit.offset, edit.expected, edit.expected, edit.rule) for edit in edits]


def render_table(libraries: list[tuple[str, int, list[Edit]]], feature: int) -> str:
    """C source of libflagbooster.so for sr_variants.h."""
    lines = ['/* Generated by tools/sr_feature_variants.py; data only (sr_variants.h). */',
             '#include "sr_variants.h"', '', '#include <string.h>', '']
    rows = []
    for index, (name, text_size, edits) in enumerate(libraries):
        if not edits:
            continue
        if any(len(e.expected) != len(e.variant) or not 0 < len(e.expected) <= MAX_WORDS
               for e in edits) or any(a.offset + 4 * len(a.expected) > b.offset
                                      for a, b in zip(edits, edits[1:])):
            raise InputError('SR_FEATURE_VARIANTS: edits overlap or exceed the word limit')
        lines.append(f'static const struct sr_fv_edit edits_{index}[] = {{')
        for edit in edits:
            expected = ', '.join(f'0x{w:08x}u' for w in edit.expected)
            variant = ', '.join(f'0x{w:08x}u' for w in edit.variant)
            lines.append(f'    {{0x{edit.offset:x}u, {len(edit.expected)}u, {{{expected}}}, {{{variant}}}}},')
        lines += ['};', '']
        rows.append((name, text_size, len(edits), f'edits_{index}'))
    lines.append('static const struct { const char *library; struct sr_fv_table table; } tables[] = {')
    for name, text_size, count, symbol in rows:
        lines.append(f'    {{{json.dumps(name)}, {{SR_FV_ABI, 0x{feature:x}u, {text_size}u, {count}u, {symbol}}}}},')
    if not rows:
        lines.append('    {0, {0, 0, 0, 0, 0}},')
    lines += ['};', '',
              '__attribute__((visibility("default"))) unsigned sr_fv_abi(void) { return SR_FV_ABI; }', '',
              '__attribute__((visibility("default")))',
              'const struct sr_fv_table *sr_fv_table(const char *library) {',
              '    for (unsigned i = 0; i < sizeof(tables) / sizeof(tables[0]); ++i)',
              '        if (tables[i].library != 0 && library != 0 && strcmp(tables[i].library, library) == 0)',
              '            return &tables[i].table;',
              '    return 0;', '}', '']
    return '\n'.join(lines)
