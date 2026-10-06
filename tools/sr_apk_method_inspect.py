#!/usr/bin/env python3
"""Inspect selected APK Java methods without dumping identities or whole DEX files.

Reports constants, field accesses and callees; this is a bounded source diagnostic,
not a Java decompiler or semantic acceptance gate.
"""
import argparse
import struct
import zipfile
from pathlib import Path

from armport.errors import InputError
from armport.sr_exports import _instruction_width, _mutf8, _u32, _uleb128


def inspect_methods(data: bytes, selected: set[str]) -> list[str]:
    strings = [_mutf8(data, _u32(data, _u32(data, 0x3c) + 4 * i))
               for i in range(_u32(data, 0x38))]
    types = [strings[_u32(data, _u32(data, 0x44) + 4 * i)]
             for i in range(_u32(data, 0x40))]
    methods, fields = [], []
    for offset, count, output in ((_u32(data, 0x5c), _u32(data, 0x58), methods),
                                  (_u32(data, 0x54), _u32(data, 0x50), fields)):
        for i in range(count):
            owner, _, name = struct.unpack_from('<HHI', data, offset + i * 8)
            output.append(types[owner] + '->' + strings[name])
    lines = []
    for ci in range(_u32(data, 0x60)):
        cursor = _u32(data, _u32(data, 0x64) + ci * 32 + 24)
        if cursor == 0:
            continue
        counts = []
        for _ in range(4):
            count, cursor = _uleb128(data, cursor)
            counts.append(count)
        for _ in range(counts[0] + counts[1]):
            _, cursor = _uleb128(data, cursor)
            _, cursor = _uleb128(data, cursor)
        for count in counts[2:]:
            method_index = 0
            for _ in range(count):
                difference, cursor = _uleb128(data, cursor)
                method_index += difference
                _, cursor = _uleb128(data, cursor)
                code, cursor = _uleb128(data, cursor)
                label = methods[method_index]
                if code == 0 or label.rsplit('->', 1)[-1] not in selected:
                    continue
                size = _u32(data, code + 12)
                words = struct.unpack_from('<%dH' % size, data, code + 16)
                lines.append('apk_method=%s instruction_words=%d' % (label, size))
                pos, nops = 0, 0
                while pos < size:
                    opcode = words[pos] & 255
                    width = _instruction_width(words, pos)
                    if pos + width > size:
                        raise InputError('SR_APK_INSPECT: truncated instruction')
                    detail = ''
                    if opcode == 0x1a:
                        detail = 'const_string=' + strings[words[pos + 1]]
                    elif opcode == 0x1b:
                        detail = 'const_string=' + strings[words[pos + 1] | words[pos + 2] << 16]
                    elif opcode in {*range(0x6e, 0x73), *range(0x74, 0x79)}:
                        detail = 'invoke=' + methods[words[pos + 1]]
                    elif 0x52 <= opcode <= 0x6d:
                        detail = 'field=' + fields[words[pos + 1]]
                    elif opcode == 0x0e:
                        detail = 'return_void'
                    elif opcode == 0x12:
                        value = words[pos] >> 12
                        detail = 'const4 value=%d' % (value - 16 if value & 8 else value)
                    elif opcode == 0x13:
                        value = words[pos + 1]
                        detail = 'const16 value=%d' % (value - 65536 if value & 32768 else value)
                    elif opcode == 0x14:
                        value = words[pos + 1] | words[pos + 2] << 16
                        detail = 'const32 value=%d' % (value - 4294967296 if value & 2147483648 else value)
                    elif words[pos] == 0:
                        nops += 1
                    if detail:
                        lines.append('word=%d %s' % (pos, detail.replace('\n', '\\n')))
                    pos += width
                lines.append('nop_words=%d' % nops)
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', type=Path, required=True)
    parser.add_argument('--method', action='append', required=True, help='Exact Java method name')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--limit', type=int, default=80)
    args = parser.parse_args()
    try:
        if args.limit < 1:
            raise InputError('SR_APK_INSPECT: limit must be positive')
        lines = []
        with zipfile.ZipFile(args.apk) as apk:
            for name in sorted(apk.namelist()):
                if name.startswith('classes') and name.endswith('.dex'):
                    lines.extend(inspect_methods(apk.read(name), set(args.method)))
        if not lines:
            raise InputError('SR_APK_INSPECT: selected method code is absent')
        if args.output:
            args.output.write_text('\n'.join(lines) + '\n')
        print('\n'.join(lines[:args.limit]))
        if len(lines) > args.limit:
            print('remaining_lines=%d' % (len(lines) - args.limit))
        return 0
    except (InputError, IndexError, struct.error, OSError, zipfile.BadZipFile) as error:
        print('SR_APK_INSPECT: ' + str(error))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
