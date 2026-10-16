#!/usr/bin/env python3
"""Require actual DEX class definitions, rather than incidental string references."""
import argparse
import struct
from pathlib import Path


def defined_classes(raw):
    if len(raw) < 112 or raw[:4] != b'dex\n' or raw[4:8] not in (
            b'035\0', b'037\0', b'038\0', b'039\0', b'040\0'):
        raise ValueError('DEX_HEADER_UNSUPPORTED')

    def word(offset):
        if offset < 0 or offset + 4 > len(raw):
            raise ValueError('DEX_TRUNCATED')
        return struct.unpack_from('<I', raw, offset)[0]

    if word(32) != len(raw) or word(36) != 112 or word(40) != 0x12345678:
        raise ValueError('DEX_HEADER_INVALID')
    strings, string_offset = word(56), word(60)
    types, type_offset = word(64), word(68)
    classes, class_offset = word(96), word(100)
    for count, offset, width in ((strings, string_offset, 4), (types, type_offset, 4),
                                  (classes, class_offset, 32)):
        if count and (offset < 112 or offset + count * width > len(raw)):
            raise ValueError('DEX_TABLE_INVALID')
    result = set()
    for index in range(classes):
        type_index = word(class_offset + index * 32)
        if type_index >= types:
            raise ValueError('DEX_CLASS_INDEX_INVALID')
        string_index = word(type_offset + type_index * 4)
        if string_index >= strings:
            raise ValueError('DEX_STRING_INDEX_INVALID')
        offset = word(string_offset + string_index * 4)
        for length_byte in range(5):
            if offset >= len(raw):
                raise ValueError('DEX_STRING_TRUNCATED')
            value = raw[offset]
            offset += 1
            if value < 128:
                break
        else:
            raise ValueError('DEX_STRING_LENGTH_INVALID')
        end = raw.find(b'\0', offset)
        if end < 0:
            raise ValueError('DEX_STRING_UNTERMINATED')
        descriptor = raw[offset:end].decode('utf-8')
        if not descriptor.startswith('L') or not descriptor.endswith(';'):
            raise ValueError('DEX_CLASS_DESCRIPTOR_INVALID')
        result.add(descriptor[1:-1])
    if len(result) != classes:
        raise ValueError('DEX_DUPLICATE_CLASS')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dex', type=Path)
    parser.add_argument('--require', action='append', required=True)
    args = parser.parse_args()
    classes = defined_classes(args.dex.read_bytes())
    missing = set(args.require) - classes
    if missing:
        raise ValueError('DEX_REQUIRED_CLASSES_MISSING: ' + ','.join(sorted(missing)))
    print('JNI DEX audit=PASS defined_classes=%d required_classes=%d' % (len(classes), len(set(args.require))))


if __name__ == '__main__':
    main()
