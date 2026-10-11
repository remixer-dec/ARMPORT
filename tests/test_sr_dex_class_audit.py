import struct
import unittest

from tools.sr_dex_class_audit import defined_classes


def fixture(defined, referenced=()):
    names = tuple(defined) + tuple(referenced)
    string_offset = 112
    type_offset = string_offset + 4 * len(names)
    class_offset = type_offset + 4 * len(names)
    raw = bytearray(class_offset + 32 * len(defined))
    raw[:8] = b'dex\n035\0'
    struct.pack_into('<II', raw, 36, 112, 0x12345678)
    struct.pack_into('<II', raw, 56, len(names), string_offset)
    struct.pack_into('<II', raw, 64, len(names), type_offset)
    struct.pack_into('<II', raw, 96, len(defined), class_offset)
    for index, name in enumerate(names):
        descriptor = ('L' + name + ';').encode('ascii')
        struct.pack_into('<I', raw, string_offset + 4 * index, len(raw))
        struct.pack_into('<I', raw, type_offset + 4 * index, index)
        raw.extend(bytes([len(descriptor)]) + descriptor + b'\0')
    for index in range(len(defined)):
        struct.pack_into('<I', raw, class_offset + 32 * index, index)
    struct.pack_into('<I', raw, 32, len(raw))
    return raw


class DexClassAuditTests(unittest.TestCase):
    def test_requires_class_definitions_even_when_references_exist(self):
        raw = fixture(('game/Host',), ('dependency/Api',))
        self.assertEqual(defined_classes(raw), {'game/Host'})

    def test_multiple_definitions_and_inner_classes_generalize(self):
        names = ('other/Entry', 'library/Api', 'library/Api$Configuration')
        self.assertEqual(defined_classes(fixture(names)), set(names))

    def test_truncation_and_invalid_class_index_fail_closed(self):
        raw = fixture(('game/Host',))
        for truncated in (raw[:111], raw[:-1]):
            with self.assertRaises(ValueError):
                defined_classes(truncated)
        struct.pack_into('<I', raw, struct.unpack_from('<I', raw, 100)[0], 99)
        with self.assertRaisesRegex(ValueError, 'DEX_CLASS_INDEX_INVALID'):
            defined_classes(raw)
