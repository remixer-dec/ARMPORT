from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_eh import EhAnalysis, EhFunction, _Image, _lsda_pads, bind_landing_pads
from armport.sr_function import _Function, _Pc


MBEXP = Path("armport-workspace/runs/sr-c4-eh-20261001-v1/inputs/libMBExpMobile.so")


class _Bytes(_Image):
    def __init__(self, base: int, data: bytes) -> None:
        self.base = base
        self.data = data

    def read(self, address: int, size: int) -> bytes:
        offset = address - self.base
        if offset < 0 or offset + size > len(self.data):
            raise InputError("out of range")
        return self.data[offset:offset + size]


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _lsda(sites: list[tuple[int, int, int]], *, lpstart: int | None = None) -> bytes:
    table = b"".join(_uleb(a) + _uleb(b) + _uleb(c) + _uleb(0) for a, b, c in sites)
    head = b"\xff" if lpstart is None else b"\x03" + struct.pack("<I", lpstart)
    return head + b"\xff\x01" + _uleb(len(table)) + table


def _function(ordinal: int, start: int, count: int, mode: str = "arm") -> _Function:
    pcs = [_Pc(start + 4 * index, "A32", 4, b"\0\0\xa0\xe1", None, "owned_packet")
           for index in range(count)]
    return _Function(ordinal, f"lib:fn{ordinal}", f"fn{ordinal}", start, mode, pcs,
                     [(start, mode, "primary_function_entry")])


class LsdaTests(unittest.TestCase):
    def test_pads_are_lpstart_relative_and_deduplicated(self) -> None:
        image = _Bytes(0x9000, _lsda([(0, 8, 0x20), (8, 4, 0x20), (12, 4, 0), (16, 4, 0x28)]))
        self.assertEqual(_lsda_pads(image, 0x9000, 0x1001), (0x1020, 0x1028))

    def test_explicit_lpstart_is_honoured(self) -> None:
        image = _Bytes(0x9000, _lsda([(0, 4, 0x10)], lpstart=0x3000))
        self.assertEqual(_lsda_pads(image, 0x9000, 0x1000), (0x3010,))

    def test_unsupported_encoding_fails_closed(self) -> None:
        image = _Bytes(0x9000, b"\xff\xff\x9b\x04\0\0\0\0")
        with self.assertRaisesRegex(InputError, "SR_EH_LSDA"):
            _lsda_pads(image, 0x9000, 0x1000)


class BindingTests(unittest.TestCase):
    def test_pads_bind_to_owning_packet(self) -> None:
        functions = [_function(0, 0x1000, 8), _function(1, 0x2000, 4)]
        analysis = EhAnalysis()
        analysis.functions[0x1000] = EhFunction(0x1000, 0x5000, (0x1010, 0x1018))
        self.assertEqual(bind_landing_pads(analysis, functions), {0: (0x1010, 0x1018)})

    def test_pad_outside_owner_fails_closed(self) -> None:
        functions = [_function(0, 0x1000, 4), _function(1, 0x2000, 4)]
        analysis = EhAnalysis()
        analysis.functions[0x1000] = EhFunction(0x1000, 0x5000, (0x2000,))
        with self.assertRaisesRegex(InputError, "SR_EH_PAD"):
            bind_landing_pads(analysis, functions)

    def test_isa_disagreement_fails_closed(self) -> None:
        functions = [_function(0, 0x1000, 4, mode="thumb")]
        analysis = EhAnalysis()
        analysis.functions[0x1000] = EhFunction(0x1000, 0x5000, (0x1004,))
        with self.assertRaisesRegex(InputError, "SR_EH_OWNER"):
            bind_landing_pads(analysis, functions)


@unittest.skipUnless(MBEXP.is_file(), "canonical MBExp ELF is unavailable")
class MbexpCensusTests(unittest.TestCase):
    def test_mbexp_landing_pad_census(self) -> None:
        from armport.sr_eh import analyze_exception_tables
        summary = analyze_exception_tables(MBEXP).summary()
        self.assertEqual(summary["exidx_entries"], 4516)
        self.assertEqual(summary["models"], {"cantunwind": 5, "compact_pr1": 967,
                                             "generic": 413, "inline": 3131})
        self.assertEqual((summary["pad_owning_functions"], summary["landing_pads"]), (362, 911))


if __name__ == "__main__":
    unittest.main()
