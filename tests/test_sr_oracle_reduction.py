import struct
import unittest

from armport.errors import InputError
from armport.sr_device_oracle import SrOracleInstance, SrOraclePage, encode_oracle_batch
from armport.sr_oracle_reduction import subset_oracle_batch


class OracleReductionTests(unittest.TestCase):
    def batch(self):
        return encode_oracle_batch(tuple(
            SrOracleInstance(i, 0x10000000+4*i, 1, bytes.fromhex('0000a0e1'),
                             i*101, 64+i) for i in range(1, 5)),
            (SrOraclePage(0x10000000, bytes(4096), 5),
             SrOraclePage(0x28001000, bytes([17])*4096, 3)))

    def test_full_input_is_byte_identical(self):
        raw = self.batch()
        self.assertEqual(subset_oracle_batch(raw, 0, 4), raw)

    def test_subset_preserves_all_semantic_bytes(self):
        raw = self.batch()
        reduced = subset_oracle_batch(raw, 1, 3)
        old = struct.unpack_from('<16I', raw)
        new = struct.unpack_from('<16I', reduced)
        self.assertEqual(new[5], 2)
        self.assertEqual(reduced[64:144], raw[104:184])
        self.assertEqual(reduced[new[10]:], raw[old[10]:])
        for i in range(2):
            a = struct.unpack_from('<4I', raw, old[9]+16*i)
            b = struct.unpack_from('<4I', reduced, new[9]+16*i)
            self.assertEqual(a[:3], b[:3])
            self.assertEqual(a[3]-80, b[3])
        self.assertEqual(new[3], len(reduced))

    def test_refuses_malformed_offsets_trailing_bytes_and_empty_intervals(self):
        raw = self.batch()
        for start, stop in ((0, 0), (-1, 1), (3, 5), (True, 2)):
            with self.assertRaises(InputError):
                subset_oracle_batch(raw, start, stop)
        for candidate in (raw[:32], raw+b'!', raw[:36]+bytes(4)+raw[40:]):
            with self.assertRaises(InputError):
                subset_oracle_batch(candidate, 0, 1)


if __name__ == '__main__':
    unittest.main()
