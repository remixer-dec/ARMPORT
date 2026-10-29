"""Transport savings preserve exact ABI bytes, including shifted metadata."""
import hashlib
import ctypes
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import struct
import tempfile
import unittest

from armport.sr_function_transport import (
    LITERAL, PATCH_HEADER, PATCH_OPERATION, SUBMISSION_HEADER,
    encode_artifact_patch, encode_submission,
)
from armport.sr_function_prepare import NativeArtifactPreparer, NativeInterceptIndex, build_function_preparer
from armport.sr_verify_fn import _function_artifact_copy_prefix


def reconstruct(payload, base):
    magic, identity, previous, size, count = PATCH_HEADER.unpack_from(payload)
    assert magic == b'SRPATC1\0' and hashlib.sha256(base).digest() == previous
    position = PATCH_HEADER.size
    output = bytearray()
    for _ in range(count):
        source, length = PATCH_OPERATION.unpack_from(payload, position)
        position += PATCH_OPERATION.size
        if source == LITERAL:
            output.extend(payload[position:position+length])
            position += length
        else:
            output.extend(base[source:source+length])
    assert position == len(payload) and len(output) == size
    assert hashlib.sha256(output).digest() == identity
    return output


class SrFunctionTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.index = NativeInterceptIndex(build_function_preparer(Path(cls.temporary.name)/'prepare.so'), ())
        cls.native = NativeArtifactPreparer(cls.index)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_native_transport_matches_reference_with_shifted_repeated_and_unaligned_metadata(self):
        rng = random.Random(7381)
        records = [struct.pack('<4I', i, i*3, i*5, i*7) for i in range(700)]
        image = rng.randbytes(16384)

        def artifact(rows, tail=b''):
            header = bytearray(128)
            struct.pack_into('<I', header, 92, 128+16*len(rows)+len(tail))
            return bytes(header)+b''.join(rows)+tail+image

        old = artifact(records)
        base = (hashlib.sha256(old).hexdigest(), old, len(old)-len(image))
        cases = [artifact(records), artifact([b'x'*16]*700),
                 artifact(records[:40]+[b'z'*16]*20+records[43:], b'tail')]
        for _ in range(50):
            removed = set(rng.sample(range(700), rng.randrange(40)))
            cases.append(artifact([row for i, row in enumerate(records) if i not in removed],
                                  rng.randbytes(rng.randrange(16))))

        def check(new):
            identity = hashlib.sha256(new).hexdigest()
            prefix = _function_artifact_copy_prefix(new, base)
            self.assertEqual(self.native.copy_prefix(new, base), prefix)
            expected = encode_artifact_patch(new, identity, base, prefix)
            actual = self.native.patch(new, identity, base, prefix)
            self.assertEqual(actual, expected)
            if actual is not None:
                self.assertEqual(reconstruct(actual, old), new)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(check, cases))
        # An equal-length but different image must never be borrowed. A later
        # valid call still works after the rejection, with reusable scratch.
        damaged = cases[-1][:-1]+bytes([cases[-1][-1] ^ 1])
        self.assertIsNone(self.native.copy_prefix(damaged, base))
        prefix = _function_artifact_copy_prefix(cases[-1], base)
        self.assertIsNone(self.native.patch(damaged, hashlib.sha256(damaged).hexdigest(), base, prefix))
        check(cases[-1])

    def test_shifted_and_repeated_metadata_reconstructs_without_new_identities(self):
        records = [struct.pack('<IIII', i, i*3, i*5, i*7) for i in range(800)]
        image = bytes(range(256))*32
        old = b'0'*128 + b''.join(records) + image
        base = (hashlib.sha256(old).hexdigest(),old,len(old)-len(image))
        for middle in (records, records[:100]+records[103:],
                       records[:400]+[b'x'*16]*20+records[400:],
                       [b'z'*16]*40+records[100:700]+[b'z'*16]*40):
            new = b'1'*128+b''.join(middle)+b'tail'+image
            # The literal tail also exercises unaligned metadata lengths.
            prefix = len(new)-len(image),base[2]
            payload = encode_artifact_patch(new,hashlib.sha256(new).hexdigest(),base,prefix)
            self.assertIsNotNone(payload)
            self.assertLess(len(payload),len(new)//4)
            self.assertEqual(reconstruct(payload,old),new)

    def test_no_matching_metadata_falls_back_and_operation_count_is_bounded(self):
        records = [struct.pack('<IIII',i,0,0,0) for i in range(10000)]
        old = b''.join(records)+b'image'*1024
        base = (hashlib.sha256(old).hexdigest(),old,len(records)*16)
        for new_metadata in (b'x'*(len(records)*16),
                b''.join(r if i%2==0 else b'x'*16 for i,r in enumerate(records))):
            new = new_metadata+old[base[2]:]
            self.assertIsNone(encode_artifact_patch(new,hashlib.sha256(new).hexdigest(),base,
                                                   (len(new_metadata),base[2])))
            self.assertIsNone(self.native.patch(new, hashlib.sha256(new).hexdigest(), base,
                                               (len(new_metadata), base[2])))

    def test_native_rejected_output_capacity_publishes_no_bytes(self):
        old = b''.join(struct.pack('<4I', i, i*3, i*5, i*7) for i in range(8))+b'a'*8192
        new = b'1'*16+old[16:]
        output = ctypes.create_string_buffer(b'unchanged')
        written = ctypes.c_size_t(999)
        code = self.native.lib.sr_prepare_artifact_patch(new, len(new), old, len(old), 128, 128,
            hashlib.sha256(new).digest(), hashlib.sha256(old).digest(), output, 1,
            ctypes.byref(written))
        self.assertEqual(code, 1)
        self.assertEqual(written.value, 0)
        self.assertEqual(output.value, b'unchanged')

    def test_submission_contains_identical_canonical_request_and_delta(self):
        request, delta = b'{"request_identity":"test"}',b'opaque delta'
        payload = encode_submission(request,delta)
        magic, request_size, delta_size = SUBMISSION_HEADER.unpack_from(payload)
        self.assertEqual((magic,request_size,delta_size),(b'SRSUBM1\0',len(request),len(delta)))
        self.assertEqual(payload[16:16+request_size],request)
        self.assertEqual(payload[16+request_size:],delta)
