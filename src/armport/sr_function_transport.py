"""Bounded exact-byte artifact deltas; whole-artifact identities stay unchanged."""
from __future__ import annotations

import struct

PATCH_HEADER = struct.Struct('<8s32s32sII')
PATCH_OPERATION = struct.Struct('<II')
SUBMISSION_HEADER = struct.Struct('<8sII')
LITERAL = 0xffffffff
MAX_OPERATIONS = 4096


def encode_artifact_patch(batch, identity, base, prefix):
    """Match unique 16-byte metadata blocks in one linear pass.

    Repeated blocks are literals, never ambiguous anchors. The caller already
    established exact equality of the image suffix. Limits bound work and wire
    size even for adversarial metadata; the existing copy/upload is fallback.
    """
    prefix_size, base_offset = prefix
    previous_identity, previous, _ = base
    anchors = {}
    for offset in range(0, base_offset - 15, 16):
        block = previous[offset:offset+16]
        anchors[block] = offset if block not in anchors else None
    operations = []
    literal = bytearray()

    def append_copy(offset, size):
        if literal:
            operations.append((LITERAL, bytes(literal)))
            literal.clear()
        if operations and operations[-1][0] != LITERAL and (
                operations[-1][0] + operations[-1][1] == offset):
            start, count = operations[-1]
            operations[-1] = (start, count + size)
        else:
            operations.append((offset, size))

    for offset in range(0, prefix_size, 16):
        block = batch[offset:min(offset+16, prefix_size)]
        match = anchors.get(block) if len(block) == 16 else None
        if match is None:
            literal.extend(block)
        else:
            append_copy(match, 16)
        if len(operations) >= MAX_OPERATIONS - 2:
            return None
    append_copy(base_offset, len(previous) - base_offset)
    payload = bytearray(PATCH_HEADER.pack(b'SRPATC1\0', bytes.fromhex(identity),
        bytes.fromhex(previous_identity), len(batch), len(operations)))
    for offset, value in operations:
        payload.extend(PATCH_OPERATION.pack(offset, len(value) if offset == LITERAL else value))
        if offset == LITERAL:
            payload.extend(value)
    return bytes(payload) if len(payload) < 84 + prefix_size else None


def encode_submission(request_bytes, artifact_payload=b''):
    return SUBMISSION_HEADER.pack(b'SRSUBM1\0', len(request_bytes), len(artifact_payload)) + request_bytes + artifact_payload
