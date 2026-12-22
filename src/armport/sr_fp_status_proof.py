"""Independent source and byte contract for guarded scalar status batching."""
from __future__ import annotations

import re
import struct
from collections.abc import Mapping

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from .sr_decode import UnsupportedEncoding
from .sr_decode_types import VReg
from .sr_template_core import TemplateInstance
from .sr_templates_ctl import ControlUnsupported, decode_instance


# These are specification bytes, independently assembled from the status ABI.
_GUARD = struct.pack('<3I', 0xD53B4411, 0x5293E00C, 0x0A0C0231)
_STATUS = struct.pack('<8I', 0xD53B442B, 0xB94001EC, 0x528013ED,
                      0x72A1000D, 0x0A0D016B, 0x0A2D018C, 0x2A0B018C, 0xB90001EC)
_SKIP = struct.pack('<I', 0x34000131)  # cbz w17, PC + 36
_ARITHMETIC = frozenset({'vabs', 'vadd', 'vdiv', 'vmul', 'vneg', 'vnmul',
                        'vsqrt', 'vsub', 'vmla', 'vmls', 'vnmla', 'vnmls',
                        'vfma', 'vfms'})


def audit_status_batches(function, records, entries, qualified, image_base, *, enabled):
    """Recompute all legal runs from source semantics and qualified base bytes.

    Return the expected metadata, or an error. This does not import the emitter
    planner or trust its eligibility tags, run boundaries or terminal pointers.
    """
    present = {int(row['rva']): row['fp_status_batch'] for row in records
               if 'fp_status_batch' in row}
    if not enabled:
        return {}, 'undeclared batching' if present else None
    if qualified is None:
        return {}, 'missing base qualification'
    incoming = {rva for rva, _mode, _kind in function.entries}
    incoming.update(int(row['rva']) for row in entries)
    incoming.update(function.catch_pads)
    for targets in function.jump_tables.values():
        incoming.update(targets)
    decoded = {}
    for pc in function.pcs:
        try:
            value = decode_instance(TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {}),
                                    image_base + pc.rva)
        except (UnsupportedEncoding, ControlUnsupported):
            continue
        decoded[pc.rva] = value
        if value.control is not None and value.control.target is not None:
            incoming.add((value.control.target.address - image_base) & 0xFFFFFFFF)
    disassembler = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected = {}
    run = []
    next_rva = None

    def finish():
        if len(run) > 1:
            for index, rva in enumerate(run[:-1]):
                expected[rva] = {'version': 'v1', 'commit_rva': run[-1], 'first': index == 0}
        run.clear()

    for pc in function.pcs:
        value = decoded.get(pc.rva)
        base = qualified.get(pc.rva, {})
        try:
            code = bytes.fromhex(base.get('qualified_bytes', ''))
            mask = bytes.fromhex(base.get('byte_mask', ''))
        except (ValueError, TypeError):
            return {}, 'invalid base bytes'
        eligible = (pc.ownership == 'owned_packet'
                    and value is not None and value.mnemonic in _ARITHMETIC
                    and not value.conditional and value.control is None
                    and value.datatypes in {('f32',), ('f64',)}
                    and bool(value.operands)
                    and all(isinstance(op, VReg) and op.kind in {'s', 'd'}
                            for op in value.operands)
                    and len(code) > len(_STATUS) and code.endswith(_STATUS)
                    and mask == b'\xff' * len(code))
        if eligible:
            instructions = tuple(disassembler.disasm(code, 0))
            eligible = (sum(item.size for item in instructions) == len(code)
                        and not any(re.search(r'\b[wx]17\b', item.op_str)
                                    for item in instructions))
        if not eligible or pc.rva != next_rva or pc.rva in incoming:
            finish()
        if eligible:
            run.append(pc.rva)
        next_rva = pc.rva + pc.size
    finish()
    if expected != present:
        return {}, 'source-derived run metadata differs'
    return expected, None


def normalize_status_bytes(product: bytes, metadata: Mapping) -> bytes | None:
    """Validate the guard and local skip before restoring the A9 byte view."""
    if type(metadata.get('first')) is not bool:
        return None
    if metadata['first']:
        if not product.startswith(_GUARD):
            return None
        product = product[len(_GUARD):]
    suffix = _SKIP + _STATUS
    if len(product) <= len(suffix) or not product.endswith(suffix):
        return None
    return product[:-len(suffix)] + _STATUS
