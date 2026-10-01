"""Source-proved import veneer effects at the B3 interception boundary.

The source executes its PLT before hitting the import trampoline. Product
thunks bypass that PLT, so its architectural r12 effect must be carried into
the target event. This is a byte/GOT proof, not an ABI-based guessed clobber.
"""
from __future__ import annotations

import struct

from .errors import InputError
from .sr_decode import Imm, Mem, Reg, UnsupportedEncoding, decode

IMPORT_VENEER_POLICY = 'source-proved-a32-plt-r12-v1'


def source_bytes(contents, address, size):
    chunks = []
    while size:
        page = address & ~4095
        content = contents.get(page)
        if content is None:
            raise InputError('SR_IMPORT_VENEER: source bytes are absent')
        count = min(size,4096-(address-page))
        chunks.append(content[address-page:address-page+count])
        address += count
        size -= count
    return b''.join(chunks)


def prove_import_veneer(contents, address, target):
    if address % 4:
        raise InputError('SR_IMPORT_VENEER: unaligned A32 veneer')
    try:
        a,b,c = (decode('A32',source_bytes(contents,address+offset,4),address+offset)
                 for offset in (0,4,8))
    except UnsupportedEncoding as error:
        raise InputError('SR_IMPORT_VENEER: unsupported source veneer') from error
    for item,base in ((a,15),(b,12)):
        if (item.mnemonic != 'add' or item.cond is not None or item.setflags
            or len(item.operands) != 3 or item.operands[:2] != (Reg(12),Reg(base))
            or not isinstance(item.operands[2],Imm) or item.unpredictable):
            raise InputError('SR_IMPORT_VENEER: unsupported address formation')
    if (c.mnemonic != 'ldr' or c.cond is not None or c.setflags or c.unpredictable
        or len(c.operands) != 2 or c.operands[0] != Reg(15)
        or not isinstance(c.operands[1],Mem)):
        raise InputError('SR_IMPORT_VENEER: unsupported terminal load')
    mem = c.operands[1]
    if mem.base != 12 or mem.reg is not None or mem.imm is None:
        raise InputError('SR_IMPORT_VENEER: unsupported GOT addressing')
    before = (address+8+a.operands[2].value+b.operands[2].value) & 0xffffffff
    after = (before+(mem.imm if mem.add else -mem.imm)) & 0xffffffff
    slot = after if mem.index else before
    if slot % 4 or struct.unpack('<I',source_bytes(contents,slot,4))[0] != target:
        raise InputError('SR_IMPORT_VENEER: source GOT does not name the declared import')
    return after if mem.wback else before


class ImportVeneerIndex:
    def __init__(self, contents, boundaries):
        self.contents = contents
        self.boundaries = {lib:{b.boundary_symbol:b for b in items if b.intercept_kind in {1,2}}
                           for lib,items in boundaries.items()}
        self.cache = {}

    def for_owner(self, library, candidate, packet):
        key = (library,candidate.function_id)
        if key in self.cache:
            return self.cache[key]
        values = {}
        for item in packet.get('instructions',()):
            labels = [op.get('label') for op in item.get('operands',()) if op.get('type') == 'target']
            if len(labels) != 1 or labels[0] not in self.boundaries[library]:
                continue
            boundary = self.boundaries[library][labels[0]]
            pc = candidate.entry+item['offset']
            isa = 'A32' if str(packet.get('source_isa','arm')).lower() in {'arm','a32'} else 'T16' if item['size']==2 else 'T32'
            try:
                decoded = decode(isa,source_bytes(self.contents,pc,item['size']),pc)
            except UnsupportedEncoding as error:
                raise InputError('SR_IMPORT_VENEER: unsupported import transfer') from error
            control = decoded.control
            if control is None or control.target is None or control.kind not in {'branch','call'}:
                raise InputError('SR_IMPORT_VENEER: import is not a proved direct transfer')
            dest = control.target.address | int(control.target.isa == 'thumb')
            if dest == boundary.target:
                effect = None
            elif control.target.isa == 'arm':
                effect = prove_import_veneer(self.contents,control.target.address,boundary.target)
            else:
                raise InputError('SR_IMPORT_VENEER: unsupported Thumb veneer')
            if labels[0] in values and values[labels[0]] != effect:
                raise InputError('SR_IMPORT_VENEER: import thunk has conflicting source effects')
            values[labels[0]] = effect
        self.cache[key] = values
        return values
