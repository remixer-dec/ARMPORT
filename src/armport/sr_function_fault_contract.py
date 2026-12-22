"""Source-bound architectural contract for faulting NEON store observations.

ARM DDI 0406C.d, page B1-1216, leaves non-aborting store locations UNKNOWN on a
Data Abort. Only final memory in that region may differ. All other observations and
unsupported fault shapes retain exact comparison. Raw evidence is preserved.
"""
from dataclasses import dataclass, replace
from itertools import zip_longest
import signal
import struct

from .errors import InputError
from .sr_decode import decode, Mem, UnsupportedEncoding
from .sr_decode_types import ElementList
from .sr_function_abi import (
    SR_FUNCTION_ABI_VERSION, SR_FUNCTION_GENERATED_CONTENT, SR_FUNCTION_GUARD_CONTENT,
    SR_FUNCTION_INPUT_MAGIC,
)

_STRUCTURE_STORES = frozenset({'vst1', 'vst2', 'vst3', 'vst4'})
STORE_ABORT_MEMORY_POLICY = "armv7-source-bound-neon-store-abort-memory-v1"


@dataclass(frozen=True)
class StoreAbortContract:
    guest_pc: int
    mnemonic: str
    start: int
    end: int
    unknown_memory: tuple[tuple[int,int], ...]

    def contains_unknown(self,address):
        return any(low<=address<high for low,high in self.unknown_memory)


def neon_store_abort_contract(batch, observation, *, isa):
    """Describe one source-bound store abort; reject every unproved shape.

    ISA must come from decoded source ownership, never from instruction bytes.
    The original batch supplies the immutable executable instruction bytes.
    """
    if isa!='A32' or observation.outcome!=3 or observation.signal_number!=signal.SIGSEGV:
        raise InputError('SR_ABORT_CONTRACT: unsupported ISA or exception')
    if len(batch)<128:
        raise InputError('SR_ABORT_CONTRACT: truncated batch')
    header=struct.unpack_from('<16I2Q12I',batch)
    if (header[0]!=SR_FUNCTION_INPUT_MAGIC or header[1]!=SR_FUNCTION_ABI_VERSION
            or header[2]!=128 or header[3]!=len(batch) or header[18]<128
            or header[18]+header[13]*16>header[21] or header[21]>len(batch)):
        raise InputError('SR_ABORT_CONTRACT: invalid immutable batch')
    pc=observation.guest_pc
    pages=[]
    encoding=None
    previous_end=0
    for index in range(header[13]):
        address,size,permissions,offset=struct.unpack_from('<4I',batch,header[18]+index*16)
        if (not size or size%4096 or address%4096 or address<previous_end
                or address+size>0x100000000 or permissions&~7):
            raise InputError('SR_ABORT_CONTRACT: invalid page descriptor')
        previous_end=address+size
        explicit=offset not in (SR_FUNCTION_GUARD_CONTENT,SR_FUNCTION_GENERATED_CONTENT)
        if explicit and (offset<header[21] or offset+size>len(batch)):
            raise InputError('SR_ABORT_CONTRACT: invalid instruction content binding')
        pages.append((address,address+size,permissions,offset==SR_FUNCTION_GUARD_CONTENT))
        if address<=pc and pc+4<=address+size and explicit and permissions&4 and not permissions&2:
            encoding=batch[offset+pc-address:offset+pc-address+4]
    if pc%4 or encoding is None:
        raise InputError('SR_ABORT_CONTRACT: fault PC lacks immutable A32 source bytes')
    try:
        ins=decode('A32',encoding,pc)
    except UnsupportedEncoding as error:
        raise InputError('SR_ABORT_CONTRACT: unsupported instruction encoding') from error
    elements=next((o for o in ins.operands if isinstance(o,ElementList)),None)
    mem=next((o for o in ins.operands if isinstance(o,Mem)),None)
    if (ins.mnemonic not in _STRUCTURE_STORES or ins.cond not in (None,'al') or ins.unpredictable
            or elements is None or mem is None
            or mem.base==15 or mem.imm not in (None,0)):
        raise InputError('SR_ABORT_CONTRACT: unsupported decoded store shape')
    start=observation.core[mem.base]
    # The register of a post-increment changes the base, never the span.
    width=8 if elements.lane is None else int(ins.datatypes[0])//8
    end=start+width*len(elements.regs)
    fault=observation.fault_guest_address
    if (not elements.regs or end>0x100000000 or not start<=fault<end
            or start%(mem.align or 1)):
        raise InputError('SR_ABORT_CONTRACT: fault span or alignment is unproved')
    if any(low<=fault<high and permissions&2 and not guard for low,high,permissions,guard in pages):
        raise InputError('SR_ABORT_CONTRACT: input permissions do not establish the abort')
    unknown=tuple((max(start,low),min(end,high)) for low,high,permissions,guard in pages
                  if permissions&2 and not guard and max(start,low)<min(end,high))
    return StoreAbortContract(pc,ins.mnemonic,start,end,unknown)


def store_abort_source_isas(owners):
    """Index candidate store PCs from validated (entry, packet) ownership.

    Ambiguous ARM/Thumb ownership is excluded. This is built once per run,
    without rescanning all packets for each vector or guessing ISA from bytes.
    """
    owners = tuple(owners)
    sites = {}
    for entry, packet in owners:
        if str(packet.get('source_isa', '')).lower() not in {'arm', 'a32'}:
            continue
        for item in packet.get('instructions', ()):
            if str(item.get('mnemonic', '')).lower().split('.')[0] not in _STRUCTURE_STORES:
                continue
            offset, size = item.get('offset'), item.get('size')
            if (type(entry) is not int or type(offset) is not int or offset < 0
                    or size != 4 or (entry+offset)%4 or not 0 <= entry+offset <= 0xfffffffc):
                raise InputError('SR_ABORT_CONTRACT: invalid source instruction boundary')
            sites[entry+offset] = 'A32'
    for entry, packet in owners:
        if str(packet.get('source_isa', '')).lower() in {'arm', 'a32'}:
            continue
        # Conservatively exclude any differently decoded instruction covering
        # a candidate ARM word, including a Thumb instruction starting +2.
        for item in packet.get('instructions', ()):
            pc = entry+item['offset']
            sites.pop(pc & ~3, None)
            if item.get('size') == 4:
                sites.pop((pc+2) & ~3, None)
    return sites


def equivalent_store_abort_memory(batch, reference, target, *, source_isas):
    """True only for a proved UNKNOWN-memory difference, otherwise fail closed.

    Reference and target must agree on *every* other vector/event field. The
    same check serves forward qualification, independent replay and immutable
    source-cache consistency. It never edits or normalizes stored evidence.
    """
    if source_isas is None or reference.final.guest_pc not in source_isas:
        return False
    if replace(reference, final=replace(reference.final, memory_delta=())) != replace(
            target, final=replace(target.final, memory_delta=())):
        return False
    try:
        contract = neon_store_abort_contract(batch, reference.final,
            isa=source_isas[reference.final.guest_pc])
    except InputError:
        return False
    def defined(delta):
        return (item for item in delta if not contract.contains_unknown(item[0]))
    return all(a == b for a,b in zip_longest(
        defined(reference.final.memory_delta), defined(target.final.memory_delta)))
