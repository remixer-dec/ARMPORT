"""Exact reverse PC index with at most 32 records per signal-time lookup.

Ordinary contiguous PCs store only a variable-length host instruction count.
Explicit exceptions encode guest discontinuities, ISA changes and host holes.
Checkpoints contain relocated host bounds; no runtime allocation is required.
"""
import struct

from .errors import InputError

MAGIC = 0x4d485253  # SRHM
FORMAT = 1
BLOCK_SIZE = 32
HEADER = struct.Struct('<8I')
BLOCK = struct.Struct('<iiIIIHBB')
ISA = {'A32':1, 'T16':2, 'T32':3}


def _uleb(value):
    if not 0 <= value <= 0xffffffff:
        raise InputError('SR_PC_MAP: integer outside encoding range')
    output = bytearray()
    while value >= 128:
        output.append((value & 127)|128)
        value >>= 7
    output.append(value)
    return output


def _blocks(chunks):
    payloads, headers = [], []
    offset = HEADER.size+BLOCK.size*len(chunks)
    for chunk in chunks:
        if not 0 < len(chunk) <= BLOCK_SIZE:
            raise InputError('SR_PC_MAP: invalid checkpoint size')
        host, guest, isa = chunk[0][0], chunk[0][2], chunk[0][3]
        first_host, first_guest, first_isa = host, guest, isa
        data = bytearray()
        for start, end, target, mode, size in chunk:
            if (not -(1<<31) <= start < end <= (1<<31)-1 or start % 4 or end % 4
                    or start < host or mode not in (1,2,3)
                    or size != (2 if mode == 2 else 4)
                    or not 0 < target <= 0xffffffff or target % (4 if mode == 1 else 2)):
                raise InputError('SR_PC_MAP: invalid or overlapping instruction extent')
            flags = mode | (4 if target != guest else 0) | (8 if start != host else 0)
            exception = flags != isa
            data.extend(_uleb(((end-start)//4)<<1 | exception))
            if exception:
                data.append(flags)
                if target != guest:
                    delta = ((target-guest+(1<<31)) & 0xffffffff)-(1<<31)
                    data.extend(_uleb((delta<<1) if delta >= 0 else ((-delta<<1)-1)))
                if start != host:
                    data.extend(_uleb((start-host)//4))
            host, guest, isa = end, (target+size)&0xffffffff, mode
        headers.append(BLOCK.pack(first_host,host,first_guest,offset,len(data),
                                  len(chunk),first_isa,0))
        payloads.append(data)
        offset += len(data)
    return (HEADER.pack(MAGIC,FORMAT,sum(map(len,chunks)),len(chunks),offset,
                        BLOCK_SIZE,0,0)+b''.join(headers)+b''.join(payloads))


def encode_map(rows):
    """Encode already sorted (host low, high, guest, ISA code, size) records."""
    rows = list(rows)
    if not rows or any(a[1] > b[0] for a,b in zip(rows, rows[1:])):
        raise InputError('SR_PC_MAP: empty or overlapping map')
    return _blocks([rows[i:i+BLOCK_SIZE] for i in range(0,len(rows),BLOCK_SIZE)])


def render_compact_map(records, anchor):
    """Relocate only checkpoint bounds; payload deltas stay within one symbol."""
    chunks = []
    owners = []
    for row in records:
        if not chunks or owners[-1] != row['symbol'] or len(chunks[-1]) == BLOCK_SIZE:
            chunks.append([])
            owners.append(row['symbol'])
        chunks[-1].append((row['host_start'],row['host_end'],row['guest_pc'],
                           ISA[row['isa']],row['size']))
    if not chunks:
        raise InputError('SR_PC_MAP: empty map')
    blob = _blocks(chunks)
    lines = ['.byte '+','.join(str(b) for b in blob[:HEADER.size])]
    for i, (chunk, symbol) in enumerate(zip(chunks, owners)):
        lines.extend((f'.word {symbol} + {chunk[0][0]} - {anchor}',
                      f'.word {symbol} + {chunk[-1][1]} - {anchor}',
                      '.byte '+','.join(str(b) for b in blob[
                          HEADER.size+i*BLOCK.size+8:HEADER.size+(i+1)*BLOCK.size])))
    start = HEADER.size+len(chunks)*BLOCK.size
    lines.extend('.byte '+','.join(str(b) for b in blob[i:i+64])
                 for i in range(start,len(blob),64))
    return lines, len(blob)
