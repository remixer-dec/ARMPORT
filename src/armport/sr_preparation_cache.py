"""Compact JSON preparation indexes, bound to immutable source and parser bytes."""
from __future__ import annotations

from functools import lru_cache
import hashlib
from pathlib import Path

from .errors import InputError


def file_identity(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda:handle.read(1024**2),b''):
            digest.update(chunk)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def parser_identity():
    from .sr_work_cache import work_environment_identity
    root = Path(__file__).parent
    return work_environment_identity({name:root/name for name in
                                     ('sr_b3.py','sr_preparation_cache.py')})


def map_index(emit_dir, cache, policy, parse):
    from .sr_b3 import SrTargetMapIndex, SrTargetTransfer
    if policy not in ('reuse','fresh'):
        raise InputError('SR_PREPARATION_CACHE: invalid read policy')
    binding = dict(schema='sr-target-map-index-v1',source=file_identity(emit_dir/'sr-map.jsonl.gz'),
                   parser=parser_identity())
    value = cache.load_prepared(binding) if policy=='reuse' else None
    if value is None:
        index = parse(emit_dir)
        value = dict(transfers={key:[[row.owner_symbol,row.guest_pc,row.source_size,
                                     row.host_return_offset,row.transfer] for row in rows]
                                for key,rows in index.transfers.items()},
                     pc_ranges=index.pc_ranges,mapped_pc_values=index.mapped_pc_values)
        cache.store_prepared(binding,value)
        return index,False
    try:
        if set(value) != {'transfers','pc_ranges','mapped_pc_values'}:
            raise ValueError('index fields differ')
        mapped = {}
        for key,values in value['mapped_pc_values'].items():
            if not isinstance(key,str) or not isinstance(values,list) or any(
                type(pc) is not int or not 0 <= pc <= 0xffffffff for pc in values):
                raise ValueError('mapped PC set differs')
            mapped[key] = tuple(values)
        ranges = {}
        for symbol,rows in value['pc_ranges'].items():
            if not isinstance(symbol,str) or not symbol:
                raise ValueError('empty owner symbol')
            converted = tuple(tuple(row) for row in rows)
            previous = 0
            for row in converted:
                if len(row)!=3 or any(type(n) is not int for n in row):
                    raise ValueError('PC range shape differs')
                start,end,guest = row
                if start<previous or end<=start or start%4 or end%4 or not 0 <= guest <= 0xffffffff:
                    raise ValueError('PC range extent/order differs')
                previous = end
            ranges[symbol] = converted
        transfers = {}
        for key,rows in value['transfers'].items():
            if key not in mapped:
                raise ValueError('transfer owner differs')
            converted = []
            for row in rows:
                if len(row)!=5:
                    raise ValueError('transfer shape differs')
                symbol,pc,size,offset,kind = row
                if (not isinstance(symbol,str) or not symbol or type(pc) is not int or not 0 <= pc <= 0xffffffff
                    or type(size) is not int or size not in (2,4) or type(offset) is not int or offset<=0 or offset%4
                    or kind not in ('svc','setjmp','resume')):
                    raise ValueError('transfer extent differs')
                converted.append(SrTargetTransfer(key,symbol,pc,size,offset,kind))
            if converted != sorted(converted,key=lambda row:(row.host_return_offset,row.guest_pc,row.transfer)):
                raise ValueError('transfer order differs')
            transfers[key] = tuple(converted)
        return SrTargetMapIndex(transfers,ranges,mapped),True
    except (ValueError,TypeError,AttributeError,KeyError) as failure:
        raise InputError('SR_PREPARATION_CACHE: invalid map index; bytes preserved') from failure
