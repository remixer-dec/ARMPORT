#!/usr/bin/env python3
"""Qualify source-proved synthesized A32 links against independent native ARM.

Relocated producers, intervening LR-preserving instructions, taken/untaken
predicates and function/import boundaries exercise the architectural PC read.
The unsupported clobbered-link case must retain the exact return-site guard.
This is diagnostic qualification, never game-PC promotion.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import struct
from types import SimpleNamespace

from armport.errors import InputError
from armport.io import write_json
from armport.sr_b3 import source_call_returns
from armport.sr_function_abi import SrFunctionIntercept
from armport.sr_verify_fn import SrFunctionHttpClient
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, TARGET, SENTINEL, batch, branch_word
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, TARGET, SENTINEL, batch, branch_word


def fixture(index, prefix, middle, condition, kind, *, clobber=False):
    words, instructions = [], []

    def emit(word, mnemonic, written=(), read=(), operands=()):
        instructions.append(dict(offset=len(words)*4, size=4, mnemonic=mnemonic,
            registers_written=list(written), registers_read=list(read), operands=list(operands)))
        words.append(word)

    emit(0xe92d4000, 'push', ['sp'], ['sp', 'lr'])
    for _ in range(prefix):
        emit(0xe1a00000, 'mov', ['r0'], ['r0'])
    if condition != 'al':
        emit(0xe1500000, 'cmp', (), ['r0'])  # Z=1: EQ taken, NE untaken.
    producer = len(words)*4
    emit(0xe1a0e00f, 'mov', ['lr'], ['pc'],
         [dict(type='register', name='lr'), dict(type='register', name='pc')])
    for _ in range(middle):
        emit(0xe1a00000, 'mov', ['r0'], ['r0'])
    if clobber:
        emit(0xe3a0e000, 'mov', ['lr'], (),
             [dict(type='register', name='lr'), dict(type='immediate', value=0)])
    word = struct.unpack('<I', branch_word(FUNCTION_PAGE+len(words)*4, TARGET, link=False))[0]
    condition_bits = {'al':14, 'eq':0, 'ne':1}[condition]
    emit((word & 0x0fffffff) | condition_bits << 28, 'b'+('' if condition=='al' else condition),
         ['pc'], ['pc'], [dict(type='target', label='callee')])
    emit(0xe8bd8000, 'pop', ['sp', 'pc'], ['sp'])
    packet = dict(source_isa='arm', instructions=instructions)
    candidate = SimpleNamespace(entry=FUNCTION_PAGE, code_size=len(words)*4)
    returns = source_call_returns(candidate, packet, synthetic_call_links=True)
    expected_link = FUNCTION_PAGE+producer+8
    if returns != (() if clobber else (expected_link,)):
        raise InputError('synthesized link static proof differs from fixture contract')
    raw = batch(45000+index, struct.pack('<'+'I'*len(words), *words),
        (SrFunctionIntercept(SENTINEL,1,4,SENTINEL), SrFunctionIntercept(TARGET,1,kind,TARGET)), returns)
    return raw, expected_link


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('-o', '--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        parser.error('new immutable qualification namespace required')
    args.output_dir.mkdir(parents=True)
    client = SrFunctionHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'], args.cache,
                                 cache_read_policy='fresh', cache_max_bytes=1024**3)
    records, failure = [], None
    try:
        shapes = [(prefix,middle,condition,kind,False)
                  for prefix in (0,3) for middle in (0,1,3)
                  for condition in ('al','eq','ne') for kind in (5,6)]
        # Returning callees need the architectural link to address the POP.
        shapes += [(prefix,0,condition,kind,False) for prefix in (0,3)
                   for condition in ('al','eq','ne') for kind in (1,2)]
        shapes += [(0,0,'al',kind,True) for kind in (1,2,5,6)]
        for index, (prefix,middle,condition,kind,clobber) in enumerate(shapes):
            failure = dict(prefix=prefix,middle=middle,condition=condition,kind=kind,clobber=clobber)
            raw, link = fixture(index,prefix,middle,condition,kind,clobber=clobber)
            expected_status = 7 if clobber else 0
            result, hit, seconds = client.execute(raw, run_label='sr-b3-synthetic-link-qualification')
            if hit or result.status != expected_status or result.vector_runs != (0 if clobber else 8):
                (args.output_dir/'failure-input.bin').write_bytes(raw)
                raise InputError('independent ARM synthesized-link status/vector gate failed')
            for vector in result.results:
                event = vector.events[0]
                expected_kind = 'return' if condition=='ne' else 'import' if kind in (2,6) else 'call'
                returning_call = kind in (1,2) and condition!='ne'
                if (len(vector.events)!=(2 if returning_call else 1) or event.kind!=expected_kind
                        or not returning_call and vector.final.core[14]!=link
                        or event.resume_address!=(link if returning_call else 0)
                        or returning_call and vector.events[-1].kind!='return'):
                    (args.output_dir/'failure-input.bin').write_bytes(raw)
                    raise InputError('independent ARM PC-to-LR observation differs')
            records.append(dict(failure,status=result.status,vectors=result.vector_runs,
                                cache_hit=False,seconds=seconds))
        failure = None
        print('synthetic-links=PASS shapes=%s vectors=%s expected_rejections=4 promotion=NONE' %
              (len(records),sum(r['vectors'] for r in records)))
        return 0
    finally:
        client.close_idle_connections()
        write_json(args.output_dir/'synthetic-link-summary.json', dict(
            decision='PASS' if failure is None else 'FAIL', scope='diagnostic_only',
            records=records, failure=failure, exact_pcs_promoted=0))


if __name__ == '__main__':
    raise SystemExit(main())
