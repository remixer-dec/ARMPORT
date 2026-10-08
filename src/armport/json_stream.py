"""Bounded JSON selection without materializing unselected container trees."""
import json
from .errors import InputError


def selected_json(stream, patterns, *, chunk_size=65536, max_value=2*1024*1024, max_depth=64):
    decoder = json.JSONDecoder()
    buffer, at, offset, eof = '', 0, 0, False
    def fill():
        nonlocal buffer, at, eof
        if eof: return False
        chunk = stream.read(chunk_size)
        buffer = buffer[at:] + chunk
        at = 0
        if not chunk: eof = True
        return bool(buffer)
    def peek():
        if at == len(buffer): fill()
        return buffer[at:at+1]
    def take():
        nonlocal at, offset
        character = peek()
        if not character: raise InputError('JSON_STREAM: truncated document')
        at += 1; offset += 1
        return character
    def space():
        while peek() and peek() in ' \t\r\n': take()
    def scalar():
        nonlocal at, offset
        if peek() != '"':
            token = []
            while peek() and peek() not in ' \t\r\n,]}':
                token.append(take())
                if len(token) > max_value:
                    raise InputError('JSON_STREAM: oversized scalar')
            try:
                value = json.loads(''.join(token), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, json.JSONDecodeError):
                raise InputError('JSON_STREAM: invalid scalar') from None
            if isinstance(value, (dict, list, str)):
                raise InputError('JSON_STREAM: invalid scalar')
            return value
        while True:
            try:
                value, end = decoder.raw_decode(buffer, at)
                consumed = end-at
                at = end; offset += consumed
                return value
            except json.JSONDecodeError:
                if len(buffer)-at > max_value or eof: raise InputError('JSON_STREAM: invalid or oversized scalar') from None
                fill()
    def match(path):
        return any(len(path)==len(pattern) and all(a==b or a=='*' and isinstance(b,int) for a,b in zip(pattern,path)) for pattern in patterns)
    def parse(path=(), build=False):
        if len(path)>max_depth: raise InputError('JSON_STREAM: excessive nesting')
        space(); chosen=match(path); build=build or chosen; begin=offset; character=peek()
        if character=='{':
            take();space();value={} if build else None;keys=set()
            if peek()!='}':
                while True:
                    if peek()!='"':raise InputError('JSON_STREAM: object key required')
                    key=scalar()
                    if key in keys:raise InputError('JSON_STREAM: duplicate object key')
                    keys.add(key);space()
                    if take()!=':':raise InputError('JSON_STREAM: object separator required')
                    child=yield from parse(path+(key,),build)
                    if build:value[key]=child
                    space();separator=take()
                    if separator=='}':break
                    if separator!=',':raise InputError('JSON_STREAM: invalid object separator')
                    space()
            else:take()
        elif character=='[':
            take();space();value=[] if build else None;index=0
            if peek()!=']':
                while True:
                    child=yield from parse(path+(index,),build)
                    if build:value.append(child)
                    index+=1;space();separator=take()
                    if separator==']':break
                    if separator!=',':raise InputError('JSON_STREAM: invalid array separator')
                    space()
            else:take()
        else:value=scalar()
        if build and offset-begin>max_value:raise InputError('JSON_STREAM: oversized selected value')
        if chosen:yield path,value
        return value if build else None
    yield from parse()
    space()
    if peek():raise InputError('JSON_STREAM: trailing document data')
