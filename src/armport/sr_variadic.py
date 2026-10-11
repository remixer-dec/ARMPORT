"""Fail-closed ARM32 format argument interpretation from captured PRE bytes.

No pointer value, PC or candidate success selects a type. The C producer uses
the same public ARM32 calling convention; tests compare independent layouts.
"""
from copy import deepcopy
import hashlib
from .sr_trace import TraceError


def arm32_format_layout(data, mode, first, words):
    if (type(data) is not bytes or len(data) > 1024*1024 or b'\0' in data or
            mode not in {'printf', 'scanf'} or type(first) is not int or not 0 <= first <= 24 or
            any(type(w) is not int or not 0 <= w < 24 or type(v) is not int or not 0 <= v < 2**32
                for w,v in words.items())):
        raise TraceError('SR_E2_FORMAT: invalid bounded format or ABI')
    # Conversion/flags are ASCII. Literal UTF-8 bytes have no ABI meaning.
    text = data.decode('latin1')
    at, word, classes, buffers = 0, first, {}, []

    def consume(cls, width=1):
        nonlocal word
        if width == 2:
            word = (word+1) & ~1
        if word+width > 24 or any(w not in words for w in range(word, word+width)):
            raise TraceError('SR_E2_FORMAT_EXTENT: consumed argument not captured')
        for offset in range(width):
            classes[word+offset] = cls if width == 1 else cls+('_lo' if offset == 0 else '_hi')
        start = word
        word += width
        return start

    def number():
        nonlocal at
        start = at
        while at < len(text) and text[at] in '0123456789':
            at += 1
        value = int(text[start:at] or '0')
        if value > 64*1024*1024:
            raise TraceError('SR_E2_FORMAT: numeric extent exceeds bound')
        return value

    while at < len(text):
        if text[at] != '%':
            at += 1; continue
        at += 1
        if at < len(text) and text[at] == '%':
            at += 1; continue
        suppressed = False
        if mode == 'printf':
            while at < len(text) and text[at] in "-+ #0'":
                at += 1
            if at < len(text) and text[at] == '*':
                consume('int32'); at += 1
            else:
                number()
            if at < len(text) and text[at] == '.':
                at += 1
                if at < len(text) and text[at] == '*':
                    consume('int32'); at += 1
                else:
                    number()
        else:
            if at < len(text) and text[at] == '*':
                suppressed = True; at += 1
            number()
        length = ''
        if at < len(text) and text[at] in 'hljzt':
            length = text[at]; at += 1
            if length in 'hl' and at < len(text) and text[at] == length:
                length += text[at]; at += 1
        if at >= len(text):
            raise TraceError('SR_E2_FORMAT: incomplete conversion')
        conversion = text[at]; at += 1
        allowed = 'diuoxXcspfeEgGaAF' if mode == 'printf' else 'diuoxXpcsfFeEgGaA['
        if conversion not in allowed:
            raise TraceError('SR_E2_FORMAT: unsupported conversion')
        if conversion == '[':
            if at < len(text) and text[at] == '^':
                at += 1
            if at < len(text) and text[at] == ']':
                at += 1
            end = text.find(']', at)
            if end < 0:
                raise TraceError('SR_E2_FORMAT: unterminated scan set')
            at = end+1
        string = conversion in 's['
        floating = conversion in 'fFeEgGaA'
        if ((string or conversion in 'cp') and length or floating and length not in {'', 'l'}):
            raise TraceError('SR_E2_FORMAT: unsupported length')
        if suppressed:
            continue
        if mode == 'scanf':
            size = 8 if length in {'ll', 'j'} or floating and length == 'l' else 1 if length == 'hh' else 2 if length == 'h' else 4
            cls = 'gptr(out,nul_terminated)' if string else 'gptr(out,format_%d_bytes)' % (1 if conversion == 'c' else size)
            start = consume(cls)
            buffers.append((start, 'post'))
        elif string or conversion == 'p':
            start = consume('gptr(in,nul_terminated)' if string else 'gptr(opaque,format_pointer)')
            if string:
                buffers.append((start, 'pre'))
        elif floating:
            consume('f64_softfp', 2)
        elif length in {'ll', 'j'}:
            consume('int64' if conversion in 'di' else 'uint64', 2)
        else:
            consume('int32' if conversion in 'dic' else 'uint32')
    if len(buffers) > 16:
        raise TraceError('SR_E2_FORMAT: too many buffer arguments')
    return classes, buffers


def resolve_format_arguments(records, plan, payloads):
    metas = {m['symbol']: m for m in plan['imports'] if m.get('variadic')}
    result = deepcopy(records)
    for row in result:
        if row['kind'] != 'call' or row['name'] not in metas:
            continue
        meta = metas[row['name']]; v = meta['variadic']
        coordinate = (row['thread'], row['sequence'], v['format_argument'], 'pre')
        if coordinate not in payloads:
            raise TraceError('SR_E2_FORMAT_INPUT: authenticated PRE format bytes required')
        format_buffers = [b for b in row['buffers'] if (b['argument'], b['phase']) == (v['format_argument'], 'pre')]
        data = payloads[coordinate]
        if (len(format_buffers) != 1 or type(data) is not bytes or format_buffers[0]['flags'] or
                len(data) != format_buffers[0]['length'] or hashlib.sha256(data).hexdigest() != format_buffers[0]['sha256']):
            raise TraceError('SR_E2_FORMAT_INPUT: PRE bytes do not match captured format')
        words = {p['word']: a['words'][0] for p, a in zip(meta['parameters'], row['arguments'], strict=True)}
        classes, buffers = arm32_format_layout(data, v['mode'], v['first_word'], words)
        indexes = {p['word']: i for i,p in enumerate(meta['parameters'])}
        required = {(indexes[w], phase) for w,phase in buffers}
        actual = {(b['argument'], b['phase']) for b in row['buffers']}
        if not required.issubset(actual):
            raise TraceError('SR_E2_FORMAT_INPUT: dynamic pointee capture incomplete')
        for parameter, argument in zip(meta['parameters'], row['arguments'], strict=True):
            word = parameter['word']
            if word < v['first_word']:
                continue
            if word not in classes and argument['words'] != [0]:
                raise TraceError('SR_E2_FORMAT_PADDING: nonzero unconsumed capture word')
            argument['class'] = classes.get(word, 'varargs(unused_zero)')
    return result
