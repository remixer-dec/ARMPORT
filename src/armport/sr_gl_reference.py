"""Opt-in original-game GL diagnostics, separate from E1/E2 evidence."""
from __future__ import annotations
from collections import Counter
from contextlib import nullcontext
import json
from pathlib import Path
import struct
from armport.io import write_json
from armport.sr_trace import TraceError, load_trace_plan, _iter_patchable_relocation_names

SYMBOLS = ('glBindFramebuffer', 'glFramebufferTexture2D', 'glFramebufferRenderbuffer',
           'glBindRenderbuffer', 'glRenderbufferStorage', 'glTexImage2D',
           'glCompressedTexImage2D', 'glBindTexture', 'glActiveTexture',
           'glTexParameteri', 'glGenerateMipmap', 'eglMakeCurrent')
COUNTS = (2, 5, 4, 2, 4, 9, 8, 2, 1, 3, 1, 4)
QUERIES = frozenset((1, 2, 3, 5, 6, 7, 11))
HEADER = struct.Struct('<8s32sII')
ROW = struct.Struct('<IIQQQIIiI9III')


def write_gl_diagnostic_kit(base_dir: Path, image_paths: dict[str, Path], output: Path) -> dict:
    plan = load_trace_plan(base_dir / 'trace-plan.json')
    if not plan.get('replay_capture'):
        raise TraceError('SR_GL_PAYLOAD_PLAN: finalized post-payload plan required')
    if set(image_paths) != {'libMBExpMobile.so', 'libfmodex.so'}:
        raise TraceError('SR_GL_IMAGES: both original image paths required')
    metas = {item['symbol']: item for item in plan['imports']}
    for name, count in zip(SYMBOLS, COUNTS):
        item = metas.get(name)
        if (item is None or len(item['parameters']) != count or
                [(p['word'], p['width']) for p in item['parameters']] != [(i, 1) for i in range(count)] or
                item['return_class'] != ('int32' if name == 'eglMakeCurrent' else 'void')):
            raise TraceError('SR_GL_ABI: unsupported diagnostic layout for ' + name)
    extra = sum(1 for path in image_paths.values() for name in _iter_patchable_relocation_names(path)
                if name in SYMBOLS and metas[name]['trace_policy'] == 'passthrough')
    if extra < 11:
        raise TraceError('SR_GL_RELOCATIONS: missing selected original-game imports')
    output.mkdir(exist_ok=False, parents=True)
    for name in ('trace-plan.json', 'sr_e1_generated.S', 'sr_e1_generated.c'):
        (output / name).write_bytes((base_dir / name).read_bytes())
    with (output / 'sr_e1_generated.c').open('a') as stream:
        stream.write(f'\nconst uint32_t sr_e1_gl_enabled = 1u;\nconst uint32_t sr_e1_gl_expected_relocations = {extra}u;\n')
    contract = dict(schema='armport-sr-original-gl-diagnostic-v1', trace_plan_id=plan['trace_plan_id'],
                    expected_extra_relocations=extra, stream='gl', header_bytes=HEADER.size, row_bytes=ROW.size,
                    symbols=list(SYMBOLS), query_symbols=[SYMBOLS[i-1] for i in sorted(QUERIES)],
                    game_calls_unchanged=True, gl_get_error_consumed=False, promotion='NONE')
    write_json(output / 'gl-diagnostic-contract.json', contract)
    return contract


def inspect_gl_diagnostic(path: Path, plan: dict) -> dict:
    counts, statuses, phases = Counter(), Counter(), Counter()
    seen: dict[int, set[int]] = {}
    with path.open('rb') as stream:
        header = stream.read(HEADER.size)
        if len(header) != HEADER.size:
            raise TraceError('SR_GL_HEADER: truncated')
        magic, ledger, version, size = HEADER.unpack(header)
        if (magic != b'SRE1GL1\0' or ledger != bytes.fromhex(plan['boundary_ledger_id']) or
                version != 1 or size != ROW.size):
            raise TraceError('SR_GL_HEADER: contract mismatch')
        while data := stream.read(ROW.size):
            if len(data) != ROW.size:
                raise TraceError('SR_GL_ROW: truncated')
            symbol, thread, sequence, timestamp, context, nwords, result, err, phase, *tail = ROW.unpack(data)
            words, status, diagnostic = tail[:9], tail[9], tail[10]
            if (not 1 <= symbol <= 12 or not thread or not timestamp or nwords != COUNTS[symbol-1] or
                    diagnostic != int(symbol in QUERIES) or (not diagnostic and status) or
                    (symbol != 12 and result) or any(words[nwords:])):
                raise TraceError('SR_GL_ROW: invalid scalar/query record')
            sequences = seen.setdefault(thread, set())
            if sequence in sequences:
                raise TraceError('SR_GL_SEQUENCE: duplicate thread/sequence')
            sequences.add(sequence)
            counts[SYMBOLS[symbol-1]] += 1
            phases[str(phase)] += 1
            if diagnostic:
                statuses[f'0x{status:04x}'] += 1
    return dict(decision='PASS', calls=sum(counts.values()), threads=len(seen),
                call_counts=dict(counts), post_status_counts=dict(statuses), phase_counts=dict(phases),
                classification='NOT_RUN', promotion='NONE')


def analyze_gl_resources(path: Path, plan: dict, output: Path, *, retain_calls: bool = True) -> dict:
    """Reconstruct context-local resources without treating native IDs as parity.

    The sidecar is the retained oracle. Derived rows preserve its serialized
    post-call order, thread sequence, timestamp and errno. Context sharing and
    object deletion/reuse are outside this stream's contract; report them as
    limits rather than infer cross-context resource identity.
    """
    inspection = inspect_gl_diagnostic(path, plan)
    output.mkdir(parents=True, exist_ok=False)
    contexts, objects, object_counts = {}, {}, Counter()
    active, textures, fbos = {}, {}, {}
    allocations, parameters, attachments = {}, {}, {}
    candidates, reasons = {}, Counter()
    statuses = Counter()

    def context_name(value):
        if not value:
            return 'none'
        return contexts.setdefault(value, 'context-%d' % (len(contexts) + 1))

    def object_name(ctx, kind, value):
        if not value:
            return 'default' if kind == 'framebuffer' else 'none'
        key = ctx, kind, value
        if key not in objects:
            object_counts[ctx, kind] += 1
            objects[key] = '%s/%s-%d' % (ctx, kind, object_counts[ctx, kind])
        return objects[key]

    def texture_key(ctx, target):
        binding_target = 0x8513 if 0x8515 <= target <= 0x851a else target
        return textures.get((ctx, active.get(ctx, 0x84c0), binding_target), 'none')

    with path.open('rb') as source, ((output / 'calls.jsonl').open('x') if retain_calls else nullcontext()) as records:
        source.read(HEADER.size)
        order = 0
        while data := source.read(ROW.size):
            order += 1
            symbol, thread, sequence, timestamp, raw_context, nwords, result, err, phase, *tail = ROW.unpack(data)
            words, status, diagnostic = tail[:nwords], tail[9], tail[10]
            name = SYMBOLS[symbol - 1]
            ctx = context_name(raw_context)
            row = dict(order=order, thread=thread, thread_sequence=sequence,
                       timestamp_ns=timestamp, context=ctx, symbol=name,
                       arguments=words.copy(), result=result, errno=err, phase=phase,
                       diagnostic_status=status if diagnostic else None)
            if name.startswith('gl') and ctx == 'none':
                reasons['GL_CONTEXT_UNBOUND'] += 1
            if name == 'eglMakeCurrent':
                row['arguments'] = [bool(v) for v in words[:3]] + [context_name(words[3])]
            elif name == 'glActiveTexture':
                active[ctx] = words[0]
            elif name == 'glBindTexture':
                tex = object_name(ctx, 'texture', words[1])
                textures[ctx, active.get(ctx, 0x84c0), words[0]] = tex
                row['arguments'][1] = tex
            elif name == 'glBindFramebuffer':
                fbo = object_name(ctx, 'framebuffer', words[1])
                row['arguments'][1] = fbo
                if words[0] == 0x8d40:
                    fbos[ctx] = fbo
            elif name in ('glBindRenderbuffer', 'glFramebufferRenderbuffer'):
                slot = 1 if name == 'glBindRenderbuffer' else 3
                row['arguments'][slot] = object_name(ctx, 'renderbuffer', words[slot])
                if name == 'glFramebufferRenderbuffer' and words[0] == 0x8d40:
                    attachments.pop((ctx, fbos.get(ctx, 'default'), words[1]), None)
            elif name in ('glTexImage2D', 'glCompressedTexImage2D', 'glTexParameteri', 'glGenerateMipmap'):
                tex = texture_key(ctx, words[0])
                row['texture'] = tex
                if tex == 'none':
                    reasons['GL_TEXTURE_BINDING_UNKNOWN'] += 1
                if name == 'glTexParameteri':
                    parameters.setdefault(tex, []).append(dict(order=order, pname=words[1], value=words[2]))
                elif name in ('glTexImage2D', 'glCompressedTexImage2D'):
                    row['arguments'][-1] = 'null' if words[-1] == 0 else 'non-null'
                    storage = dict(order=order, texture=tex, target=words[0], level=words[1],
                                   internal_format=words[2], width=words[3], height=words[4], border=words[5],
                                   pixels_null=words[-1] == 0)
                    if name == 'glTexImage2D':
                        storage.update(format=words[6], type=words[7])
                    else:
                        storage.update(image_size=words[6])
                    allocations[tex, words[0], words[1]] = storage
                    if (name == 'glTexImage2D' and words[1] == 0 and words[2] == 0x1906 and
                            words[3:5] == [2048, 2048] and words[6:8] == [0x1906, 0x1401] and tex != 'none'):
                        candidates.setdefault(tex, dict(texture=tex, context=ctx, allocations=[], attachments=[],
                                                        post_status_counts=Counter(), attachment_queries=[]))['allocations'].append(storage)
            elif name == 'glFramebufferTexture2D':
                tex = object_name(ctx, 'texture', words[3])
                row['arguments'][3] = tex
                fbo = fbos.get(ctx, 'default')
                item = dict(order=order, framebuffer=fbo, attachment=words[1], texture=tex,
                            target=words[2], level=words[4], status=status,
                            storage=allocations.get((tex, words[2], words[4])))
                if words[0] == 0x8d40:
                    attachments[ctx, fbo, words[1]] = item
                if tex in candidates:
                    candidates[tex]['attachments'].append(item)
            row['framebuffer'] = fbos.get(ctx, 'default')
            if diagnostic:
                statuses['0x%04x' % status] += 1
                for (attachment_ctx, fbo, slot), item in attachments.items():
                    tex = item['texture']
                    if (attachment_ctx != ctx or fbo != row['framebuffer'] or slot != 0x8ce0 or
                            item['level'] != 0 or tex not in candidates):
                        continue
                    storage = allocations.get((tex, item['target'], item['level'])) or {}
                    if (storage.get('internal_format') != 0x1906 or storage.get('format') != 0x1906 or
                            storage.get('type') != 0x1401 or storage.get('width') != 2048 or storage.get('height') != 2048):
                        continue
                    candidate = candidates[tex]
                    candidate['post_status_counts']['0x%04x' % status] += 1
                    if name == 'glFramebufferTexture2D':
                        candidate['attachment_queries'].append(dict(order=order, thread=thread,
                            thread_sequence=sequence, status=status, framebuffer=fbo))
            if records is not None:
                records.write(json.dumps(row, separators=(',', ':')) + '\n')
    resources = []
    for tex, item in candidates.items():
        item['parameters'] = parameters.get(tex, [])
        item['post_status_counts'] = dict(item['post_status_counts'])
        resources.append(item)
    attached = sum(bool(r['attachment_queries']) for r in resources)
    if not resources:
        reasons['REQUESTED_ALPHA_RESOURCE_NOT_OBSERVED'] += 1
    elif not attached:
        reasons['REQUESTED_COLOR_ATTACHMENT_NOT_OBSERVED'] += 1
    result = dict(schema='armport-sr-original-gl-resource-report-v1', decision='PASS' if not reasons and attached else 'INCOMPLETE',
                  calls=inspection['calls'], threads=inspection['threads'], contexts=len(contexts),
                  retained_normalized_calls=retain_calls,
                  status_counts=dict(statuses), resource_candidates=len(resources), attached_candidates=attached,
                  resources=resources, reason_counts=dict(reasons), classification='REFERENCE_ONLY',
                  limitations=['context sharing unobserved', 'object deletion/reuse unobserved',
                               'scene and asset parity require independent evidence', 'target complete capture gate remains required'],
                  promotion='NONE')
    write_json(output / 'resource-report.json', result)
    return result
