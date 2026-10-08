"""L2 diagnostic argument admission; reference classification stays explicit.

Rows describe actual game calls and separate, non-consuming post-call status
queries. Matching the two sides of a marshal boundary is not source parity.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from .sr_boundary import load_boundary_ledger
from .sr_marshal import _GL_FRAMEBUFFER_CALLS, _GL_FRAMEBUFFER_PROBES


def parse_call(line: str, entries: dict):
    marker = 'SR-GL call '
    if marker not in line:
        return None
    fields = line.split()
    if len(fields) < 8 or not fields[2].isdigit() or not fields[3].isdigit():
        raise ValueError('GL_THREAD_BINDING_MALFORMED')
    values = {}
    for field in line.split(marker, 1)[1].split():
        key, separator, value = field.partition('=')
        if not separator or key in values:
            raise ValueError('GL_ROW_MALFORMED')
        values[key] = value
    expected = {'seq', 'image', 'window', 'symbol', 'argc', 'guest', 'host',
                'result_kind', 'result', 'check_target', 'check_status'}
    if set(values) != expected:
        raise ValueError('GL_ROW_FIELDS_DIFFER')
    symbol = values['symbol']
    if symbol not in _GL_FRAMEBUFFER_CALLS or symbol not in entries:
        raise ValueError('GL_UNDECLARED_CALL')
    entry = entries[symbol]
    count = len(entry['parameters'])
    if values['argc'] != str(count) or values['result_kind'] != entry['return_class']:
        raise ValueError('GL_ARGUMENT_CONTRACT_DIFFERS')
    def number(value, width):
        if not re.fullmatch('[0-9a-f]{%d}' % width, value):
            raise ValueError('GL_WORD_MALFORMED')
        return int(value, 16)
    guest = [number(v, 8) for v in values['guest'].split(',')]
    host = [number(v, 16) for v in values['host'].split(',')]
    if len(guest) != count or len(host) != count:
        raise ValueError('GL_ARGUMENT_COUNT_DIFFERS')
    window = number(values['window'], 16)
    if not window or not values['seq'].isdigit() or int(values['seq']) <= 0:
        raise ValueError('GL_SEQUENCE_OR_WINDOW_INVALID')
    scalar_checks = pointer_checks = 0
    for source, native, parameter in zip(guest, host, entry['parameters'], strict=True):
        abi = parameter['class']
        if abi == 'int32':
            if source != native:
                raise ValueError('GL_SCALAR_BOUNDARY_MISMATCH')
            scalar_checks += 1
        elif abi == 'gptr(in,prototype_object)':
            if native != (window + source if source else 0):
                raise ValueError('GL_POINTER_RELOCATION_MISMATCH')
            pointer_checks += 1
        elif abi.startswith('handle('):
            if bool(source) != bool(native):
                raise ValueError('GL_HANDLE_NULLNESS_MISMATCH')
        else:
            raise ValueError('GL_UNSUPPORTED_ARGUMENT_CONTRACT')
    target = number(values['check_target'], 8)
    status = number(values['check_status'], 8)
    result = number(values['result'], 8)
    if ((symbol in _GL_FRAMEBUFFER_PROBES and (target != 0x8d40 or not status))
            or (symbol not in _GL_FRAMEBUFFER_PROBES and (target or status))
            or (entry['return_class'] == 'void' and result)):
        raise ValueError('GL_STATUS_PROBE_CONTRACT_DIFFERS')
    return dict(pid=int(fields[2]), tid=int(fields[3]), sequence=int(values['seq']),
                image=values['image'], symbol=symbol, guest=guest, host=host,
                result=result, probe_target=target, probe_status=status,
                scalar_checks=scalar_checks, pointer_checks=pointer_checks)


def analyze_capture(capture: Path, ledger: Path, output: Path, build_id: str):
    report = json.loads((capture/'capture-report.json').read_text())
    if report.get('decision') != 'PASS' or report.get('build_id') != build_id:
        raise ValueError('GL_CAPTURE_NOT_ADMITTED')
    # Reuse the capture's one immutable log boundary; do not trust a derived
    # first-PID text file or introduce hashes for individual call records.
    raw_log = capture/'all-logcat.tsv'
    with raw_log.open('rb') as stream:
        actual_identity = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual_identity != (capture/'log-sha256.txt').read_text().strip():
        raise ValueError('GL_LOG_ARTIFACT_BOUNDARY_MISMATCH')
    file_boundary = None
    if (capture/'gl-file-boundary.json').exists():
        file_boundary = json.loads((capture/'gl-file-boundary.json').read_text())
        status = file_boundary.get('native_status', {})
        if (file_boundary.get('decision') != 'PASS' or file_boundary.get('build_id') != build_id
                or status.get('state') != 'COMPLETE' or status.get('reason') != 'NONE'
                or status.get('pid') != report['first_pid']
                or status.get('rows') != status.get('attempted')
                or not isinstance(status.get('rows'), int) or status['rows'] <= 0):
            raise ValueError('GL_FILE_NOT_ADMITTED')
        raw_log = capture/'gl-file.tsv'
        with raw_log.open('rb') as stream:
            identity = hashlib.file_digest(stream, 'sha256').hexdigest()
        if (identity != file_boundary.get('raw_sha256')
                or raw_log.stat().st_size != file_boundary.get('raw_bytes')
                or status.get('bytes') != raw_log.stat().st_size
                or not 0 < status.get('bytes', 0) <= status.get('budget', 0) <= 96*1024**2):
            raise ValueError('GL_FILE_ARTIFACT_BOUNDARY_MISMATCH')
    if output.exists():
        raise ValueError('GL_FRESH_OUTPUT_REQUIRED')
    entries = {e['symbol']: e for e in load_boundary_ledger(ledger)['entries'] if e['kind'] == 'import'}
    output.mkdir(parents=True)
    sequences = {}; contexts = {}; fbos = {}; active = {}; textures = {}; renderbuffers = {}
    texture_storage = {}; renderbuffer_storage = {}; attachments = {}
    calls = Counter(); statuses = Counter(); reasons = Counter(); snapshots = []; snapshot_keys = set()
    scalars = pointers = rows = 0
    try:
        collector_sequence = 0
        with raw_log.open() as source, (output/'calls.jsonl').open('x') as records:
            for line in source:
                if file_boundary is None:
                    number, separator, line = line.partition('\t')
                    if not separator or not number.isdigit() or int(number) != collector_sequence + 1:
                        raise ValueError('GL_COLLECTOR_SEQUENCE_GAP')
                elif not line.endswith('\n'):
                    raise ValueError('GL_FILE_PARTIAL_RECORD')
                collector_sequence += 1
                fields = line.split()
                if len(fields) < 8 or fields[2] != str(report['first_pid']):
                    if file_boundary is not None:
                        raise ValueError('GL_FIRST_PID_DIFFERS')
                    continue
                row = parse_call(line, entries)
                if row is None:
                    if file_boundary is not None:
                        raise ValueError('GL_FILE_UNDECLARED_ROW')
                    continue
                if row['pid'] != report['first_pid']:
                    raise ValueError('GL_FIRST_PID_DIFFERS')
                key = row['tid'], row['image']
                if row['sequence'] != sequences.get(key, 0) + 1:
                    raise ValueError('GL_SEQUENCE_GAP')
                sequences[key] = row['sequence']
                symbol = row['symbol']; g = row['guest']; tid = row['tid']
                if symbol == 'eglMakeCurrent' and row['result']:
                    contexts[tid] = row['host'][3]
                context = contexts.get(tid, 0)
                if symbol.startswith('gl') and not context:
                    raise ValueError('GL_CONTEXT_UNBOUND')
                row['context'] = context
                calls[symbol] += 1; rows += 1
                scalars += row.pop('scalar_checks'); pointers += row.pop('pointer_checks')
                if symbol == 'glBindFramebuffer' and g[0] == 0x8d40:
                    fbos[context] = g[1]
                elif symbol == 'glActiveTexture':
                    active[context] = g[0]
                elif symbol == 'glBindTexture':
                    textures[context, active.get(context, 0x84c0), g[0]] = g[1]
                elif symbol == 'glBindRenderbuffer' and g[0] == 0x8d41:
                    renderbuffers[context] = g[1]
                elif symbol in {'glTexImage2D', 'glCompressedTexImage2D'}:
                    target = 0x8513 if 0x8515 <= g[0] <= 0x851a else g[0]
                    texture = textures.get((context, active.get(context, 0x84c0), target))
                    texture_storage[context, texture, g[0], g[1]] = dict(
                        texture=texture, target=g[0], level=g[1], internal_format=g[2],
                        width=g[3], height=g[4], border=g[5],
                        **(dict(format=g[6], type=g[7], pixels_null=g[8] == 0)
                           if symbol == 'glTexImage2D' else dict(image_size=g[6], pixels_null=g[7] == 0)))
                elif symbol == 'glRenderbufferStorage':
                    rb = renderbuffers.get(context)
                    renderbuffer_storage[context, rb] = dict(renderbuffer=rb, internal_format=g[1], width=g[2], height=g[3])
                elif symbol in {'glFramebufferTexture2D', 'glFramebufferRenderbuffer'} and g[0] == 0x8d40:
                    attachments[context, fbos.get(context, 0), g[1]] = dict(
                        kind='texture' if symbol == 'glFramebufferTexture2D' else 'renderbuffer',
                        target=g[2], name=g[3], level=g[4] if len(g) == 5 else 0)
                row['framebuffer'] = fbos.get(context, 0)
                if row['probe_target']:
                    status = row['probe_status']; statuses['0x%04x' % status] += 1
                    if status != 0x8cd5:
                        details = []
                        for (ctx, fbo, attachment), value in attachments.items():
                            if ctx != context or fbo != row['framebuffer'] or not value['name']:
                                continue
                            storage = (texture_storage.get((ctx, value['name'], value['target'], value['level']))
                                       if value['kind'] == 'texture' else renderbuffer_storage.get((ctx, value['name'])))
                            details.append(dict(attachment=attachment, **value, storage=storage))
                        snapshot = dict(trigger=symbol, status=status, framebuffer=row['framebuffer'], attachments=details)
                        signature = json.dumps(snapshot, sort_keys=True)
                        if signature not in snapshot_keys and len(snapshots) < 32:
                            snapshot_keys.add(signature); snapshots.append(snapshot)
                records.write(json.dumps(row, separators=(',', ':'))+'\n')
        expected_records = file_boundary['native_status']['rows'] if file_boundary else report['collector_records']
        if collector_sequence != expected_records:
            raise ValueError('GL_COLLECTOR_RECORD_COUNT_DIFFERS')
        if not rows or not statuses or not calls['glFramebufferTexture2D'] or not calls['glTexImage2D']:
            raise ValueError('GL_REQUIRED_CALLS_OR_STATUS_MISSING')
    except ValueError as error:
        reasons[str(error)] += 1
    result = dict(schema='armport_sr_l2_argument_report_v1', build_id=build_id,
                  decision='PASS' if not reasons else 'FAIL', classification='REFERENCE_PENDING',
                  calls=rows, call_counts=dict(sorted(calls.items())), streams=len(sequences),
                  scalar_arguments_checked=scalars, pointer_relocations_checked=pointers,
                  status_counts=dict(sorted(statuses.items())), reason_counts=dict(reasons),
                  first_incomplete_states=snapshots, exact_pc_promotion=0, live_pc_denominator=None,
                  source_parity='UNMEASURED', diagnostic_status_queries=True)
    (output/'argument-report.json').write_text(json.dumps(result, indent=2)+'\n')
    return result
