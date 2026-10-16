"""Bounded native GL file retention through ADB MCP, with one byte boundary."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import shlex

ROOT = '/data/user/0/com.taleworlds.mbwarband/files/sr-gl-capture'
IMAGE = 'libMBExpMobile.so'
BUDGET = 96 * 1024**2


def session_path(session):
    if not isinstance(session, str) or not re.fullmatch('[A-Za-z0-9_-]{1,78}', session):
        raise ValueError('GL_FILE_SESSION_INVALID')
    return ROOT + '/' + session


def prepare_script(session):
    directory = shlex.quote(session_path(session))
    return f'''set -eu
gl_root={shlex.quote(ROOT)}
gl_session={directory}
test ! -e "$gl_root/request"
test ! -e "$gl_session"
app_uid=$(stat -c %u /data/user/0/com.taleworlds.mbwarband)
app_gid=$(stat -c %g /data/user/0/com.taleworlds.mbwarband)
test "$app_uid" -ge 10000
mkdir -p "$gl_session"
printf '%s\\n' {shlex.quote(session)} > "$gl_root/request"
chown "$app_uid:$app_gid" "$gl_root" "$gl_root/request" "$gl_session"
chmod 700 "$gl_root" "$gl_session"
chmod 600 "$gl_root/request"
restorecon -RF "$gl_root"
'''


def parse_status(text):
    fields = text.strip().split()
    if not fields or fields[0] != 'SR_GL_FILE_V1':
        raise ValueError('GL_FILE_STATUS_MISSING')
    values = {}
    for field in fields[1:]:
        key, separator, value = field.partition('=')
        if not separator or key in values:
            raise ValueError('GL_FILE_STATUS_MALFORMED')
        values[key] = value
    if set(values) != {'state', 'reason', 'pid', 'rows', 'attempted', 'bytes', 'budget'}:
        raise ValueError('GL_FILE_STATUS_MALFORMED')
    for key in ('pid', 'rows', 'attempted', 'bytes', 'budget'):
        if not values[key].isdigit():
            raise ValueError('GL_FILE_STATUS_MALFORMED')
        values[key] = int(values[key])
    return values


def freeze(client, session):
    directory = shlex.quote(session_path(session))
    result = client.shell(f'set -eu; touch {directory}/stop; '
                          f'chown "$(stat -c %u {directory}):$(stat -c %g {directory})" {directory}/stop; '
                          f'chmod 600 {directory}/stop; '
                          f'restorecon -F {directory}/stop > {directory}/freeze-control.log 2>&1; '
                          f'sleep 1; echo GL_FILE_FREEZE_REQUESTED')
    if result.strip() != 'GL_FILE_FREEZE_REQUESTED':
        raise ValueError('GL_FILE_FREEZE_FAILED')
    # Read the native acknowledgement separately. Control-tool diagnostics are
    # preserved on device and cannot contaminate or weaken its strict grammar.
    return client.shell(f'cat {directory}/{IMAGE}.status')


def collect(client, session, output, first_pid, build_id, status_text):
    directory = session_path(session)
    q = shlex.quote
    status = parse_status(status_text)
    (output/'gl-file-native-status.txt').write_text(status_text)
    remote = directory + '/' + IMAGE + '.tsv'
    size_text = client.shell('stat -c %s ' + q(remote)).strip()
    if not size_text.isdigit():
        raise ValueError('GL_FILE_BODY_MISSING')
    if not 0 <= int(size_text) <= BUDGET:
        raise ValueError('GL_FILE_STORAGE_LIMIT')
    size = int(size_text)
    compressed = directory + '/retained.tsv.gz'
    compressed_size = client.shell('gzip -1 -c ' + q(remote) + ' > ' + q(compressed) + '; stat -c %s ' + q(compressed)).strip()
    if not compressed_size.isdigit() or not 0 < int(compressed_size) <= BUDGET + 1024**2:
        raise ValueError('GL_FILE_ARCHIVE_INVALID')
    with (output/'gl-file.tsv.gz').open('xb') as writer:
        for offset in range(0, int(compressed_size), 1024**2):
            writer.write(client.pull_chunk(compressed, offset, min(1024**2, int(compressed_size)-offset)))
    identity = hashlib.sha256()
    with gzip.open(output/'gl-file.tsv.gz', 'rb') as reader, (output/'gl-file.tsv').open('xb') as writer:
        while chunk := reader.read(1024**2):
            writer.write(chunk); identity.update(chunk)
            if writer.tell() > BUDGET:
                raise ValueError('GL_FILE_STORAGE_LIMIT')
    exact = client.shell('test "$(sha256sum '+q(remote)+' | cut -d " " -f 1)" = '+q(identity.hexdigest())+' && echo GL_FILE_BYTES_PASS').strip()
    reasons = []
    if (status['state'] != 'COMPLETE' or status['reason'] != 'NONE' or status['pid'] != first_pid
            or status['rows'] != status['attempted'] or status['rows'] <= 0
            or status['budget'] != BUDGET):
        reasons.append('GL_FILE_NOT_COMPLETE')
    if exact != 'GL_FILE_BYTES_PASS' or status['bytes'] != size or (output/'gl-file.tsv').stat().st_size != size:
        reasons.append('GL_FILE_ARTIFACT_BOUNDARY_MISMATCH')
    boundary = dict(decision='FAIL' if reasons else 'PASS', reason_codes=reasons,
                    build_id=build_id, native_status=status, raw_bytes=size,
                    raw_sha256=identity.hexdigest(), device_namespace=directory)
    (output/'gl-file-boundary.json').write_text(json.dumps(boundary, indent=2)+'\n')
    # Remove the request only when it still names this session. Retained bytes
    # and failure status remain untouched for recovery or source comparison.
    client.shell('test "$(cat '+q(ROOT+'/request')+')" = '+q(session)+' && rm '+q(ROOT+'/request'))
    return boundary
