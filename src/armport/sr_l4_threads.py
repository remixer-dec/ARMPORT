"""Predeclared L4 thread roles, with complete census and semaphore provenance.

This admission never compares candidate results to choose a permutation. Every
role is declared from independent source captures before the candidate runs.
Ambiguous handshakes and extra threads fail before the strict comparator.
"""
from collections import defaultdict
from pathlib import Path

from .io import read_json, sha256_file, stable_digest
from .sr_replay import read_trace
from .sr_trace import TraceError, load_trace_plan


def _word(row, argument):
    words = row['arguments'][argument]['words']
    if len(words) != 1:
        raise TraceError('L4_THREADS: non-scalar role argument')
    return words[0]


def thread_roles(rows):
    """Identify observable lifecycle/API roles and creator/child handshakes.

    Import sequences are indexed per thread. A zero-initialized private
    semaphore, one successful create and one successful child post followed
    by the creator's successful wait bind the child to that creation. Stack
    size is the creation contract's distinguishing input, never a guessed ID.
    """
    by_thread = defaultdict(list)
    for row in rows:
        by_thread[row['thread']].append(row)
    for records in by_thread.values():
        records.sort(key=lambda r: r['sequence'])
    roles, evidence = {}, {}

    def add(role, candidates, proof):
        if len(candidates) != 1 or candidates[0] in roles.values() or role in roles:
            raise TraceError('L4_THREADS: missing or ambiguous role '+role)
        roles[role] = candidates[0]
        evidence[role] = proof

    add('activity', [t for t, rs in by_thread.items()
                    if rs[0]['name'] == 'onCreate.enter'
                    and sum(r['name'] == 'onCreate.enter' for r in rs) == 1
                    and sum(r['name'] == 'onCreate.exit' for r in rs) == 1], 'actual lifecycle boundaries')
    for role, marker in [('configuration', 'AConfiguration_new'), ('graphics', 'eglGetDisplay')]:
        add(role, [t for t, rs in by_thread.items() if sum(r['name'] == marker for r in rs) == 1], marker)
    add('clock_worker', [t for t, rs in by_thread.items()
                       if [r['name'] for r in rs[:2]] == ['gettimeofday', 'pthread_cond_timedwait']],
        'clock worker entry contract')
    add('controller', [t for t, rs in by_thread.items()
                      if all(r['kind'] == 'event' and r['name'] == 'capture.mark' for r in rs)],
        'structural controller events only')

    parent = roles['configuration']
    creator = by_thread[parent]
    waits = [r for r in creator if r['name'] == 'sem_wait']
    if not waits:
        raise TraceError('L4_THREADS: creator semaphore evidence missing')
    used_semaphores = set()
    for wait in waits:
        semaphore = _word(wait, 0)
        initializers = [r for r in rows if r['name'] == 'sem_init' and _word(r, 0) == semaphore]
        posts = [r for r in rows if r['name'] == 'sem_post' and _word(r, 0) == semaphore]
        matching_waits = [r for r in rows if r['name'] == 'sem_wait' and _word(r, 0) == semaphore]
        if (not semaphore or semaphore in used_semaphores or len(initializers) != 1
                or len(posts) != 1 or len(matching_waits) != 1):
            raise TraceError('L4_THREADS: non-exclusive semaphore handshake')
        init, post = initializers[0], posts[0]
        if (init['thread'] != parent or init['sequence'] >= wait['sequence']
                or _word(init, 1) != 0 or _word(init, 2) != 0
                or any(r['result'][0] != 0 for r in (init, post, wait))
                or post['thread'] == parent or by_thread[post['thread']][0] is not post):
            raise TraceError('L4_THREADS: invalid semaphore creation/child entry')
        interval = [r for r in creator if init['sequence'] < r['sequence'] < wait['sequence']]
        creates = [r for r in interval if r['name'] == 'pthread_create']
        if len(creates) != 1 or creates[0]['result'][0] or not _word(creates[0], 2):
            raise TraceError('L4_THREADS: creation handshake ambiguous')
        create = creates[0]
        attributes = _word(create, 1)
        sizes = [r for r in interval if r['name'] == 'pthread_attr_setstacksize'
                 and _word(r, 0) == attributes and r['sequence'] < create['sequence']]
        if len(sizes) != 1 or sizes[0]['result'][0] or not _word(sizes[0], 1):
            raise TraceError('L4_THREADS: stack-size creation contract missing')
        size = _word(sizes[0], 1)
        role = 'semaphore_child_stack_'+str(size)
        add(role, [post['thread']], dict(parent_thread=parent, initialize_sequence=init['sequence'],
            create_sequence=create['sequence'], wait_sequence=wait['sequence'], post_sequence=post['sequence'],
            stack_bytes=size, provenance='private zero semaphore; unique create/post/wait'))
        used_semaphores.add(semaphore)
    if set(roles.values()) != set(by_thread):
        raise TraceError('L4_THREADS: incomplete thread census; no threads may be dropped')
    return roles, evidence


def freeze_thread_plan(plan_path: Path, references):
    plan = load_trace_plan(plan_path)
    if len(references) < 2 or len(set(references)) != len(references):
        raise TraceError('L4_THREADS: independent paired sources required')
    sources, required = [], None
    for path in references:
        roles, evidence = thread_roles(read_trace(path, plan))
        if required is not None and sorted(roles) != required:
            raise TraceError('L4_THREADS: source role contracts differ')
        required = sorted(roles)
        sources.append(dict(trace=str(path.resolve()), trace_sha256=sha256_file(path),
                            roles=roles, evidence=evidence))
    body = dict(schema='armport_l4_thread_plan_v1', policy='complete predeclared roles; exclusive semaphore provenance',
                required_roles=required, sources=sources)
    return dict(body, artifact_identity=stable_digest(body))


def admit_thread_map(plan_path: Path, frozen_path: Path, reference: Path, candidate: Path):
    frozen = read_json(frozen_path)
    body = {k: v for k, v in frozen.items() if k != 'artifact_identity'}
    if frozen.get('artifact_identity') != stable_digest(body):
        raise TraceError('L4_THREADS: frozen plan identity differs')
    rebuilt = freeze_thread_plan(plan_path, [Path(s['trace']) for s in frozen['sources']])
    if rebuilt != frozen:
        raise TraceError('L4_THREADS: source evidence or role contract changed')
    source = next((s for s in frozen['sources'] if s['trace'] == str(reference.resolve())), None)
    if source is None:
        raise TraceError('L4_THREADS: reference outside frozen source contract')
    target, evidence = thread_roles(read_trace(candidate, load_trace_plan(plan_path)))
    if sorted(target) != frozen['required_roles']:
        raise TraceError('L4_THREADS: candidate role contract differs')
    mapping = {source['roles'][role]: target[role] for role in frozen['required_roles']}
    if len(set(mapping.values())) != len(mapping):
        raise TraceError('L4_THREADS: non-bijective role correspondence')
    return mapping, dict(decision='PASS', thread_count=len(mapping), roles=target,
                         evidence=evidence, policy=frozen['policy'])
