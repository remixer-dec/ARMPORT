"""Explicit offline curl policy; never evidence of original curl equivalence."""

from armport.errors import InputError
from collections import deque

POLICY = 'defer_named_curl_v1'
PRIVATE_POLICY = 'defer_exclusive_private_curl_v1'


def is_curl_namespace(name: str) -> bool:
    return name.startswith(('Curl_', 'curl_', 'curlx_'))


def private_curl_helpers(packet_records):
    """Static exclusive-call ownership; no execution result or PC heuristic.

    Non-curl named/exported/address-taken/unproved entries are protected roots.
    Their descendants stay protected until an explicit curl API boundary.
    Remaining private components must be reachable from a named curl root.
    Worklists handle recursive SCCs in O(V+E), without repeated graph scans.
    Extraction entry-seed facts must be present: absent facts never prove
    privacy. This does not assert arbitrary indirect-target reconstruction.
    """
    proved = set()
    for library, records in sorted(packet_records.items()):
        by_name = {}
        for record in records:
            name = record.get('symbol')
            if not isinstance(name, str) or not name or name in by_name:
                raise InputError('SR_CURL_DEFER: ambiguous packet symbol ownership')
            by_name[name] = record
        edges = {name: {operand['label'] for instruction in record.get('instructions', ())
                       for operand in instruction.get('operands', ())
                       if operand.get('type') == 'target' and operand.get('label') in by_name}
                 for name, record in by_name.items()}
        parents = {name: set() for name in by_name}
        for name, targets in edges.items():
            for target in targets: parents[target].add(name)
        curl = {name for name in by_name if is_curl_namespace(name)}
        private = set()
        for name, record in by_name.items():
            facts = record.get('extraction_evidence', {})
            seeds = facts.get('decoder_contract', {}).get('code_evidence', {}).get('seed_sources')
            if (name.startswith('hidden_') and record.get('exported') is False and parents[name]
                and facts.get('coverage', {}).get('complete') is True
                and isinstance(seeds, list) and seeds
                and set(seeds) <= {'arm_exidx', 'direct_call'}):
                private.add(name)
        protected = set(by_name) - curl - private
        queue = deque(sorted(protected))
        while queue:
            for target in edges[queue.popleft()] - curl - protected:
                protected.add(target); queue.append(target)
        reached = set(curl)
        queue = deque(sorted(curl))
        while queue:
            for target in edges[queue.popleft()] - protected - reached:
                reached.add(target); queue.append(target)
        proved.update((library, by_name[name]['function_id']) for name in reached & private)
    return frozenset(proved)


def is_curl_owner(function_id: str) -> bool:
    # Names are extraction facts, not an inference from PCs or execution results.
    return function_id.rsplit(':', 1)[-1].startswith(('Curl_', 'curl_'))


def defer_curl_candidates(cohort, *, private_helpers=None):
    eligible, deferred = [], []
    for candidate in cohort:
        key = (candidate.library, candidate.function_id)
        name = candidate.function_id.rsplit(':', 1)[-1]
        excluded = (is_curl_owner(candidate.function_id) if private_helpers is None else
                    is_curl_namespace(name) or key in private_helpers)
        (deferred if excluded else eligible).append(candidate)
    if not eligible:
        raise InputError('SR_CURL_DEFER: no eligible non-curl functions')
    original = {(c.library, pc) for c in cohort for pc in c.exact_pc_values}
    remaining = {(c.library, pc) for c in eligible for pc in c.exact_pc_values}
    excluded = {(c.library, pc) for c in deferred for pc in c.exact_pc_values}
    policy = dict(
        name=POLICY if private_helpers is None else PRIVATE_POLICY,
        original_functions=len(cohort), eligible_functions=len(eligible),
        deferred_functions=len(deferred), original_exact_pcs=len(original),
        eligible_exact_pcs=len(remaining), deferred_exact_pcs=len(excluded),
        shared_exact_pcs=len(excluded & remaining), original_equivalence=False)
    if private_helpers is not None:
        policy['private_helpers'] = [dict(library=library, function_id=function_id)
                                     for library, function_id in sorted(private_helpers)]
        policy['deferred_private_functions'] = sum((c.library, c.function_id) in private_helpers for c in deferred)
    return tuple(eligible), tuple(deferred), policy


# Only public networking/lifecycle boundaries have placeholder return contracts.
# String/formatting/allocation utilities and unknown private APIs are not no-ops.
# 2 is CURLE_FAILED_INIT, 1 is CURLM_BAD_HANDLE in the pinned 7.23.1 ABI.
STUB_RETURNS = {
    **dict.fromkeys(('curl_easy_init', 'curl_easy_duphandle', 'curl_multi_init'), 0),
    **dict.fromkeys(('curl_global_cleanup', 'curl_easy_cleanup', 'curl_easy_reset'), None),
    **dict.fromkeys(('curl_global_init', 'curl_global_init_mem', 'curl_easy_setopt',
                    'curl_easy_getinfo', 'curl_easy_perform', 'curl_easy_pause',
                    'curl_easy_send', 'curl_easy_recv'), 2),
    **dict.fromkeys(('curl_multi_assign', 'curl_multi_timeout', 'curl_multi_setopt',
                    'curl_multi_cleanup', 'curl_multi_perform', 'curl_multi_add_handle',
                    'curl_multi_socket_all', 'curl_multi_socket_action', 'curl_multi_socket',
                    'curl_multi_remove_handle', 'curl_multi_fdset'), 1),
    'curl_multi_info_read': 0,
}


def stub_lines(symbol: str, api: str):
    if api not in STUB_RETURNS:
        raise InputError('SR_CURL_STUB: unsupported API signature')
    if len(symbol) != 13 or not symbol.startswith('sr_f_') or any(c not in '0123456789abcdef' for c in symbol[5:]):
        raise InputError('SR_CURL_STUB: invalid product entry symbol')
    result = STUB_RETURNS[api]
    lines = ['.global '+symbol, '.type '+symbol+', %function', symbol+':',
             'nop', 'stp x29, x30, [sp, #-32]!', 'mov x29, sp', 'str w10, [x29, #16]']
    if result is not None:
        lines.append('mov w0, #%d' % result)
    lines.extend(('ldp x29, x30, [sp], #32', 'ret', '.size '+symbol+', .-'+symbol))
    return tuple(lines)
