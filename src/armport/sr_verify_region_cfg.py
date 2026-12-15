"""Independent binding checks for retained cold and promoted local CFG edges.

This validates control destinations and the retained original transfer, not the
arithmetic rewrite. Changed regions remain held out for exact source replay.
"""
from collections import defaultdict
import re

from .sr_template_core import TemplateInstance
from .sr_templates_ctl import decode_instance
from .sr_decode import UnsupportedEncoding

_TOKEN = re.compile(r'(?<![A-Za-z0-9_.$])\.L[A-Za-z0-9_.$]+')
_STORE = re.compile(r'mov v(?:[0-9]|1[0-5])\.(?:s\[[0-3]\], v(?:1[6-9]|2[0-9]|3[01])\.s|d\[[01]\], v(?:1[6-9]|2[0-9]|3[01])\.d)\[0\]')
# Under scalar lanes (sr_vfp_layout) a D store into d4-d7 ends by moving the
# written packed lanes of v2/v3 into their homes in v8-v13.
_HOME_MOVE = re.compile(r'mov v(?:[89]|1[0-3])\.s\[0\], v[23]\.s\[[1-3]\]')
_INVERSE = dict(zip(('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le'),
                    ('ne','eq','cc','cs','pl','mi','vc','vs','ls','hi','lt','ge','le','gt')))
_COMMITS = (
    ('mov w11, #1','str w11, [x15, #12]'),
    ('ldr w11, [x15, #12]','and w11, w11, #1','str w11, [x15, #12]'),
    ('mrs x11, fpsr','ldr w12, [x15, #0]','movz w13, #0x009f',
     'movk w13, #0x0800, lsl #16','and w11, w11, w13','bic w12, w12, w13',
     'orr w12, w12, w11','str w12, [x15, #0]','str wzr, [x15, #12]'),
)
# Under the proved unobserved-status contract the cumulative fold is dead and
# only the marker clear remains. B2 admits that row flag only with the contract.
_UNOBSERVED_COMMITS = (('str wzr, [x15, #12]',),)
# A status-free read-only layout may load lanes and prepare addresses without
# publishing a private mode. Only setup operations with no memory effects are
# allowed before its first hot body.
_READONLY_SETUP_OPS = frozenset(
    'nop mov movz movn movk add sub uxtw lsr and orr eor cbnz tbnz'.split())


def _unrelax(lines, uses, cold_prefix):
    output, at = [], 0
    while at < len(lines):
        match = re.fullmatch(r'b\.([a-z]+) (\.Lsr_far_cold_skip_[0-9a-f_]+)',lines[at])
        if (match is not None and match[1] in _INVERSE and at+2 < len(lines)
                and lines[at+1].startswith('b '+cold_prefix)
                and lines[at+2] == match[2]+':' and uses[match[2]] == 2):
            output.append(f'b.{_INVERSE[match[1]]} {lines[at+1][2:]}')
            at += 3
        else:
            output.append(lines[at]); at += 1
    return tuple(output)


def regional_branch_bindings(function, records, source, expected, product_entries, *,
                             scalar_lanes=False):
    """Return only local branch PCs with complete, source-closed bindings."""
    if not expected:
        return frozenset()
    lines = tuple(code for text in source.splitlines() if (code := text.partition('//')[0].strip()))
    labels, uses = defaultdict(list), defaultdict(int)
    for index, line in enumerate(lines):
        if line.endswith(':'):
            labels[line[:-1]].append(index)
        for match in _TOKEN.finditer(line):
            uses[match[0]] += 1

    def between(start, end):
        if len(labels[start]) != 1 or len(labels[end]) != 1 or labels[start][0] >= labels[end][0]:
            return None
        return lines[labels[start][0]+1:labels[end][0]]

    rows = {int(row['rva']):row for row in records}
    pcs = {pc.rva:pc for pc in function.pcs}
    order = tuple(pcs)
    ordinals = {rva:index for index,rva in enumerate(order)}
    hard_entries = {entry[0] for entry in function.entries}
    hard_entries.update(getattr(function,'catch_pads',{}))
    hard_entries.update(t for ts in function.jump_tables.values() for t in ts)
    hard_entries.update(rva for rva,row in rows.items() if
        {f'sr_f_{row["guest_pc"]:08x}',f'sr_fc_{row["guest_pc"]:08x}'} & product_entries)
    image_base = (records[0]['guest_pc']-records[0]['rva']) & 0xffffffff
    incoming, controls = defaultdict(set), {}
    for pc in function.pcs:
        try:
            instruction = decode_instance(TemplateInstance(pc.isa,pc.encoding,pc.it_cond,{}),
                                          (image_base+pc.rva)&0xffffffff)
        except UnsupportedEncoding:
            controls[pc.rva] = None
            continue
        controls[pc.rva] = instruction
        if instruction.control is not None and instruction.control.target is not None:
            incoming[(instruction.control.target.address-image_base)&0xffffffff].add(pc.rva)
    groups = defaultdict(list)
    for row in records:
        region = row.get('engine_region',{})
        if region.get('control_flow') is True:
            groups[region.get('entry_rva'),region.get('last_rva')].append(row['rva'])
    valid = set()
    for (first,last), members in groups.items():
        if (type(first) is not int or type(last) is not int or first not in pcs or last not in pcs
                or members != list(order[ordinals[first]:ordinals[last]+1])
                or not members or members[0] != first or members[-1] != last):
            continue
        membership = set(members)
        if hard_entries & (membership-{first}):
            continue
        if any(incoming[rva]-membership for rva in members if rva != first):
            continue
        if any(pcs[a].rva+pcs[a].size != b for a,b in zip(members,members[1:])):
            continue
        member_rules = [rows[rva].get('engine_lowering', {}).get('rules', ()) for rva in members]
        loop = all('cached-loop-addresses' in rules for rules in member_rules)
        if loop:
            hot_prefix, cold_prefix, suffix = '.Lsr_address_fast_', '.Lsr_address_cold_', '_address_fast'
        elif all('source-ordered-low-lanes' in rules for rules in member_rules):
            hot_prefix, cold_prefix, suffix = '.Lsr_promoted_', '.Lsr_promoted_cold_', '_promoted'
        else:
            continue
        destinations, sound = {}, True
        for rva in members:
            instruction = controls[rva]
            if instruction is None:
                sound = False; break
            control = instruction.control
            if control is None:
                continue
            if (instruction.unpredictable is not None or control.kind != 'branch' or control.link
                    or control.target is None or control.pc_write != 'branch'):
                sound = False; break
            target = (control.target.address-image_base)&0xffffffff
            if target not in membership or control.target.isa != ('arm' if pcs[target].isa=='A32' else 'thumb'):
                sound = False; break
            if rva not in expected and target != rva+pcs[rva].size:
                sound = False; break
            destinations[rva] = target
        if not sound:
            continue
        for rva,target in destinations.items():
            bound = expected.get(rva,('nop',))
            if bound is None:
                sound = False; break
            region = rows[rva]['engine_region']
            outlined = region.get('outlined') is True
            cold = f'sr_region_cold_{rva:08x}'
            if region.get('cold_symbol',cold) != cold:
                sound = False; break
            if outlined:
                end = f'sr_region_cold_end_{rva:08x}'
                if region.get('cold_end_symbol',end) != end:
                    sound = False; break
            else:
                end = f'.Lge_{rva:08x}'
            cold_body = between(cold,end)
            hot = between(f'{hot_prefix}{rva:08x}', f'.Lge_{rva:08x}')
            if cold_body is None or hot is None or cold_body[:1] != (f'{cold_prefix}{rva:08x}:',):
                sound = False; break
            if not outlined:
                hot = hot[:hot.index(cold+':')] if cold+':' in hot else ()
            following = rva+pcs[rva].size
            route = (f'b {cold_prefix}{following:08x}',) if rva!=last else (
                (f'b .Lge_{rva:08x}',) if outlined else ())
            target_label = f'.Lg_{target:08x}'
            expected_cold = tuple(line.replace(target_label,f'{cold_prefix}{target:08x}') for line in bound)
            actual_cold = _unrelax(cold_body[1:], uses, cold_prefix)
            if actual_cold != (*expected_cold, *route):
                # Outlined fallthrough is equivalent only at the exact next
                # cold entry, with no intervening bytes or ambiguous labels.
                next_cold = f'sr_region_cold_{following:08x}'
                next_alias = f'{cold_prefix}{following:08x}'
                if (not outlined or rva == last or actual_cold != expected_cold
                        or rows[following]['engine_region'].get('outlined') is not True
                        or len(labels[next_cold]) != 1 or len(labels[next_alias]) != 1
                        or lines[labels[end][0]+1:labels[end][0]+3] != (next_cold+':', next_alias+':')):
                    sound = False; break
            private = {line[:-1]:line[:-1]+suffix for line in bound if line.endswith(':')}
            private[target_label] = f'{hot_prefix}{target:08x}'
            expected_hot = tuple(_TOKEN.sub(lambda m:private.get(m[0],m[0]),line) for line in bound)
            if loop and outlined and len(expected_hot) == 3:
                # Outlining can shorten the exact inverse-skip form once
                # the retained local destination is within B.cond reach.
                guard = re.fullmatch(r'b\.([a-z]+) (\.L\S+)', expected_hot[0])
                if (guard and guard[1] in _INVERSE and expected_hot[2] == guard[2]+':'
                        and expected_hot[1] == f'b {hot_prefix}{target:08x}'):
                    short = f'b.{_INVERSE[guard[1]]} {hot_prefix}{target:08x}'
                    if hot[:1] == (short,):
                        expected_hot = (short,)
            if hot[:len(expected_hot)] != expected_hot:
                sound = False; break
            tail = hot[len(expected_hot):]
            if rva != last:
                routing = () if outlined else (f'b {hot_prefix}{following:08x}',)
                if tail != routing:
                    sound = False; break
            else:
                if not outlined:
                    if tail[-1:] != (f'b .Lge_{rva:08x}',):
                        sound = False; break
                    tail = tail[:-1]
                if loop:
                    if tail:
                        sound = False; break
                    continue
                at = 0
                while at<len(tail) and (_STORE.fullmatch(tail[at]) or (
                        scalar_lanes and _HOME_MOVE.fullmatch(tail[at]))):
                    at += 1
                commits = _COMMITS + (_UNOBSERVED_COMMITS
                    if rows[rva].get('fp_status_liveness') == 'unobserved-status' else ())
                if tail[at:] not in commits:
                    setup = between(f'.Lg_{first:08x}', f'.Lsr_promoted_{first:08x}')
                    if tail or not setup or any(
                            not line.endswith(':') and not line.startswith('.globl sr_fc_')
                            and line.partition(' ')[0] not in _READONLY_SETUP_OPS
                            for line in setup):
                        sound = False; break
        if sound:
            valid.update(membership & expected.keys())
    return frozenset(valid)
