#!/usr/bin/env python3
"""Re-lower profile-selected source owners and inventory residual A64 patterns.

This is diagnostic construction, not executable qualification or a timing
benchmark. Control/unsupported PCs remain opaque boundaries. Image constants,
import binding and full-product entry discovery are deliberately not inferred.
The optional before directory contains the three earlier optimizer modules;
it must be a retained local source snapshot, never downloaded Python code.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import replace
import gzip
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch

from armport.progress_reporting import ProgressReporter
from armport.sr_engine_lowering import lower_regions
from armport.sr_function import product_registry
from armport.sr_guest_flags import flag_effects
from armport.sr_guest_optimizations import (drop_dead_flag_save, flag_rewrite_candidate,
                                            strip_fp_status)
from armport.sr_range_optimizer import count_instructions, optimize_template
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_ctl import decode_instance, control_template, bind_control
from armport import sr_engine_addresses, sr_engine_promote, sr_instruction_optimizer


def captured_profile(elf_path, profile_path, sample_directory, names):
    """Count sampled instructions in the actual APK separately from re-emission."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from elftools.elf.elffile import ELFFile
    disassembler = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    disassembler.skipdata = True
    with elf_path.open('rb') as stream:
        elf = ELFFile(stream)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                    if s['sh_flags'] & 4 and s['sh_size']]
        symbols = sorted({(s['st_value'], s['st_size'], s.name)
            for name in ('.symtab', '.dynsym') if elf.get_section_by_name(name)
            for s in elf.get_section_by_name(name).iter_symbols()
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']})
    def read(pc, size):
        for start, data in sections:
            if start <= pc < start+len(data):
                return data[pc-start:pc-start+size]
        return b''
    decoded, alignment = {}, set()
    for start, size, name in symbols:
        if name not in names:
            continue
        instructions = list(disassembler.disasm_lite(read(start, size), start))
        for i, (pc, _, mnemonic, operands) in enumerate(instructions):
            decoded[pc] = (mnemonic, operands, name)
            if (mnemonic == 'and' and re.fullmatch(r'x\d+, x12, #(?:0x[0-9a-f]+|\d+)', operands)
                    and i+1 < len(instructions) and instructions[i+1][2] == 'cbz'
                    and instructions[i+1][3].startswith(operands.split(',')[0]+',')):
                alignment.update((pc, instructions[i+1][0]))
    results = []
    address_line = re.compile(r'^\s*[\d.]+%\s+(\d+)\s+(.+?)\s+(\d+)\s+(\S+)\s+(0x[0-9a-f]+)\s*$')
    for run in json.loads(profile_path.read_text()):
        tids = {t['tid']: 'game' if t['role'].startswith('game') else 'render'
                for t in run['threads']}
        categories, full_categories = defaultdict(Counter), defaultdict(Counter)
        owners, total = defaultdict(Counter), Counter()
        for line in (sample_directory/(run['tag']+'.addresses.txt')).read_text().splitlines():
            match = address_line.fullmatch(line)
            if not match:
                continue
            number, _, tid, dso, pc = match.groups()
            if Path(dso).name != elf_path.name or int(tid) not in tids:
                continue
            number, pc, role = int(number), int(pc, 16), tids[int(tid)]
            total[role] += number
            owner = None
            if pc in decoded:
                mnemonic, operands, owner = decoded[pc]
            else:
                nearby = list(disassembler.disasm_lite(read(pc-4, 12), pc-4))
                current = next((item for item in nearby if item[0] == pc), None)
                if current is None:
                    full_categories[role]['undecoded'] += number
                    continue
                _, _, mnemonic, operands = current
                for first, second in zip(nearby, nearby[1:]):
                    if (first[2] == 'and' and re.fullmatch(r'x\d+, x12, #(?:0x[0-9a-f]+|\d+)', first[3])
                            and second[2] == 'cbz' and second[3].startswith(first[3].split(',')[0]+',')):
                        alignment.update((first[0], second[0]))
            code = mnemonic+' '+operands
            if pc in alignment:
                category = 'alignment-check-and-branch'
            elif mnemonic in ('mrs', 'msr') and 'nzcv' in operands:
                category = 'NZCV-access'
            elif mnemonic in ('mrs', 'msr') and 'fpsr' in operands:
                category = 'FPSR-access'
            elif mnemonic in ('add', 'sub') and ('x28' in operands or operands.startswith('w8,') and '#' in operands):
                category = 'guest-address-formation'
            elif mnemonic in ('mov', 'ins', 'umov', 'dup', 'fmov') and (
                    re.search(r'\.[sdbh]\[', operands) or mnemonic != 'mov'):
                category = 'lane-or-FP-transfer'
            elif re.fullmatch(PATTERNS['branch'], code):
                category = ('call' if mnemonic in ('bl', 'blr') else 'indirect-branch'
                            if mnemonic in ('br', 'ret') else 'direct-branch')
            else:
                category = 'other'
            full_categories[role][category] += number
            if owner is not None:
                categories[role][category] += number
                owners[owner][category] += number
        results.append(dict(scenario=run['tag'], library_samples=dict(total),
            library_category_samples={k: dict(v) for k, v in full_categories.items()},
            selected_owner_samples={k: dict(v) for k, v in categories.items()},
            owners={k: dict(v) for k, v in owners.items()}))
    return results

from armport import sr_engine_values, sr_engine_outline

MODULES = (sr_instruction_optimizer, sr_engine_addresses, sr_engine_promote,
           sr_engine_values, sr_engine_outline)
PATTERNS = {
    'guest_address': r'(?:add|sub) w8, .*|add x\d+, x28, .*',
    'alignment_mask': r'and [wx]\d+, [wx]\d+, #(?:3|7|15|31|0x3|0x7|0xf|0x1f)',
    'lane_extract': r'mov [sd]\d+, v\d+\.[sd]\[\d+\]',
    'lane_insert': r'mov v\d+\.[sd]\[\d+\], v\d+\.[sd]\[0\]',
    'fpsr_access': r'(?:mrs|msr) .*fpsr.*',
    'nzcv_access': r'(?:mrs|msr) .*nzcv.*',
    'context_access': r'(?:ld\w*|st\w*) .*\[x15(?:,.*?)?\]',
    'constant': r'(?:movz|movn|movk) .*|(?:mov|orr) .*#.*',
    'branch': r'(?:b|b\.\w+|cbz|cbnz|tbz|tbnz|br|blr|bl|ret)(?: .*|)',
    'scalar_fp_copy': r'fmov [sd]\d+, [sd]\d+',
    'placeholder_nop': r'nop',
}


def select_owners(profile, game_top, render_top):
    names, mass = {}, defaultdict(Counter)
    for run in json.loads(profile.read_text()):
        for thread in run['threads']:
            role = 'game' if thread['role'].startswith('game') else 'render'
            for library in thread['libraries']:
                if library['library'] != 'libMBExpMobile.so':
                    continue
                for row in library['functions'][:game_top if role == 'game' else render_top]:
                    if re.fullmatch(r'sr_f_[0-9a-f]+', row['symbol']):
                        names[row['symbol']] = row['name']
                        mass[row['symbol']][run['tag']] += row['samples']
    return names, mass


def read_rows(path, names):
    owners = defaultdict(list)
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            if row.get('symbol') in names:
                owners[row['symbol']].append(row)
    return owners


def before_sources(path):
    namespaces = {}
    if path is not None:
        for module in MODULES:
            name = module.__name__.rsplit('.', 1)[1]
            if not (path/(name+'.py')).is_file():
                continue
            namespace = {'__package__': 'armport', '__name__': module.__name__}
            exec(compile((path/(name+'.py')).read_text(), str(path/(name+'.py')), 'exec'), namespace)
            namespaces[name] = namespace
        # The snapshot's eager import must bind its own optimizer too.
        namespaces['sr_engine_promote']['optimize_instruction'] = (
            namespaces['sr_instruction_optimizer']['optimize_instruction'])
    return namespaces


def local_flag_liveness(prepared):
    """Owner-local NZCV liveness with the current flag effects.

    Edges leaving the owner (calls, returns, indirect or unknown control)
    keep the map's interprocedural live-out, or every flag when absent. The
    result is intersected with the map value, so it never claims more dead
    flags than both analyses. Diagnostic only; production uses sr_guest_flags.
    """
    index = {pc.rva: i for i, (_, pc, _, _, _) in enumerate(prepared)}
    delta = {pc.rva: row['guest_pc']-pc.rva for row, pc, _, _, _ in prepared}
    boundary, successors, effects = [], [], []
    for i, (row, pc, _, _, instruction) in enumerate(prepared):
        known = row.get('nzcv_live')
        old_out = 15 if known is None else known & 15
        following = index.get(pc.rva+pc.size)
        if instruction is None:
            effects.append((15, 0)); successors.append(()); boundary.append(15)
            continue
        effects.append(flag_effects(instruction))
        control = instruction.control
        if control is None:
            successors.append((following,) if following is not None else ())
            boundary.append(0 if following is not None else old_out)
            continue
        target = control.target
        local = (None if target is None or control.link or instruction.mnemonic not in {'b', 'cbz', 'cbnz'}
                 else index.get((target.address-delta[pc.rva]) & 0xffffffff))
        if local is None:
            successors.append(()); boundary.append(old_out)
            continue
        falls = instruction.conditional or instruction.mnemonic in {'cbz', 'cbnz'}
        successors.append((local, following) if falls and following is not None else (local,))
        boundary.append(old_out if falls and following is None else 0)
    live_in = [0]*len(prepared)
    live_out = [0]*len(prepared)
    changed = True
    while changed:
        changed = False
        for i in reversed(range(len(prepared))):
            out = boundary[i]
            for j in successors[i]:
                out |= live_in[j]
            reads, writes = effects[i]
            incoming = reads | (out & ~writes)
            if (out, incoming) != (live_out[i], live_in[i]):
                live_out[i], live_in[i], changed = out, incoming, True
    result = {}
    for i, (row, pc, _, _, _) in enumerate(prepared):
        known = row.get('nzcv_live')
        old_in, old_out = (15, 15) if known is None else (known >> 4, known & 15)
        result[pc.rva] = (live_in[i] & old_in, live_out[i] & old_out)
    return result


def construct(pcs, bodies, results, decoded, entries, unobserved, prior=None):
    with ExitStack() as stack:
        if prior:
            from armport import sr_engine_available
            from armport import sr_engine_lowering
            # A historical plan must retain historical selection. Its eager
            # imports do not understand today's private fallback arguments.
            stack.enter_context(patch.object(sr_engine_lowering, '_select_region_layout',
                lambda plan, reference, strict: plan))
            stack.enter_context(patch.object(sr_engine_available, 'shrink_guarded_values',
                lambda pcs, plan, *args: plan))
            current = sr_instruction_optimizer.optimize_instruction
            # Regional modules also import the optimizer by value. Comparing
            # only its defining module would leave a mixed before/after plan.
            for module in tuple(sys.modules.values()):
                if (getattr(module, '__name__', '').startswith('armport.')
                        and getattr(module, 'optimize_instruction', None) is current):
                    stack.enter_context(patch.object(module, 'optimize_instruction',
                        prior['sr_instruction_optimizer']['optimize_instruction']))
            for module, name in ((sr_instruction_optimizer, 'optimize_instruction'),
                                 (sr_engine_addresses, 'cache_region_addresses'),
                                 (sr_engine_promote, 'lower_promoted'),
                                 (sr_engine_values, 'hoist_region_constants'),
                                 (sr_engine_outline, 'outline_cold_fragments')):
                snapshot = prior.get(module.__name__.rsplit('.', 1)[1])
                if snapshot is not None:
                    function = snapshot[name]
                    if name == 'lower_promoted':
                        # Historical snapshots predate private plan-selection
                        # arguments. Keep their own defaults and algorithm.
                        import inspect
                        parameters = inspect.signature(function).parameters
                        omitted = {'compare_members', 'local_cost'} - parameters.keys()
                        original = function
                        function = lambda *a, _f=original, _omit=omitted, **kw: _f(
                            *a, **{k: v for k, v in kw.items() if k not in _omit})
                    stack.enter_context(patch.object(module, name, function))
        # Only exact owner-local direct branches are diagnostic bindings.
        # Other transfers remain opaque; call targets stay allocation entries.
        local, hard = set(), set()
        by_rva = {pc.rva: pc for pc in pcs}
        for pc in pcs:
            instruction = decoded.get(pc.rva)
            control = instruction.control if instruction is not None else None
            if control is not None and control.target is not None:
                target = (control.target.address-(instruction.address-pc.rva)) & 0xffffffff
                (local if control.kind == 'branch' and not control.link
                 and target in by_rva and pc.rva in results else hard).add(target)
        plan = lower_regions(pcs, bodies, results, decoded=decoded, entries=entries,
            version='region-v2', fp_status_liveness=False,
            allocation_entries=(set(entries)-local) | hard,
            fp_status_unobserved=unobserved and (not prior or 'sr_engine_values' in prior), outline_cold=True)
    # Earlier production removed status only here. The current wrapper also
    # removes it before layout/peepholes, under the same product contract.
    if unobserved:
        plan = replace(plan, bodies=tuple(strip_fp_status(b)[0] for b in plan.bodies),
            cold_bodies={i: strip_fp_status(b)[0] for i, b in plan.cold_bodies.items()})
    return plan


def inventory(plan, pcs):
    counts, grams, examples = Counter(), Counter(), {}
    for index, body in enumerate(plan.bodies):
        segment = []
        for text in body:
            code = text.partition('//')[0].strip()
            if not code or code.endswith(':') or code.startswith('.'):
                segment.clear()
                continue
            for name, pattern in PATTERNS.items():
                if re.fullmatch(pattern, code):
                    counts[name] += 1
            normalized = re.sub(r'\.L[A-Za-z0-9_.$]+', '<label>', code)
            segment.append(normalized)
            for size in (2, 3):
                if len(segment) >= size:
                    gram = tuple(segment[-size:])
                    grams[gram] += 1
                    examples.setdefault(gram, pcs[index].rva)
            if code.partition(' ')[0] in {'b', 'bl', 'blr', 'br', 'ret'}:
                segment.clear()
    return counts, grams, examples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--map', type=Path, required=True)
    parser.add_argument('--profile', type=Path)
    parser.add_argument('--owners', help='Comma-separated sr_f_ symbols; replaces profile selection')
    parser.add_argument('--overlay', type=Path, help='Optional retained PC-level liveness records')
    parser.add_argument('--before', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--game-top', type=int, default=12)
    parser.add_argument('--render-top', type=int, default=3)
    parser.add_argument('--fp-status-unobserved', action='store_true',
                        help='Assume the captured product proof; does not create a fresh proof')
    parser.add_argument('--flag-liveness', action='store_true',
                        help='Recompute owner-local NZCV liveness and apply product T3 rewrites')
    parser.add_argument('--elf', type=Path, help='Exact captured APK library for sample categories')
    parser.add_argument('--samples', type=Path, help='Directory of captured .addresses.txt files')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if args.owners:
        names = {symbol: symbol for symbol in args.owners.split(',') if symbol}
        mass = defaultdict(Counter)
    elif args.profile:
        names, mass = select_owners(args.profile, args.game_top, args.render_top)
    else:
        parser.error('--profile or --owners is required')
    owners = read_rows(args.map, names)
    overlay = read_rows(args.overlay, names) if args.overlay else {}
    overrides = {(row['symbol'], row['rva']): row
                 for rows in overlay.values() for row in rows}
    prior = before_sources(args.before)
    registry = product_registry()
    reporter = ProgressReporter(script_name='sr-hot-pattern-audit')
    reports, all_grams, gram_examples = [], Counter(), {}
    for ordinal, (symbol, rows) in enumerate(sorted(owners.items())):
        reporter.report(stage='audit', phase=names[symbol],
                        items_completed=ordinal, items_total=len(owners))
        pcs, bodies, results, decoded, entries = [], [], {}, {}, set()
        boundaries, mnemonics = Counter(), Counter()
        prepared = []
        for row in sorted(rows, key=lambda r: r['rva']):
            row = {**row, **overrides.get((symbol, row['rva']), {})}
            pc = SimpleNamespace(rva=row['rva'], isa=row['isa'], size=row['size'],
                encoding=bytes.fromhex(row['encoding']), it_cond=row.get('it_cond'))
            instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond,
                                        {'base_mnemonic': row['instruction']})
            context = TemplateContext.create(pc.rva, guest_pc=row['guest_pc'])
            try:
                instruction = decode_instance(instance, context.guest_pc)
            except Exception:
                instruction = None
            prepared.append((row, pc, instance, context, instruction))
        live = local_flag_liveness(prepared) if args.flag_liveness else {}
        owner_pcs = {pc.rva: pc for _, pc, _, _, _ in prepared}
        for row, pc, instance, context, instruction in prepared:
            pcs.append(pc)
            if not args.flag_liveness and row.get('nzcv_live') is not None:
                context = replace(context, guest_nzcv_live=row['nzcv_live'] & 15)
            if instruction is not None:
                mnemonics[instruction.mnemonic] += 1
                if instruction.control is not None and instruction.control.target is not None:
                    target = instruction.control.target
                    entries.add((target.address-(row['guest_pc']-pc.rva)) & 0xffffffff)
            local_control = (instruction is not None and instruction.control is not None
                and instruction.control.kind == 'branch' and not instruction.control.link
                and instruction.control.target is not None
                and ((instruction.control.target.address-(instruction.address-pc.rva)) & 0xffffffff) in owner_pcs
                and instruction.control.target.isa == ('arm' if pc.isa == 'A32' else 'thumb'))
            reason = ('decode' if instruction is None else 'control' if instruction.control is not None and not local_control
                      else 'unowned' if row['ownership'] != 'owned_packet' else None)
            if reason:
                bodies.append(('nop // opaque diagnostic boundary',))
                boundaries[reason] += 1
                continue
            if local_control:
                template = control_template(instance, context)
                target = (instruction.control.target.address-(instruction.address-pc.rva)) & 0xffffffff
                result = bind_control(template, (f'b .Lg_{target:08x}',), skip_label=f'.Lskip_{pc.rva:08x}')
            else:
                result = registry.emit(instance, context)
            live_in, live_out = live.get(pc.rva, (15, 15))
            if live_out != 15 and flag_rewrite_candidate(instruction):
                # Product T3: re-emit only flag-merging forms with liveness.
                flagged = registry.emit(instance, replace(context, guest_nzcv_live=live_out))
                if flagged.lines != result.lines:
                    result = flagged
            result = optimize_template(result, instance, context, version='v2').result
            if result.trap_code is not None:
                boundaries['template-trap'] += 1
                bodies.append(('nop // opaque diagnostic boundary',))
                continue
            if (args.flag_liveness and not instruction.conditional and live_in == 0
                    and live_out == 0 and flag_effects(instruction) == (0, 0)):
                lines, changed = drop_dead_flag_save(result.lines)
                if changed:
                    result = replace(result, lines=lines)
            bodies.append(result.lines)
            results[pc.rva], decoded[pc.rva] = result, instruction
        new = construct(pcs, bodies, results, decoded, entries, args.fp_status_unobserved)
        old = construct(pcs, bodies, results, decoded, entries, args.fp_status_unobserved, prior) if prior else None
        after, grams, examples = inventory(new, pcs)
        all_grams.update(grams)
        for gram, rva in examples.items():
            gram_examples.setdefault(gram, (symbol, rva))
        cost = lambda plan: sum(count_instructions(b) for b in plan.bodies)-sum(boundaries.values())
        cold_cost = lambda plan: sum(count_instructions(b) for b in plan.cold_bodies.values())
        row = dict(symbol=symbol, name=names[symbol], samples=dict(mass[symbol]),
            source_pcs=len(pcs), analyzed_pcs=len(results), opaque_boundaries=dict(boundaries),
            after_instructions=cost(new), after_cold_instructions=cold_cost(new),
            after_total_instructions=cost(new)+cold_cost(new), residual=dict(after), counts=new.counts,
            source_mnemonics=dict(mnemonics.most_common(12)))
        if old:
            before, _, _ = inventory(old, pcs)
            row.update(before_instructions=cost(old), removed_instructions=cost(old)-cost(new),
                       before_cold_instructions=cold_cost(old),
                       before_total_instructions=cost(old)+cold_cost(old),
                       total_removed_instructions=cost(old)+cold_cost(old)-cost(new)-cold_cost(new),
                       before_patterns=dict(before), before_counts=old.counts)
        reports.append(row)
        (args.output/(symbol+'.s.txt')).write_text('\n'.join(
            f'// source RVA 0x{pc.rva:x}\n'+'\n'.join(body)
            for pc, body in zip(pcs, new.bodies))+'\n')
        print(f"{names[symbol]}: {len(results)}/{len(pcs)} PCs; "
              f"fast instructions {row.get('before_instructions', '-')} -> {cost(new)}", flush=True)
    # Aggregate diagnostics contain no source identities, hashes or digests.
    repeated = [dict(count=count, instructions=list(gram),
        example_symbol=gram_examples[gram][0], example_rva=gram_examples[gram][1])
        for gram, count in all_grams.most_common(100) if count > 1]
    (args.output/'audit.json').write_text(json.dumps(dict(owners=reports, repeated=repeated,
        limitations=['Diagnostic re-emission; not product qualification or measured execution counts',
            'Only exact owner-local direct branches are bound; other control/unsupported PCs are opaque',
            'Source image folding, call binding, full entry discovery and new proof are not reproduced',
            'Static occurrences are not dynamically weighted; owner self samples only rank interest']), indent=2)+'\n')
    if args.elf and args.samples and args.profile:
        (args.output/'captured-samples.json').write_text(json.dumps(
            captured_profile(args.elf, args.profile, args.samples, names), indent=2)+'\n')
    reporter.report(stage='audit', phase='complete', progress=100)


if __name__ == '__main__':
    main()
