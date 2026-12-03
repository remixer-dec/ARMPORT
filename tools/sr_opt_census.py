#!/usr/bin/env python3
"""Static census of optimization patterns in arm64 SR output.

Input is a linked SR library or an emission directory (`functions/*.o`).
Streams `objdump -d` one function at a time. Counts are static occurrences,
not executed counts. Windows reset at every branch target and after every
control transfer, so cross-label patterns are never counted. Object input
counts the same patterns; only linker-resolved call targets differ.

The ARM32 source image supplies the `.got` and RELRO ranges used to classify
image-address constants (docs/SR_OPTIMIZATION_PRODUCTION_PROPOSAL.md §1).
"""
import argparse
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from elftools.elf.elffile import ELFFile

GOT_LO = GOT_HI = IMAGE_LO = IMAGE_HI = 0

INS = re.compile(r'^\s*([0-9a-f]+):\t(\S+)(?:\t(.*))?$')
FUN = re.compile(r'^([0-9a-f]+) <(.+)>:$')
TARGET = re.compile(r'^([0-9a-f]+)(?: <([^>]+)>)?$')
REG = re.compile(r'\b([wx])(\d{1,2}|zr)\b')
INV = dict(zip('eq ne cs cc hs lo mi pl vs vc hi ls ge lt gt le'.split(),
               'ne eq cc cs lo hs pl mi vc vs ls hi lt ge le gt'.split()))
CONTROL = {'b', 'bl', 'blr', 'br', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz', 'brk'}
LOADSTORE = re.compile(r'^(ld|st|prfm)')
MAC64 = {'madd', 'msub', 'smaddl', 'smsubl', 'umaddl', 'umsubl'}

SUFFIX = ''


class SplitCounter(Counter):
    """Pattern keys (p*) are tallied separately for outlined cold bodies."""

    @staticmethod
    def _key(key):
        return key + SUFFIX if key[:1] == 'p' and '@' not in key else key

    def __getitem__(self, key):
        return super().__getitem__(self._key(key))

    def __setitem__(self, key, value):
        super().__setitem__(self._key(key), value)


c = SplitCounter()
saved = SplitCounter()
retpc_pages = Counter()
dispatch = Counter()


def imm(text):
    m = re.search(r'#(-?0x[0-9a-f]+|-?\d+)', text or '')
    return int(m[1], 0) if m else None


def regs(text):
    return {int(n) for k, n in REG.findall(text or '') if n != 'zr'}


def addsub_imm(v):
    return 0 <= v <= 0xfff or (v & 0xfff == 0 and v >> 12 <= 0xfff)


def is_control(op):
    return op in CONTROL or op.startswith('b.')


def analyse(name, body):
    if not body:
        return
    addrs = {a for a, _, _ in body}
    targets = set()
    for a, op, ops in body:
        if is_control(op) or op == 'adr':
            m = TARGET.match((ops or '').split(', ')[-1])
            if m and int(m[1], 16) in addrs:
                targets.add(int(m[1], 16))
    n = len(body)
    c['instructions'] += n
    sr = name.startswith('sr_f_')
    cold = name.startswith('sr_region_cold_')
    c['functions_sr' if sr else 'cold_bodies' if cold else 'functions_other'] += 1
    c['instructions_cold' if cold else 'instructions_hot_or_other'] += n
    global SUFFIX
    SUFFIX = '@cold' if cold else ''
    # const tracker: reg -> (value, start index, length) for MOV/MOVK chains
    for i, (a, op, ops) in enumerate(body):
        nxt = body[i + 1] if i + 1 < n else (None, '', '')
        nxt2 = body[i + 2] if i + 2 < n else (None, '', '')
        ops = ops or ''
        c['op:' + op] += 1
        # P9 branch to the next instruction
        if op == 'b':
            m = TARGET.match(ops)
            if m and nxt[0] is not None and int(m[1], 16) == nxt[0]:
                c['p9_branch_to_next'] += 1
                saved['p9_branch_to_next'] += 1
                if i == 4 and sr:
                    c['p9_wrapper_branch_to_next'] += 1
        # P4 branch over branch: cbz/cbnz/tbz/tbnz/b.cc to a+8 with next = b
        if (op in {'cbz', 'cbnz', 'tbz', 'tbnz'} or op.startswith('b.')) and nxt[1] == 'b':
            m = TARGET.match(ops.split(', ')[-1])
            if m and int(m[1], 16) == a + 8:
                c['p4_branch_over_branch'] += 1
                saved['p4_branch_over_branch'] += 1
        # P4 region global guard
        if op == 'adrp' and nxt[1] == 'ldr' and nxt2[1] == 'ldr' and i + 3 < n:
            d = ops.split(',')[0]
            if nxt[2].startswith(f'x{d[1:]}, [x{d[1:]}') and body[i + 3][1] in {'cbz', 'cbnz'} \
                    and nxt2[2].startswith(f'w{d[1:]}, [x{d[1:]}]'):
                c['p4_global_guard'] += 1
        # P4 wrap guard: add x11, x11, #k ; lsr x11, x11, #32 ; cb(n)z
        if op == 'add' and re.match(r'x(\d+), x\1, #', ops) and nxt[1] == 'lsr' and re.search(r'#(?:0x20|32)$', nxt[2] or '') \
                and nxt2[1] in {'cbz', 'cbnz'}:
            c['p4_wrap_guard'] += 1
        # P4 alignment checks
        if op == 'and' and nxt[1] in {'cbz', 'cbnz'}:
            v = imm(ops)
            if v in {1, 3, 7, 15}:
                if nxt2[1] == 'brk':
                    c['p4_align_check_trap'] += 1
                elif nxt2[1] == 'b':
                    c['p4_align_check_region'] += 1
                else:
                    c['p4_align_check_other'] += 1
        if op == 'brk':
            c['brk:' + ops] += 1
        # P1 dead constant redefinition (straight line, no labels/control between)
        if op in {'mov', 'movz', 'movn'} and ops.startswith(('w', 'x')) and '#' in ops and ',' in ops:
            dest = ops.split(',')[0]
            if dest[1:].isdigit():
                r = int(dest[1:])
                j = i + 1
                while j < n and body[j][1] == 'movk' and body[j][2].startswith(dest + ','):
                    j += 1
                length = j - i
                k = j
                dead = False
                while k < n and k - j < 24:
                    ka, kop, kops = body[k]
                    if ka in targets or is_control(kop):
                        break
                    kops = kops or ''
                    first = kops.split(',')[0]
                    rs = regs(kops)
                    if r in rs:
                        writes_only = (first[1:].isdigit() and int(first[1:]) == r and first[0] in 'wx'
                                       and kop not in {'movk', 'bfi', 'bfxil', 'str', 'strb', 'strh', 'stp',
                                                       'stur', 'cmp', 'cmn', 'tst', 'ccmp', 'ccmn', 'msr',
                                                       'fmov'} and not kop.startswith('st')
                                       and r not in regs(','.join(kops.split(',')[1:])))
                        dead = writes_only
                        break
                    k += 1
                if dead:
                    c['p1_dead_constant'] += 1
                    saved['p1_dead_constant'] += length
                    if r == 10:
                        c['p1_dead_constant_lr'] += 1
                    elif r in {4, 5, 6, 7, 8, 11, 12, 13, 14, 16, 17}:
                        c['p1_dead_constant_scratch'] += 1
                    else:
                        c['p1_dead_constant_guest'] += 1
                # constant value analysis
                v = imm(ops)
                if length == 2 and body[i + 1][1] == 'movk' and v is not None:
                    hi = imm(body[i + 1][2])
                    value = ((v & 0xffff) | (hi << 16)) & 0xffffffff
                    if GOT_LO <= value < GOT_HI:
                        c['p20_got_address_constant'] += 1
                        if value == GOT_LO:
                            c['p20_got_base_constant'] += 1
                    elif IMAGE_LO <= value < IMAGE_HI:
                        c['p20_image_address_constant'] += 1
                    if r == 10:
                        # return-PC tagging before a call
                        for k2 in range(j, min(j + 3, n)):
                            if body[k2][1] in {'bl', 'blr'}:
                                c['p14_return_pc_materializations'] += 1
                                retpc_pages[(name, value >> 12)] += 1
                                break
        # P5 constant then register add/sub that could take an immediate
        if op in {'mov', 'movz'} and ops.startswith('w') and nxt[1] in {'add', 'sub'}:
            dest = ops.split(',')[0]
            v = imm(ops)
            parts = [p.strip() for p in (nxt[2] or '').split(',')]
            if v is not None and 0 <= v and len(parts) == 3 and parts[2] == dest and parts[1] != dest \
                    and addsub_imm(v):
                c['p5_const_then_addsub'] += 1
        # P2 split 128-bit load / store
        if op == 'ld1' and re.match(r'\{v(\d+)\.d\}\[0\], \[(x\d+)\]', ops) and nxt[1] == 'ldr' \
                and nxt2[1] == 'mov':
            m = re.match(r'\{v(\d+)\.d\}\[0\], \[(x\d+)\]', ops)
            if re.match(rf'd(\d+), \[{m[2]}, #(?:0x)?8\]', nxt[2] or '') and nxt2[2].startswith(f'v{m[1]}.d[1]'):
                c['p2_split_q_load'] += 1
                saved['p2_split_q_load'] += 2
        if op == 'str' and re.match(r'd(\d+), \[(x\d+)\]$', ops) and nxt[1] == 'mov' and nxt2[1] == 'str':
            m = re.match(r'd(\d+), \[(x\d+)\]$', ops)
            if (nxt[2] or '').endswith(f'v{m[1]}.d[1]') and re.search(rf'\[{m[2]}, #(?:0x)?8\]', nxt2[2] or ''):
                c['p2_split_q_store'] += 1
                saved['p2_split_q_store'] += 2
        if op in {'ld1', 'st1'} and '}[' in ops:
            c['p8_' + op + '_lane'] += 1
        if op == 'mov' and re.match(r'v\d+\.[bhsd]\[\d+\], v\d+\.[bhsd]\[\d+\]', ops):
            c['p8_lane_insert'] += 1
        if op == 'mov' and re.match(r'[bhsd]\d+, v\d+\.[bhsd]\[\d+\]', ops):
            c['p8_lane_extract'] += 1
        if op == 'fmov' and re.match(r'w(\d+), s\d+', ops) and nxt[1] == 'mov':
            src = ops.split(',')[0]
            if (nxt[2] or '').endswith(', ' + src):
                c['p8_fmov_then_copy'] += 1
                saved['p8_fmov_then_copy'] += 1
        # P3 flags
        if op == 'mrs' and ops.endswith('nzcv'):
            c['p3_mrs_nzcv'] += 1
        if op == 'msr' and ops.startswith('nzcv'):
            c['p3_msr_nzcv'] += 1
        if op in {'fcmp', 'fcmpe'} and nxt[1] == 'mrs' and i + 4 < n and body[i + 3][1] == 'bfxil' \
                and body[i + 4][1] == 'str' and '[x15]' in (body[i + 4][2] or ''):
            c['p3_fpscr_nzcv_publication'] += 1
            saved['p3_fpscr_nzcv_publication'] += 4
        if op == 'ldr' and re.match(r'w(\d+), \[x15\]$', ops) and nxt[1] == 'msr' and nxt[2].startswith('nzcv'):
            c['p3_vmrs_apsr_from_image'] += 1
        if op == 'ldr' and re.match(r'w(\d+), \[x15, #(?:0x)?4\]$', ops) and nxt[1] == 'orr' and nxt2[1] == 'str' \
                and re.search(r'\[x15, #(?:0x)?4\]', nxt2[2] or ''):
            c['p10_sticky_q_update'] += 1
        if op == 'smaddl' and nxt[1] == 'sxtw' and nxt2[1] == 'cmp':
            c['p10_wide_overflow_check'] += 1
        # P11 multiply high split
        if op == 'umull' and nxt[1] == 'mov' and nxt2[1] == 'lsr' and re.search(r'#(?:0x20|32)$', nxt2[2] or ''):
            c['p11_umull_split'] += 1
            for k2 in range(i + 3, min(i + 7, n)):
                if body[k2][1] in {'lsr', 'asr'} and body[k2][2].startswith('w'):
                    c['p11_umull_then_shift'] += 1
                    break
        if op == 'smull' and nxt[1] == 'mov' and nxt2[1] in {'lsr', 'asr'}:
            c['p11_smull_split'] += 1
        # P12 SIMD constant through GPR
        if op == 'dup' and re.match(r'v\d+\.\d+[bhsd], w(\d+)$', ops):
            c['p12_dup_from_gpr'] += 1
            if i and body[i - 1][1] == 'mov' and body[i - 1][2].endswith(', #0x0') or \
                    i and body[i - 1][1] == 'mov' and body[i - 1][2].endswith('wzr'):
                c['p12_zero_dup_from_gpr'] += 1
        # P6 adjacent same-base stores/loads in one straight-line run
        if op in {'str', 'ldr'} and re.match(r'w\d+, \[(x\d+)(?:, #(?:0x)?[0-9a-f]+)?\]$', ops) and nxt[1] == op:
            m1 = re.match(r'w\d+, \[(x\d+)(?:, #((?:0x)?[0-9a-f]+))?\]$', ops)
            m2 = re.match(r'w\d+, \[(x\d+)(?:, #((?:0x)?[0-9a-f]+))?\]$', nxt[2] or '')
            if m2 and m1[1] == m2[1] and int(m2[2] or '0', 0) == int(m1[2] or '0', 0) + 4:
                c[f'p6_adjacent_{op}_w_pairs'] += 1
        # P6 guest address add followed by window access
        if op in {'add', 'sub'} and re.match(r'w(\d+), w(\d+), #', ops) and nxt[1].startswith(('ldr', 'str')) \
                and ', uxtw]' in (nxt[2] or ''):
            c['p6_guest_addr_add_then_window_access'] += 1
        # P16 CSEL then branch on the inverse condition
        if op == 'csel' and nxt[1].startswith('b.'):
            cond = ops.split(', ')[-1]
            if INV.get(cond) == nxt[1][2:]:
                c['p16_csel_then_inverse_branch'] += 1
        # P17 value then TST of itself (flag-setting moves/shifts)
        if op == 'tst' and re.match(r'(w\d+), \1$', ops):
            c['p17_tst_self'] += 1
        # P18 Cortex-A53 erratum 835769 exposure
        if op in MAC64 and ops.startswith('x'):
            acc = [p.strip() for p in ops.split(',')]
            if op in {'madd', 'msub'} and (len(acc) < 4 or acc[3] == 'xzr'):
                pass
            elif i and LOADSTORE.match(body[i - 1][1]):
                c['p18_a53_835769_adjacent'] += 1
            elif a in targets:
                c['p18_a53_835769_branch_target'] += 1
        # P19 Cortex-A53 erratum 843419 ADRP page offsets
        if op == 'adrp' and (a & 0xfff) in {0xff8, 0xffc}:
            c['p19_adrp_at_ff8_ffc'] += 1
        # dispatch calls
        if op == 'bl':
            m = TARGET.match(ops)
            if m and m[2]:
                tgt = m[2].split('+')[0]
                if 'dispatch' in tgt or tgt.startswith('__Cortex'):
                    dispatch[tgt] += 1
                elif tgt.startswith('sr_f_'):
                    c['calls_direct_sr_f'] += 1
                else:
                    c['calls_other'] += 1


def source_ranges(source, image_base):
    """Return the ARM32 `.got` range and image range through RELRO end."""
    global GOT_LO, GOT_HI, IMAGE_LO, IMAGE_HI
    with Path(source).open('rb') as handle:
        elf = ELFFile(handle)
        got = elf.get_section_by_name('.got')
        GOT_LO, GOT_HI = image_base + got['sh_addr'], image_base + got['sh_addr'] + got['sh_size']
        relro = [segment for segment in elf.iter_segments() if segment['p_type'] == 'PT_GNU_RELRO']
        end = relro[0]['p_vaddr'] + relro[0]['p_memsz'] if relro else got['sh_addr'] + got['sh_size']
        IMAGE_LO, IMAGE_HI = image_base, image_base + end


def _objdump_batches(target):
    if target.is_dir():
        objects = sorted((target / 'functions').glob('*.o'))
        for start in range(0, len(objects), 512):
            yield ['objdump', '-d', '--no-show-raw-insn', *map(str, objects[start:start + 512])]
    else:
        yield ['objdump', '-d', '--no-show-raw-insn', '-j', '.text', str(target)]


def scan(target):
    for command in _objdump_batches(target):
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, bufsize=1 << 20)
        name, body = None, []
        for line in proc.stdout:
            m = INS.match(line)
            if m:
                ops = (m[3] or '').split('//')[0].strip()
                body.append((int(m[1], 16), m[2], ops))
                continue
            f = FUN.match(line.strip())
            if f:
                analyse(name or '', body)
                name, body = f[2], []
        analyse(name or '', body)
        if proc.wait():
            raise SystemExit('objdump failed: ' + command[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path, help='linked library or emission library directory')
    parser.add_argument('--source', type=Path, required=True, help='ARM32 source image')
    parser.add_argument('--image-base', type=lambda value: int(value, 0), default=0x10000000)
    args = parser.parse_args()
    source_ranges(args.source, args.image_base)
    scan(args.target)
    global SUFFIX
    # The last scanned body may be cold; reports read the hot keys.
    SUFFIX = ''
    total = c['instructions']
    print(f'library {args.target}')
    print(f'instructions {total}  sr_functions {c["functions_sr"]}  other_functions {c["functions_other"]}')
    for key in sorted(k for k in c if not k.startswith(('op:', 'brk:'))):
        if key in {'instructions', 'functions_sr', 'functions_other'}:
            continue
        extra = f'  saves~{saved[key]}' if saved[key] else ''
        print(f'{key:44s} {c[key]:>9d}{extra}')
    groups = defaultdict(int)
    for (fn, page), count in retpc_pages.items():
        groups[fn] += 1
    sites = c['p14_return_pc_materializations']
    print(f'p14_return_pc_page_groups {sum(groups.values())} over {len(groups)} functions; sites {sites}')
    print('dispatch_targets ' + ', '.join(f'{k}={v}' for k, v in dispatch.most_common(8)))
    print('brk ' + ', '.join(f'{k[4:]}={v}' for k, v in sorted(((k, v) for k, v in c.items()
                                                              if k.startswith('brk:')), key=lambda x: -x[1])[:6]))
    top = sorted(((v, k[3:]) for k, v in c.items() if k.startswith('op:')), reverse=True)[:30]
    print('top_ops ' + ', '.join(f'{k}={v}' for v, k in top))


if __name__ == '__main__':
    main()
