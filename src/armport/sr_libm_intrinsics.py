"""Opt-in softfp libm bridges with executable-body guards.

Names and signatures admit a bridge, never an arithmetic replacement. The
replacement additionally requires a readable RX provider containing exactly
the specified instruction and RET, and rechecks both the live importer GOT
target and those bytes on every invocation. Unknown providers remain calls.
"""
from collections.abc import Mapping
from typing import Any

from .sr_boundary import PROTOTYPES

# AArch64 instructions on host ABI argument/result register zero. These are
# checked against independently assembled native callees in execution tests.
_UNARY = {
    'sqrtf': ('fsqrt s0, s0', 0x1e21c000),
    'sqrt': ('fsqrt d0, d0', 0x1e61c000),
    'floorf': ('frintm s0, s0', 0x1e254000),
    'floor': ('frintm d0, d0', 0x1e654000),
    'ceilf': ('frintp s0, s0', 0x1e24c000),
    'ceil': ('frintp d0, d0', 0x1e64c000),
    'truncf': ('frintz s0, s0', 0x1e25c000),
    'trunc': ('frintz d0, d0', 0x1e65c000),
    'fabsf': ('fabs s0, s0', 0x1e20c000),
    'fabs': ('fabs d0, d0', 0x1e60c000),
    'roundf': ('frinta s0, s0', 0x1e264000),
}

_PREDICATES = {'__isfinitef': 'float', '__isinff': 'float', '__isinf': 'double'}


def math_signature(entry: Mapping[str, Any]) -> tuple[str, ...] | None:
    """Admit catalog-matched FP imports and legacy integer predicates."""
    prototype = PROTOTYPES.get(str(entry['symbol']))
    if (prototype is None or prototype.header != 'math.h' or prototype.variadic
            or entry.get('prototype_header') != 'math.h'
            or entry.get('prototype', prototype.declaration(str(entry['symbol'])))
                != prototype.declaration(str(entry['symbol']))
            or entry.get('boundary_class') != 'HLE_DIRECT'
            or entry.get('errno') != 'preserve'):
        return None
    types = tuple(kind for kind, _ in prototype.parameters)
    result = prototype.return_type
    expected = {'float': 'f32_softfp', 'double': 'f64_softfp'}
    predicate = _PREDICATES.get(str(entry['symbol']))
    if predicate is not None:
        if (result != 'int' or types != (predicate,)
                or entry.get('return_class') != 'int32'
                or [p.get('class') for p in entry.get('parameters', [])] != [expected[predicate]]):
            return None
        return types
    if (result not in expected or not 1 <= len(types) <= 2
            or any(kind != result for kind in types)
            or entry.get('return_class') != expected[result]
            or [p.get('class') for p in entry.get('parameters', [])]
                != [expected[kind] for kind in types]):
        return None
    return types


def math_thunk(entry: Mapping[str, Any], types: tuple[str, ...]) -> list[str]:
    symbol = str(entry['symbol'])
    wide = types[0] == 'double'
    inputs = []
    for index in range(len(types)):
        if wide:
            inputs += [f'orr x11, x{2*index}, x{2*index+1}, lsl #32',
                       f'fmov d{index}, x11']
        else:
            inputs.append(f'fmov s{index}, w{index}')
    result = (['fmov x11, d0', 'mov w0, w11', 'lsr x1, x11, #32'] if wide
              else ['fmov w0, s0', 'mov w1, wzr'])
    if symbol in _PREDICATES:
        result = ['mov w0, w0', 'mov w1, wzr']
    # Incoming guest core homes contain zero-extended 32-bit values. Explicit
    # W copies make double assembly robust even for native reverse-entry tests.
    if wide:
        inputs = []
        for index in range(len(types)):
            inputs += [f'mov w11, w{2*index}', f'orr x11, x11, x{2*index+1}, lsl #32',
                       f'fmov d{index}, x11']
    lines = [f'.global sr_thunk_{symbol}', f'.hidden sr_thunk_{symbol}',
             f'.type sr_thunk_{symbol}, %function', f'sr_thunk_{symbol}:']
    if symbol in _UNARY:
        instruction, opcode = _UNARY[symbol]
        slow, code = f'.Lsr_math_call_{symbol}', f'.Lsr_math_code_{symbol}'
        lines += [f'adrp x16, sr_math_slot_{symbol}',
                  f'ldr x16, [x16, :lo12:sr_math_slot_{symbol}]',
                  f'cbz x16, {slow}', 'ldar x16, [x16]',
                  f'adrp x12, sr_math_candidate_{symbol}',
                  f'ldr x12, [x12, :lo12:sr_math_candidate_{symbol}]',
                  'eor x11, x16, x12', f'cbnz x11, {slow}',
                  'ldr x11, [x16]', f'ldr x12, {code}', 'eor x11, x11, x12',
                  f'cbnz x11, {slow}', 'str w27, [x15, #SR_CTX_GUEST_SP]',
                  *inputs, instruction, *result, 'ret', slow+':']
    lines += ['stp x29, x30, [sp, #-96]!', 'mov x29, sp',
              'stp x15, x10, [sp, #16]', 'stp q4, q5, [sp, #32]',
              'stp q6, q7, [sp, #64]', 'str w27, [x15, #SR_CTX_GUEST_SP]',
              *inputs, f'bl {symbol}', *result,
              'ldp q4, q5, [sp, #32]', 'ldp q6, q7, [sp, #64]',
              'ldp x15, x10, [sp, #16]', 'ldp x29, x30, [sp], #96', 'ret',
              f'.size sr_thunk_{symbol}, .-sr_thunk_{symbol}']
    if symbol in _UNARY:
        lines += ['.p2align 3', code+':', f'.quad 0xd65f03c0{opcode:08x}']
    return ['    '+line for line in lines]+['']


def math_binding_source(entries) -> list[str]:
    """Bind readable provider spans once; XOM/unknown shapes stay real calls.

    No persistent cache or semantic certificate is produced. The provider is
    a DT_NEEDED import whose lifetime already covers this importer. Headers
    establish read permission before inspecting instructions; a function name
    alone never authorizes reads from execute-only mappings.
    """
    candidates = [(index, str(entry['symbol'])) for index, entry in enumerate(entries)
                  if math_signature(entry) is not None and entry['symbol'] in _UNARY]
    if not candidates:
        return []
    lines = ['#include <link.h>', '#include <errno.h>',
             'struct sr_math_binding { const char *name; uintptr_t *candidate; uintptr_t **slot; uintptr_t target; uint64_t code; };',
             'static void sr_math_bind_providers(void);']
    for _index, symbol in candidates:
        lines.append(f'__attribute__((visibility("hidden"))) uintptr_t sr_math_candidate_{symbol};')
        lines.append(f'__attribute__((visibility("hidden"))) uintptr_t *sr_math_slot_{symbol};')
    lines += [r'''
/* Loader tables may contain relocated absolute pointers (glibc) or image
 * virtual addresses (bionic). Accept only complete readable owner spans. */
static uintptr_t sr_math_read(const struct dl_phdr_info *info, uintptr_t raw, size_t bytes) {
  for (unsigned pass=0;pass<2;++pass) {
    if (pass && raw>UINTPTR_MAX-info->dlpi_addr) return 0;
    uintptr_t at=raw+(pass?info->dlpi_addr:0);
    for(size_t i=0;i<info->dlpi_phnum;++i) {
      const ElfW(Phdr) *p=&info->dlpi_phdr[i];
      if(p->p_type!=PT_LOAD || !(p->p_flags&PF_R) || p->p_vaddr>UINTPTR_MAX-info->dlpi_addr)continue;
      uintptr_t low=info->dlpi_addr+p->p_vaddr;
      if(p->p_memsz>UINTPTR_MAX-low)continue;
      uintptr_t high=low+p->p_memsz;
      if(at>=low && at<=high && bytes<=high-at)return at;
    }
  }
  return 0;
}
static int sr_math_find_slots(struct dl_phdr_info *info,size_t size,void *opaque) {
  (void)size;
  uintptr_t marker=(uintptr_t)sr_math_bind_providers;
  /* An absolute marker must belong to this object, never a rebased span. */
  int owner=0;
  for(size_t i=0;i<info->dlpi_phnum;++i) {
    const ElfW(Phdr) *p=&info->dlpi_phdr[i];
    if(p->p_type!=PT_LOAD || p->p_vaddr>UINTPTR_MAX-info->dlpi_addr)continue;
    uintptr_t low=info->dlpi_addr+p->p_vaddr;
    if(marker>=low && marker-low<p->p_memsz)owner=1;
  }
  if(!owner)return 0;
  uintptr_t rel=0,sym=0,str=0;size_t relsz=0,strsz=0,syment=0,relkind=0;
  for(size_t i=0;i<info->dlpi_phnum;++i) {
    const ElfW(Phdr) *p=&info->dlpi_phdr[i];
    if(p->p_type!=PT_DYNAMIC)continue;
    uintptr_t at=sr_math_read(info,p->p_vaddr,p->p_memsz);
    if(!at)return 1;
    const ElfW(Dyn) *d=(const void *)at;
    for(size_t j=0;j<p->p_memsz/sizeof(*d) && d[j].d_tag!=DT_NULL;++j) {
      switch(d[j].d_tag) {
        case DT_JMPREL:rel=d[j].d_un.d_ptr;break;
        case DT_PLTRELSZ:relsz=d[j].d_un.d_val;break;
        case DT_PLTREL:relkind=d[j].d_un.d_val;break;
        case DT_SYMTAB:sym=d[j].d_un.d_ptr;break;
        case DT_SYMENT:syment=d[j].d_un.d_val;break;
        case DT_STRTAB:str=d[j].d_un.d_ptr;break;
        case DT_STRSZ:strsz=d[j].d_un.d_val;break;
      }
    }
  }
  if(relkind!=DT_RELA || syment!=sizeof(ElfW(Sym)) || !relsz || relsz%sizeof(ElfW(Rela)))return 1;
  rel=sr_math_read(info,rel,relsz);str=sr_math_read(info,str,strsz);
  if(!rel || !str)return 1;
  const ElfW(Rela) *records=(const void *)rel;
  for(struct sr_math_binding *b=opaque;b->candidate;++b) {
    uintptr_t *slot=0;unsigned matches=0;size_t length=strlen(b->name);
    for(size_t i=0;i<relsz/sizeof(*records);++i) {
      const ElfW(Rela) *r=&records[i];
      if(ELF64_R_TYPE(r->r_info)!=R_AARCH64_JUMP_SLOT)continue;
      uint64_t index=ELF64_R_SYM(r->r_info);
      if(index>(UINTPTR_MAX-sym)/sizeof(ElfW(Sym)))continue;
      uintptr_t entry=sr_math_read(info,sym+index*sizeof(ElfW(Sym)),sizeof(ElfW(Sym)));
      if(!entry)continue;
      size_t name=((const ElfW(Sym) *)entry)->st_name;
      if(name>=strsz || length>=strsz-name || memcmp((const void *)(str+name),b->name,length+1))continue;
      if(r->r_offset>UINTPTR_MAX-info->dlpi_addr)continue;
      uintptr_t address=info->dlpi_addr+r->r_offset;
      if(sr_math_read(info,address,sizeof(uintptr_t))!=address || address%sizeof(uintptr_t))continue;
      slot=(void *)address;++matches;
    }
    if(matches==1) {
      *b->slot=slot;b->target=__atomic_load_n(slot,__ATOMIC_ACQUIRE);
    }
  }
  return 1;
}
''', 'static int sr_math_find_provider(struct dl_phdr_info *info, size_t size, void *opaque) {',
              '  (void)size; struct sr_math_binding *bindings = opaque;',
              '  for (size_t i = 0; i < info->dlpi_phnum; ++i) {',
              '    const ElfW(Phdr) *p = &info->dlpi_phdr[i];',
              '    if (p->p_type != PT_LOAD || (p->p_flags & (PF_R|PF_X)) != (PF_R|PF_X)) continue;',
              '    if (p->p_vaddr > UINTPTR_MAX - info->dlpi_addr) continue;',
              '    uintptr_t low = info->dlpi_addr + p->p_vaddr;',
              '    if (p->p_memsz > UINTPTR_MAX - low) continue;',
              '    uintptr_t high = low + p->p_memsz;',
              '    for (struct sr_math_binding *b = bindings; b->candidate; ++b) {',
              '      if (b->target < low || b->target > high || high-b->target < 8 || (b->target & 3)) continue;',
              '      uint64_t code; memcpy(&code, (const void *)b->target, 8);',
              '      if (code == b->code) *b->candidate = b->target;',
              '    }', '  }', '  return 0;', '}',
              '__attribute__((constructor)) static void sr_math_bind_providers(void) {',
              '  int saved_errno = errno;', '  struct sr_math_binding bindings[] = {']
    for index, symbol in candidates:
        opcode = _UNARY[symbol][1]
        lines.append(f'    {{ "{symbol}", &sr_math_candidate_{symbol}, &sr_math_slot_{symbol}, 0, UINT64_C(0xd65f03c0{opcode:08x}) }},')
    lines += ['    { 0, 0, 0, 0, 0 }', '  };',
              '  dl_iterate_phdr(sr_math_find_slots, bindings);',
              '  dl_iterate_phdr(sr_math_find_provider, bindings);',
              '  errno = saved_errno;', '}']
    return lines
