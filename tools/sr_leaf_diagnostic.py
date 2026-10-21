"""Bind self-contained emitted leaf bytes for page-aligned host diagnostics.

No publication or qualification evidence is produced. Local literal relocations
are resolved by the linker; only the runtime policy GOT is rebound by callers.
"""
from bisect import bisect_right
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile


def bind_leaf(obj: Path, output: Path, *, policy=True):
    with obj.open('rb') as stream:
        elf=ELFFile(stream)
        text=elf.get_section_by_name('.text')
        symbols=elf.get_section_by_name('.symtab')
        section_index=elf.get_section_index('.text')
        entries=[s for s in symbols.iter_symbols() if s.name.startswith('sr_f_')
                 and s['st_shndx']==section_index and s['st_info']['type']=='STT_FUNC']
        if len(entries)!=1 or entries[0]['st_value']!=0:
            raise ValueError('leaf entry must be unique at text offset zero')
        name=entries[0].name
        code=text.data()
        mapping=sorted((int(s['st_value']),s.name.startswith('$d')) for s in symbols.iter_symbols()
                       if s['st_shndx']==section_index and s.name.startswith(('$d','$x')))
        starts=[m[0] for m in mapping]
        sites,loads=set(),set()
        for section in elf.iter_sections():
            if section['sh_type'] not in ('SHT_REL','SHT_RELA') or not section.num_relocations(): continue
            # Metadata sections are not copied into executable diagnostic bytes.
            if section['sh_info']!=section_index: continue
            table=elf.get_section(section['sh_link'])
            for rel in section.iter_relocations():
                kind=int(rel['r_info_type']);at=int(rel['r_offset'])
                symbol=table.get_symbol(rel['r_info_sym'])
                addend=int(rel.entry.get('r_addend',0))
                if at%4 or not 0<=at<=len(code)-4:
                    raise ValueError('relocation outside leaf instruction bytes')
                if (kind in (311,312) and symbol.name=='sr_rt_region_cache_enabled'
                        and symbol['st_shndx']=='SHN_UNDEF' and not addend and policy):
                    (sites if kind==311 else loads).add(at)
                    continue
                target=int(symbol['st_value'])+addend
                index=bisect_right(starts,target)-1
                width={275:1,286:8,299:16}.get(kind)
                end=starts[index+1] if index+1<len(starts) else len(code)
                if (width is None or symbol['st_shndx']!=section_index or index<0
                        or not mapping[index][1] or target<0 or target+width>end):
                    raise ValueError('unsupported external or nonliteral leaf relocation')
        if loads!={site+4 for site in sites}:
            raise ValueError('unpaired leaf policy GOT relocations')
        for site in sites:
            words=[int.from_bytes(code[at:at+4],'little') for at in (site,site+4,site+8)]
            if (site+12>len(code) or words[0]&0x9f00001f!=0x9000000b
                    or words[1]&0xffc003ff!=0xf940016b or words[2]!=0xb940016b):
                raise ValueError('unsupported leaf policy load sequence')
    command=['aarch64-linux-gnu-ld','--no-relax','-Ttext=0','-e',name,
             '--defsym=sr_rt_region_cache_enabled=0x10000000',str(obj),'-o',str(output)]
    subprocess.run(command,check=True,capture_output=True)
    with output.open('rb') as stream:
        elf=ELFFile(stream)
        text=elf.get_section_by_name('.text')
        if text['sh_addr']!=0 or len(text.data())!=len(code):
            raise ValueError('linked leaf layout changed')
        code=text.data()
    return code,sorted(sites)
