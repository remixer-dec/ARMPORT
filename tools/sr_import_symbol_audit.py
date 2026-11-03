#!/usr/bin/env python3
"""Report selected undefined symbols and actual dynamic relocation references.

An undefined dynsym record alone does not prove a runtime binding or invocation.
The compact output omits content identities. This is an ELF inventory diagnostic,
not translation execution evidence or a rule for admitting a function ABI.
"""
import argparse
from collections import Counter
from pathlib import Path
from elftools.elf.elffile import ELFFile
from armport.io import write_json

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--symbol',action='append',required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    wanted=set(a.symbol);records=[]
    with a.image.open('rb') as f:
        e=ELFFile(f);index=e.get_section_index('.dynsym')
        if index is None:p.error('dynamic symbol table missing')
        table=e.get_section(index);counts=Counter()
        for section in e.iter_sections():
            if section.name.startswith(('.android.rel','.relr')) or section['sh_type']=='SHT_RELR':
                p.error('packed dynamic relocation format requires a dedicated decoder')
            if section['sh_type'] not in ('SHT_REL','SHT_RELA') or section['sh_link']!=index:continue
            for relocation in section.iter_relocations():counts[relocation['r_info_sym']]+=1
        for i,s in enumerate(table.iter_symbols()):
            if s.name not in wanted:continue
            records.append(dict(symbol=s.name,kind=s['st_info']['type'],binding=s['st_info']['bind'],
                undefined=s['st_shndx']=='SHN_UNDEF',size=s['st_size'],relocation_references=counts[i]))
        if {r['symbol'] for r in records}!=wanted:p.error('selected symbol missing')
    records.sort(key=lambda r:r['symbol'])
    write_json(a.output,dict(decision='PASS',image=a.image.name,records=records,
        symbols=len(records),referenced=sum(bool(r['relocation_references']) for r in records),
        relocation_references=sum(r['relocation_references'] for r in records)))
    print('symbol-audit=PASS symbols='+str(len(records))+' referenced='+str(sum(bool(r['relocation_references']) for r in records))+' relocations='+str(sum(r['relocation_references'] for r in records)))
if __name__=='__main__':main()
