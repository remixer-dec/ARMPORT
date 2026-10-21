"""Cross-language exhaustive equivalence and corruption gates for SRHM."""
import ctypes
import gzip
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from armport.sr_pc_map import encode_map, render_compact_map, HEADER, BLOCK
from armport.sr_module import ModuleLibrary, render_library_tables

ROOT = Path(__file__).resolve().parents[1]


class Entry(ctypes.Structure):
    _fields_ = [('host',ctypes.c_int32),('size',ctypes.c_uint32),
                ('guest',ctypes.c_uint32),('isa',ctypes.c_uint8),
                ('guest_size',ctypes.c_uint8),('reserved',ctypes.c_uint16)]


class CompactPcMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        (root/'map.c').write_text('#include "sr_pc_map.h"\n'
            'int valid(const void *p,unsigned n){return sr_pc_map_validate(p,n,0,0);}\n'
            'int lookup(const void *p,unsigned n,long d,struct sr_host_map_entry *e)'
            '{return sr_pc_map_lookup(p,n,d,e);}\n')
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
            '-I'+str(ROOT/'native/sr_runtime'),str(root/'map.c'),'-o',str(root/'map.so')],
            check=True,capture_output=True)
        cls.native = ctypes.CDLL(str(root/'map.so'))
        cls.native.valid.argtypes = [ctypes.c_void_p,ctypes.c_uint]
        cls.native.lookup.argtypes = [ctypes.c_void_p,ctypes.c_uint,ctypes.c_long,
                                     ctypes.POINTER(Entry)]

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def assert_map(self, blob, rows):
        self.assertTrue(self.native.valid(blob,len(rows)))
        expected = {pc:row for row in rows for pc in range(row[0],row[1])}
        for pc in range(rows[0][0]-4,rows[-1][1]+4):
            result = Entry()
            found = self.native.lookup(blob,len(rows),pc,ctypes.byref(result))
            self.assertEqual(bool(found),pc in expected,(pc,))
            if found:
                self.assertEqual((result.host,result.host+result.size,result.guest,
                    result.isa,result.guest_size),expected[pc])

    def test_exhaustive_interiors_holes_thumb_atomic_rewinds_and_checkpoints(self):
        rows = []
        host, guest = -0x400, 0x10001000
        for i in range(257):
            mode = (1,2,3)[(i//13)%3]
            size = 2 if mode==2 else 4
            guest = (guest+3)&~3 if mode==1 else (guest+1)&~1
            if i%29==0: guest = 0x20001000+(i%8)*4
            extent = (1+i%19)*4
            rows.append((host,host+extent,guest,mode,size))
            host += extent+(12 if i%17==0 else 0)
            guest += size
        blob = encode_map(rows)
        self.assertLess(len(blob),len(rows)*4)
        self.assert_map(blob,rows)
        edge = [(-8,-4,0xfffffffc,1,4),(-4,0,4,1,4),(0,4,0xff000000,1,4)]
        self.assert_map(encode_map(edge),edge)
        for offset in (0,4,8,12,16,20,24,28,32+20,32+22):
            changed = bytearray(blob)
            changed[offset] ^= 0xff
            self.assertFalse(self.native.valid(bytes(changed),len(rows)),offset)
        changed = bytearray(blob)
        payload = HEADER.size+BLOCK.size*((len(rows)+31)//32)
        changed[payload] = 0
        self.assertFalse(self.native.valid(bytes(changed),len(rows)))

    def test_pipeline_emits_compact_map_and_linked_relocations_match_every_byte(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = [dict(symbol='sr_f_00001000',host_start=0,host_end=4,guest_pc=0x1000,isa='A32',size=4),
                    dict(symbol='sr_f_00001000',host_start=8,host_end=16,guest_pc=0x1004,isa='T32',size=4),
                    dict(symbol='sr_f_00002000',host_start=0,host_end=4,guest_pc=0x2000,isa='T16',size=2)]
            (root/'entries.jsonl').write_text('')
            (root/'function-table.json').write_text(json.dumps(dict(functions=[])))
            with gzip.open(root/'sr-map.jsonl.gz','wt') as stream:
                for row in rows: stream.write(json.dumps(row)+'\n')
            assembly, summary = render_library_tables(ModuleLibrary('fixture',root,(),host_map=True),
                build_id='test',expected_libraries=['fixture'],text_begin='begin',text_end='end')
            self.assertEqual(summary['host_map_format'],1)
            self.assertIn('.word 3, 1\n.xword sr_library_tables_functions',assembly)
            compact, _ = render_compact_map(rows,'anchor')
            source = ('.text\n.global anchor\nanchor:\n.space 16\n'
                'sr_f_00001000: nop\n.space 12\n.space 16\nsr_f_00002000: nop\n'
                '.data\n.p2align 3\n.global mapping\nmapping:\n'+'\n'.join(compact)+'\n')
            (root/'map.s').write_text(source)
            subprocess.run(['gcc','-shared','-nostdlib',str(root/'map.s'),'-o',str(root/'map.so')],
                           check=True,capture_output=True)
            with (root/'map.so').open('rb') as stream:
                elf = ELFFile(stream)
                symbols = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
                mapping = symbols['mapping']
                section = elf.get_section(mapping['st_shndx'])
                at = mapping['st_value']-section['sh_addr']
                length = struct.unpack_from('<I',section.data(),at+16)[0]
                blob = section.data()[at:at+length]
                expected = [(symbols[r['symbol']]['st_value']-symbols['anchor']['st_value']+r['host_start'],
                    symbols[r['symbol']]['st_value']-symbols['anchor']['st_value']+r['host_end'],
                    r['guest_pc'],{'A32':1,'T16':2,'T32':3}[r['isa']],r['size']) for r in rows]
            self.assert_map(blob,expected)
