from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from armport.errors import InputError
from armport.sr_b3 import SrTargetBoundary
from armport.sr_import_veneers import ImportVeneerIndex, prove_import_veneer


class ImportVeneerTests(unittest.TestCase):
    def contents(self, base=0x14000000, target=0x10088, word=0xe5bcf010):
        data = bytearray(4096)
        # add ip,pc,#0 ; add ip,ip,#0 ; ldr pc,[ip,#16]!
        struct.pack_into('<3I',data,0,0xe28fc000,0xe28cc000,word)
        struct.pack_into('<I',data,24,target)
        return {base:bytes(data)}

    def test_proof_generalizes_addresses_offsets_and_writeback(self):
        for base in (0x14000000,0x17001000):
            self.assertEqual(prove_import_veneer(self.contents(base),base,0x10088),base+24)
            self.assertEqual(prove_import_veneer(self.contents(base,word=0xe59cf010),base,0x10088),base+8)

    def test_wrong_got_target_destination_condition_or_flags_fail_closed(self):
        for index,word in ((0,0xe28ff000),(0,0xe29fc000),(0,0x128fc000),(1,0xe28c0000),(2,0xe5bcd010)):
            contents=self.contents(); data=bytearray(contents[0x14000000]);struct.pack_into('<I',data,index*4,word)
            with self.assertRaises(InputError):prove_import_veneer({0x14000000:bytes(data)},0x14000000,0x10088)
        with self.assertRaises(InputError):prove_import_veneer(self.contents(),0x14000000,0x1008c)

    def test_direct_import_transfer_has_no_veneer_and_owner_index_is_reused(self):
        base=0x14000000; target=base+0x80; data=bytearray(4096)
        struct.pack_into('<I',data,0,0xeb00001e)
        index=ImportVeneerIndex({base:bytes(data)},{'lib':(SrTargetBoundary('stub','api',2,target),)})
        candidate=SimpleNamespace(function_id='root',entry=base)
        packet=dict(source_isa='arm',instructions=[dict(offset=0,size=4,operands=[dict(type='target',label='api')])])
        result=index.for_owner('lib',candidate,packet)
        self.assertEqual(result,{'api':None})
        self.assertIs(index.for_owner('lib',candidate,packet),result)
