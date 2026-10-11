import struct
import unittest

from armport.errors import InputError
from armport.sr_mod_imports import import_call_rows, prove_thunk_route


class SrModImportCallsTests(unittest.TestCase):
    def fixture(self, base=0x15000000, offset=0x100, target=0x10088):
        data=bytearray(4096)
        struct.pack_into('<3I',data,offset,0xe28fc000,0xe28cc000,0xe5bcf010)
        struct.pack_into('<I',data,offset+24,target)
        return dict(plts={offset:'api'}, library='libgame.so', guest_base=base,
                    contents={base:bytes(data)}, bindings=[dict(symbol='api', **{'class':'IMPORT'}, guest_address=target)],
                    trampolines=[dict(image='libgame.so', symbol='api', thunk_symbol='sr_thunk_api',
                                      guest_address=0x800080,size=8)], symbols={'sr_thunk_api':[0x9000]},
                    dispatch={0x800080:(1,3,0x9000)})

    def rows(self, values):
        return import_call_rows(**values)

    def test_independent_source_slot_native_slot_and_multiple_image_coordinates(self):
        for base,offset in ((0x15000000,0x100),(0x18002000,0x340)):
            values=self.fixture(base,offset)
            self.assertEqual(self.rows(values),[dict(source_guest=base+offset,target_guest=0x800080,host_offset=0x9000)])

    def test_wrong_got_or_unproved_veneer_fails_closed(self):
        values=self.fixture(); values['bindings'][0]['guest_address']+=4
        with self.assertRaises(InputError): self.rows(values)
        values=self.fixture();data=bytearray(values['contents'][values['guest_base']])
        struct.pack_into('<I',data,0x100,0xe28ff000);values['contents'][values['guest_base']]=bytes(data)
        with self.assertRaises(InputError): self.rows(values)

    def test_unadmitted_import_has_no_route_and_ambiguous_native_symbol_rejects(self):
        values=self.fixture();values['trampolines'][0]['image']='other.so'
        self.assertEqual(self.rows(values),[])
        for addresses in ([],[0x9000,0x9004]):
            values=self.fixture();values['symbols']['sr_thunk_api']=addresses
            with self.assertRaisesRegex(ValueError,'NATIVE_THUNK'):self.rows(values)

    def test_duplicate_target_or_wrong_isa_alignment_rejects(self):
        values=self.fixture();values['trampolines']*=2
        with self.assertRaisesRegex(ValueError,'AMBIGUOUS'):self.rows(values)
        values=self.fixture();values['trampolines'][0]['guest_address']|=1
        with self.assertRaisesRegex(ValueError,'INVALID'):self.rows(values)

    def test_linked_dispatch_coordinates_override_original_thunk_symbol(self):
        values=self.fixture();values['dispatch'][0x800080]=(1,3,0x7400)
        self.assertEqual(self.rows(values)[0]['host_offset'],0x7400)
        for route in ((1,4,0x7400),(2,3,0x7400)):
            values['dispatch'][0x800080]=route
            with self.assertRaisesRegex(ValueError,'LINKED_DISPATCH'):self.rows(values)

    def test_linker_veneer_proof_generalizes_and_rejects_wrong_target_and_cycles(self):
        class Linked:
            def __init__(self,words): self.words=words
            def read(self,address,size,execute=False):
                assert size==4 and execute
                return self.words.get(address,0xd65f03c0).to_bytes(4,'little')
        for start,end in ((0x7000,0x9000),(0x24000,0x19000)):
            instruction=0x14000000 | (((end-start)//4)&0x3ffffff)
            linked=Linked({start:instruction})
            prove_thunk_route(linked,start,end)
            with self.assertRaisesRegex(ValueError,'UNPROVED'):prove_thunk_route(linked,start,end+4)
        with self.assertRaisesRegex(ValueError,'UNPROVED'):prove_thunk_route(Linked({0x7000:0x14000000}),0x7000,0x9000)
