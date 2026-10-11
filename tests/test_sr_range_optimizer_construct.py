from pathlib import Path
import tempfile
import unittest

from armport.errors import InputError
from armport.io import write_jsonl, write_gzip_jsonl
from tools.sr_range_optimizer_construct import verify_profile


class RangeOptimizerConstructionTests(unittest.TestCase):
    def test_linked_support_component_is_required_before_second_emission(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);profile=root/'profile';profile.mkdir()
            write_jsonl(profile/'affected-instances.jsonl',[
                {'isa':'A32','encoding':'010180e0','pc_context':0,
                 'exact_pc_weights':{'libfmodex.so':2}}])
            config={'profile':str(profile/'profile.json'),'profile_gate_output':'gate.json',
                'libraries':[{'name':'libfmodex.so'},{'name':'libsr_guest_support.so'}],
                'native_image_for_component':{'libfmodex.so':'libfmodex.so',
                                             'libsr_guest_support.so':'libfmodex.so'}}
            row={'isa':'A32','encoding':'010180e0','guest_pc':0x14001000,
                 'peephole':{'rules':['R7_shift_operands']}}
            for name in ('libfmodex.so','libsr_guest_support.so'):
                (root/'emit'/name).mkdir(parents=True)
            write_gzip_jsonl(root/'emit/libfmodex.so/sr-map.jsonl.gz',[row,row])
            support=root/'emit/libsr_guest_support.so/sr-map.jsonl.gz'
            write_gzip_jsonl(support,[])
            with self.assertRaisesRegex(InputError,'frozen native-image profile'):
                verify_profile(root,config,'emit')
            write_gzip_jsonl(support,[{**row,'guest_pc':0x16001000}])
            result=verify_profile(root,config,'emit')
            self.assertEqual(result['exact_pc'],{'numerator':2,'denominator':2})
            # A reused guest PC in two owners counts once; a different source
            # at that PC cannot establish the same profile contract.
            write_gzip_jsonl(support,[{**row,'encoding':'020180e0'}])
            with self.assertRaisesRegex(InputError,'shared native PC source'):
                verify_profile(root,config,'emit')
