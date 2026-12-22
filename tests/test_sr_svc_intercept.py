from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_decode import decode
from armport.sr_function_abi import _INPUT_HEADER, _INTERCEPT
from tools.sr_function_svc_canary import cases, case_batch, condition_passes


class SrSvcInterceptTests(unittest.TestCase):
    def test_native_predicate_canary_covers_both_outcomes_and_unconditional_shapes(self):
        rows = cases()
        self.assertEqual(len(rows),31)
        for condition in range(14):
            selected = [row for row in rows if row[1] == condition]
            self.assertEqual({row[3] for row in selected},{False,True})
            for _,_,flags,passes in selected:
                self.assertEqual(condition_passes(condition,flags),passes)
        self.assertEqual(len([r for r in rows if r[1] == 14]),2)
        self.assertEqual(len([r for r in rows if r[1] is None]),1)

    def test_native_control_and_svc_input_differ_only_at_owned_instruction_and_intercept(self):
        for index,(_,condition,flags,_) in enumerate(cases()):
            with self.subTest(condition=condition,flags=flags):
                control = case_batch(index,condition,flags,control=True)
                intercepted = case_batch(index,condition,flags,control=False)
                a,b = _INPUT_HEADER.unpack_from(control),_INPUT_HEADER.unpack_from(intercepted)
                self.assertEqual((a[7],a[8],a[12]),(b[7],b[8],8))
                self.assertEqual((a[14],b[14]),(1,2))
                svc = _INTERCEPT.unpack_from(intercepted,b[19]+16)
                self.assertEqual((svc[1],svc[2]),(2 if condition is None else 1,3))
                # A sentinel page precedes the function page in canonical order.
                guest = 0x14001000
                code_offset = b[21]+4096
                size = 2 if condition is None else 4
                site_offset = 4 if condition is None else 12
                instruction = decode('T16' if condition is None else 'A32',
                                     intercepted[code_offset+site_offset:code_offset+site_offset+size],
                                     guest+site_offset)
                self.assertEqual(instruction.mnemonic,'svc')
                self.assertEqual(svc[0],guest+site_offset)

    def test_predicate_setup_bytes_are_independently_assembled(self):
        assembler,objcopy = shutil.which('arm-linux-gnueabihf-as'),shutil.which('arm-linux-gnueabihf-objcopy')
        if assembler is None or objcopy is None:
            self.skipTest('ARM assembler unavailable')
        with tempfile.TemporaryDirectory(prefix='sr-svc-source-') as raw:
            obj,code = Path(raw)/'source.o',Path(raw)/'source.bin'
            assembly = '.syntax unified\n.arch armv7-a\n.arm\nmov r0,#0xf0000000\nmsr APSR_nzcvq,r0\nsvclo #0x123\nbx lr\n'
            subprocess.run([assembler,'-o',str(obj),'-'],input=assembly,text=True,check=True,capture_output=True)
            subprocess.run([objcopy,'-O','binary',str(obj),str(code)],check=True,capture_output=True)
            self.assertEqual(code.read_bytes(),b''.join(word.to_bytes(4,'little') for word in
                (0xe3a0020f,0xe128f000,0x3f000123,0xe12fff1e)))

    def test_native_svc_traps_preserve_all_conditions_and_fail_closed(self):
        compiler = shutil.which('gcc')
        if compiler is None:
            self.skipTest('native C compiler unavailable')
        fixture = Path(__file__).parent / 'fixtures/sr_function_svc_intercept_test.c'
        with tempfile.TemporaryDirectory(prefix='sr-svc-') as raw:
            output = Path(raw) / 'svc-test'
            subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(fixture), '-o', str(output)], check=True, capture_output=True)
            result = subprocess.run([str(output)], check=True, capture_output=True, text=True)
            self.assertIn('svc_intercept=PASS a32=60 thumb=256 predicates=240 rejected=9', result.stdout)
