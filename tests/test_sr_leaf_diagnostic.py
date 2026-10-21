"""Local-pool binding executes exact constants and rejects external targets."""
from pathlib import Path
from dataclasses import replace
import subprocess
import tempfile
import unittest

from armport.sr_target_exec import (AssembledTemplate,NativeTargetExecutor,
    build_native_executor,deterministic_selftest_state)
from tools.sr_leaf_diagnostic import bind_leaf
from tools.sr_engine_leaf_replay import assemble, validate_leaf_entry


class LeafDiagnosticTests(unittest.TestCase):
    def test_full_leaf_replay_observes_exact_pending_status_at_native_return(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root/'input.s'
            executor = NativeTargetExecutor(build_native_executor(root/'exec.so'))
            for pending in (False, True):
                # A completed eager image and a pending live overflow must
                # have the same architectural snapshot at the runtime boundary.
                body = ('mrs x11, fpsr\norr w11, w11, #4\nmsr fpsr, x11\n'
                        'mov w11, #1\nstr w11, [x15, #12]' if pending else
                        'ldr w11, [x15]\norr w11, w11, #4\nstr w11, [x15]\nmsr fpsr, xzr')
                source.write_text('.text\n.global sr_f_10001000\n.type sr_f_10001000,%function\n'
                                  'sr_f_10001000:\n'+body+'\nret\n.size sr_f_10001000,.-sr_f_10001000\n')
                template = assemble(source, root, False)
                states = [replace(deterministic_selftest_state(i), fpscr=0x60000000|initial)
                          for i,initial in enumerate((0,0x80,0x0800009f))]
                observations = executor.execute(template, states, guest_pc=0x10001000,
                                                guest_instruction_size=4)
                for state, actual in zip(states, observations, strict=True):
                    self.assertEqual(actual.outcome, 1)
                    self.assertEqual(actual.fpscr, state.fpscr|4)
                    self.assertEqual(actual.nzcv, state.nzcv)
                    self.assertEqual(actual.core[:15], state.core)
                    self.assertEqual(actual.vectors, state.vectors)

    def test_leaf_replay_rejects_wrong_owner_before_execution(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)/'leaf.s'
            path.write_text('sr_f_10001000:\nret\n')
            validate_leaf_entry(path, 0x10001000)
            with self.assertRaisesRegex(ValueError, 'SR_LEAF_BINDING'):
                validate_leaf_entry(path, 0x10002000)
            path.write_text('sr_f_10001000:\nret\nsr_f_10002000:\nret\n')
            with self.assertRaisesRegex(ValueError, 'SR_LEAF_BINDING'):
                validate_leaf_entry(path, 0x10001000)

    def test_page_relative_literal_pools_execute_with_exact_values(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            source=root/'leaf.s';obj=root/'leaf.o'
            source.write_text('''.text
.global sr_f_probe
.type sr_f_probe,%function
sr_f_probe:
adrp x16,.Ldata
ldr x11,[x16,:lo12:.Ldata]
mov w0,w11
ret
.p2align 4
.Ldata:
.quad 0x12345678
.quad 0
''')
            subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],check=True,capture_output=True)
            code,sites=bind_leaf(obj,root/'leaf.elf',policy=False)
            self.assertEqual(sites,[])
            executor=NativeTargetExecutor(build_native_executor(root/'exec.so'))
            state=deterministic_selftest_state(0)
            actual=executor.execute(AssembledTemplate(code,len(code)),[state],
                guest_pc=0x10001000,guest_instruction_size=4)[0]
            self.assertEqual(actual.outcome,1)
            self.assertEqual(actual.core[0],0x12345678)
            self.assertEqual(actual.core[1:15],state.core[1:])
            self.assertEqual((actual.vectors,actual.nzcv,actual.fpscr),(state.vectors,state.nzcv,state.fpscr))

    def test_external_calls_and_nonliteral_address_targets_fail_closed(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            for body in ('bl foreign\nret', 'adrp x16,sr_f_probe\nret'):
                source=root/'leaf.s';obj=root/'leaf.o'
                source.write_text('.text\n.global sr_f_probe\n.type sr_f_probe,%function\nsr_f_probe:\n'+body+'\n')
                subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],check=True,capture_output=True)
                with self.assertRaisesRegex(ValueError,'unsupported external or nonliteral'):
                    bind_leaf(obj,root/'leaf.elf')
