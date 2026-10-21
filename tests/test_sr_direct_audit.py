import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from sr_direct_audit import audit  # noqa: E402

HOOK = '''
0000000000000000 <_ZN7builtin17performance_fixes12_GLOBAL__N_16run_opEjjjj>:
       0:      	adrp	x8, 0x0 <_ZN7builtin17performance_fixes12_GLOBAL__N_16run_opEjjjj>
		0000000000000000:  R_AARCH64_ADR_PREL_PG_HI21	.bss
       4:      	add	x8, x8, #0
		0000000000000004:  R_AARCH64_ADD_ABS_LO12_NC	.bss
       8:      	ldr	x9, [x8, #16]
       c:      	ldrb	w9, [x9]
      10:      	cbz	w9, 0x20 <_ZN7builtin17performance_fixes12_GLOBAL__N_16run_opEjjjj+0x20>
      14:      	ldr	x4, [x8, #40]
      18:      	br	x4
      20:      	ldr	x9, [x8]
      28:      	ldr	w8, [x9, w0, uxtw]
      30:      	madd	w11, w11, w12, w8
      7c:      	ldrh	w17, [x14, x12, lsl #1]
      84:      	br	x16
      a4:      	ubfx	x14, x13, #24, #8
      b0:      	csel	w0, w1, w2, ne
      b4:      	stp	x29, x30, [sp, #-16]!
      b8:      	ret
'''


def with_line(line):
    return HOOK + line + '\n'


class DirectAuditTests(unittest.TestCase):
    def test_integer_only_tail_calling_hook_passes(self):
        self.assertEqual(audit(HOOK), [])

    def test_calls_out_are_rejected(self):
        self.assertTrue(audit(with_line('      bc:      \tbl\t0x0 <memcpy>')))
        self.assertTrue(audit(with_line('      bc:      \tblr\tx8')))
        relocated = '      bc:      \tb\t0x0 <helper>\n\t\t00000000000000bc:  R_AARCH64_JUMP26\thelper'
        self.assertIn('call out', audit(with_line(relocated))[0])

    def test_contract_registers_are_rejected(self):
        for line in ('mov\tx10, x0', 'add\tw15, w15, #1', 'ldr\tx0, [x15, #48]', 'mov\tx18, x1',
                     'fmov\td4, x13', 'movi\tv5.16b, #0xa5', 'ldr\tq4, [sp]', 'mov\tv4.d[1], x1',
                     'ldr\ts0, [x1]'):
            with self.subTest(line=line):
                self.assertTrue(audit(with_line('      bc:      \t' + line)))

    def test_system_registers_are_rejected(self):
        self.assertTrue(audit(with_line('      bc:      \tmsr\tfpcr, x1')))
        self.assertTrue(audit(with_line('      bc:      \tmrs\tx1, tpidr_el0')))
        self.assertTrue(audit(with_line('      bc:      \tsvc\t#0')))

    def test_empty_section_is_rejected(self):
        self.assertEqual(audit(''), ['no direct hook code'])


if __name__ == '__main__':
    unittest.main()
