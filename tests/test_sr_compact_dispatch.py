import unittest

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, arm64_const

from armport.sr_jump_tables import balanced_jump_dispatch
from armport.sr_target_exec import assemble_template
from armport.sr_template_core import TemplateResult


class CompactDispatchTests(unittest.TestCase):
    def _assemble(self, targets):
        lines = list(balanced_jump_dispatch(targets, prefix='.Lcompact', failure='.Lbad', compact=True))
        for i, (_, rva) in enumerate(sorted(set(targets))):
            lines.extend((f'.Lg_{rva:08x}:', f'movz w0, #{i}', 'b .Ldone'))
        # Rejection has a visible result, allowing edge inputs to be checked
        # without relying on the emulator's interpretation of a BRK payload.
        lines.extend(('.Lbad:', 'movn w0, #0', '.Ldone:'))
        return lines, assemble_template(TemplateResult(lines=tuple(lines)))

    def _run(self, assembled, target, flags):
        emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        emulator.mem_map(0x10000, (len(assembled.code)+4095) & ~4095)
        emulator.mem_write(0x10000, assembled.code)
        emulator.reg_write(arm64_const.UC_ARM64_REG_W16, target)
        emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, flags << 28)
        emulator.emu_start(0x10000, 0x10000+assembled.template_size, count=250)
        self.assertEqual(emulator.reg_read(arm64_const.UC_ARM64_REG_PC), 0x10000+assembled.template_size)
        self.assertEqual(emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV), flags << 28)
        return emulator.reg_read(arm64_const.UC_ARM64_REG_W0)

    def test_dense_affine_holes_isa_and_address_edges_preserve_flags(self):
        for base in (0x10001000, 0x7fffffc0, 0xfffffe00):
            for thumb, stride in ((False, 4), (True, 2), (True, 16)):
                targets = [(base+i*stride+int(thumb), 0x1000+i*4) for i in range(24) if i != 11]
                lines, assembled = self._assemble(targets)
                self.assertTrue(any('_dense_' in line for line in lines))
                self.assertFalse(any(line.startswith(('cmp ', 'subs ', 'msr ', 'mrs ')) for line in lines))
                for i, (target, _) in enumerate(targets):
                    self.assertEqual(self._run(assembled, target, i % 16), i)
                bad = [(targets[0][0]-stride) & 0xffffffff,
                       (targets[-1][0]+stride) & 0xffffffff,
                       targets[0][0] ^ 1, base+11*stride+int(thumb),
                       0, 0xffffffff]
                valid = dict((target, i) for i, (target, _) in enumerate(targets))
                for i, target in enumerate(bad):
                    self.assertEqual(self._run(assembled, target, i), valid.get(target, 0xffffffff))

    def test_sparse_sets_can_have_compact_dense_islands(self):
        targets = [(0x10001000+i*4, 0x1000+i*4) for i in range(20)]
        targets += [(0x30001000+i*4, 0x2000+i*4) for i in range(20)]
        lines, assembled = self._assemble(targets)
        self.assertGreaterEqual(sum(line.startswith('adr x14,') for line in lines), 2)
        for i, (target, _) in enumerate(targets):
            self.assertEqual(self._run(assembled, target, i % 16), i)
        self.assertEqual(self._run(assembled, 0x20001000, 15), 0xffffffff)

    def test_large_tables_fit_branches_and_reduce_text(self):
        targets = [(0x10000001+i*4, i*4) for i in range(950)]
        _, assembled = self._assemble(targets)
        ordinary = balanced_jump_dispatch(targets, prefix='.Lordinary', failure='.Lbad')
        self.assertLess(assembled.template_size, 4*len([line for line in ordinary if not line.endswith(':')]))
        for i in (0, 1, 474, 949):
            self.assertEqual(self._run(assembled, targets[i][0], i % 16), i)

    def test_very_sparse_sets_keep_balanced_search(self):
        targets = [(0x10001001+i*0x1001, i*4) for i in range(17)]
        compact = balanced_jump_dispatch(targets, prefix='.Lsparse', failure='.Lbad', compact=True)
        ordinary = balanced_jump_dispatch(targets, prefix='.Lsparse', failure='.Lbad')
        self.assertEqual(compact, ordinary)
