import unittest

from tools.sr_live_thunk_gate import evaluate


class ThunkGateTests(unittest.TestCase):
    def test_native_pc_and_exact_returnsite_required(self):
        plan = dict(native_symbol='sr_thunk_eglSwapBuffers', guest_call_site=4096, guest_lr=4100)
        symbol = dict(native_symbol=plan['native_symbol'], guest_pc=4096, guest_lr=4100,
                      guest_call_site_status='MAPPED_RETURN_SITE')
        report = ('SR-REPORT fatal code=9 name=SR_HANDLE_INVALID reason=native BRK trap detail=0x00000000\n'
                  'SR-REPORT pc guest=unknown isa=unknown source=unknown library=libMBExpMobile.so host-offset=-00000100\n')
        self.assertEqual(evaluate(plan, report, [symbol], 134), [])
        self.assertIn('NATIVE_TRAP_GUEST_PC_INVALID', evaluate(
            plan, report.replace('guest=unknown isa=unknown source=unknown',
                                 'guest=0xd65f03c0 isa=arm source=brk-word'), [symbol], 134))
        self.assertIn('NATIVE_TRAP_DETAIL_INVALID', evaluate(
            plan, report.replace('0x00000000', '0xd65f03c0'), [symbol], 134))
        for field, value in (('guest_pc', 4092), ('guest_lr', 4096),
                             ('native_symbol', 'other'), ('guest_call_site_status', 'NEAREST')):
            with self.subTest(field=field):
                self.assertIn('EXACT_THUNK_OR_CALLSITE_MISSING', evaluate(
                    plan, report, [{**symbol, field: value}], 134))
        self.assertIn('EXPECTED_TRAP_EXIT_MISSING', evaluate(plan, report, [symbol], 0))
        self.assertIn('EXACT_THUNK_OR_CALLSITE_MISSING', evaluate(plan, report, [symbol, symbol], 134))


if __name__ == '__main__':
    unittest.main()
