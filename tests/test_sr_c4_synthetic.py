"""SR-C4 synthetic gate support: extractor roots, ownership fill, B1, comparison."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.extract_decode import _decode_reachable
from armport.extract_elf import _load_dependencies
from armport.extract_models import _Symbol
from armport.ownership import _interfunction_alignment_evidence
from armport.sr_c4_synthetic import compare_logs, decode_log
from armport.sr_contract import get_sr_contract
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import EmitLibrary, _Resolver
from armport.sr_template_core import TemplateInstance
from tests.helpers import write_arm_elf
from tests.test_sr_function import BASE, _function, _word


def _decode(raw: bytes, *, unwind=None):
    cs, arm, types = _load_dependencies()
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "fixture.o"
        write_arm_elf(path, text=raw)
        with path.open("rb") as handle:
            return _decode_reachable(
                elf=types[0](handle),
                symbol=_Symbol("fn", 1, 0, len(raw), False, False, unwind=unwind),
                mappings=[], relocations={}, address_relocations={}, address_names={},
                capstone=cs, arm_const=arm,
                executable_sections=[(1, 0, len(raw), ".text")], symbol_by_address={},
            )


class LandingPadRootTests(unittest.TestCase):
    # bx lr; then a landing pad nothing branches to: mov r0, #1; bx lr
    RAW = bytes.fromhex("1eff2fe1" "0100a0e3" "1eff2fe1")

    def test_pad_after_return_is_unexplained_without_lsda(self) -> None:
        decoded = _decode(self.RAW)
        self.assertIn("unexplained range", decoded.error or "")

    def test_lsda_pad_is_a_control_flow_root(self) -> None:
        decoded = _decode(self.RAW, unwind={"kind": "extab", "landing_pads": [4]})
        self.assertIsNone(decoded.error)
        self.assertIn({"evidence": "lsda_landing_pad", "kind": "code", "offset": 4, "size": 8},
                      decoded.evidence["regions"])

    def test_pad_outside_the_candidate_fails_closed(self) -> None:
        decoded = _decode(self.RAW, unwind={"kind": "extab", "landing_pads": [4, 0x40]})
        self.assertIn("landing pad 0x40 is outside the candidate range", decoded.error or "")


class IpTailCallTests(unittest.TestCase):
    def test_bx_ip_is_a_terminal_indirect_tail_call(self) -> None:
        decoded = _decode(bytes.fromhex("00c090e5" "1cff2fe1"))  # ldr ip, [r0]; bx ip
        self.assertIsNone(decoded.error)
        self.assertEqual(decoded.evidence["terminal_indirect_branches"], [
            {"instruction_offset": 4, "target_register": "r12",
             "proof": "terminal_aapcs_ip_register"}])

    def test_bx_lr_after_ip_is_unchanged(self) -> None:
        decoded = _decode(bytes.fromhex("00c090e5" "1eff2fe1"))
        self.assertIsNone(decoded.error)
        self.assertEqual(decoded.evidence.get("terminal_indirect_branches", []), [])


class LldFillTests(unittest.TestCase):
    def test_lld_trap_fill_is_alignment(self) -> None:
        self.assertEqual(_interfunction_alignment_evidence(bytes.fromhex("d4d4")),
                         "lld_trap_linker_interfunction_alignment")
        self.assertIsNone(_interfunction_alignment_evidence(bytes.fromhex("d4d5")))


class FallthroughCallTests(unittest.TestCase):
    """bl to the next instruction where that is another function's entry."""

    def _emit(self, words: list[int]):
        fn0 = _function(0, 0x1000, words)
        fn1 = _function(1, 0x1000 + 4 * len(words), [0xE12FFF1E], returns={0x1000 + 4 * len(words)})
        library = EmitLibrary("libMBExpMobile.so", Path("x"), Path("x"), Path("x"), BASE)
        resolver = _Resolver(library, [fn0, fn1], {}, {})
        resolver.build()
        contract = get_sr_contract()
        census = {}
        for pc in fn0.pcs:
            census[("A32", pc.encoding.hex(), None)] = {
                "instance_key": {"isa": "A32", "encoding": pc.encoding.hex(), "it_cond": None},
                "form_key": {"base_mnemonic": "bl" if pc.encoding[3] == 0xEB else "mov"},
            }
        emitter = FunctionEmitter(resolver, fn0, census, product_registry(), contract)
        return emitter, fn0

    def test_elided_call_leaving_the_packet_is_a_real_call(self) -> None:
        emitter, fn0 = self._emit([0xE1A00000, 0xEBFFFFFF])  # nop; bl 0x1008 (next = fn1)
        lines, record = emitter.emit_pc(fn0.pcs[1], BASE + 0x1004)
        self.assertEqual(record["transfer"], "call_fallthrough_entry")
        self.assertEqual(lines[-1], "bl sr_f_10001008")

    def test_elided_branch_inside_the_packet_stays_elided(self) -> None:
        emitter, fn0 = self._emit([0xEBFFFFFF, 0xE1A00000])  # bl 0x1004 (own nop); nop
        lines, record = emitter.emit_pc(fn0.pcs[0], BASE + 0x1000)
        self.assertEqual(record["transfer"], "elided")
        self.assertFalse(any(line.startswith("bl ") for line in lines))


class CompareTests(unittest.TestCase):
    @staticmethod
    def _record(values, *, status="OK", **extra):
        raw = b"".join(_word(item) for record in values for item in record)
        return {"status": status, "log_hex": raw.hex(), "return_value": 7, **extra}

    def test_identical_logs_pass(self) -> None:
        log = [(0, 1, 0x53524334), (1, 25, 7)]
        reference = self._record(log, fixture_sha256="a", fmodex_sha256="b")
        report = compare_logs(reference, self._record(log), fixture_sha256="a", fmodex_sha256="b")
        self.assertEqual(report["decision"], "PASS")

    def test_first_difference_and_digests_are_reported(self) -> None:
        reference = self._record([(0, 1, 1), (1, 2, 2)], fixture_sha256="x", fmodex_sha256="b")
        translated = self._record([(0, 1, 1), (1, 2, 3)])
        report = compare_logs(reference, translated, fixture_sha256="a", fmodex_sha256="b")
        self.assertEqual(report["failed_checks"], ["reference_fixture_digest", "log"])
        self.assertEqual(report["first_difference"]["index"], 1)

    def test_truncated_log_is_a_difference(self) -> None:
        reference = self._record([(0, 1, 1), (1, 2, 2)], fixture_sha256="a", fmodex_sha256="b")
        report = compare_logs(reference, self._record([(0, 1, 1)]),
                              fixture_sha256="a", fmodex_sha256="b")
        self.assertEqual(report["first_difference"]["index"], 1)

    def test_partial_record_is_rejected(self) -> None:
        with self.assertRaises(Exception):
            decode_log("00" * 13)


if __name__ == "__main__":
    unittest.main()
