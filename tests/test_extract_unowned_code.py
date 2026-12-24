"""Code that a data-flow or symbol proof alone would leave untranslated."""

import unittest
from types import SimpleNamespace

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs, arm
import capstone

from armport.extract_code_pointers import recover_code_pointer_states
from armport.extract_got_calls import got_indexed_noreturn_calls
from armport.extract_models import _Entry, _Symbol
from armport.extract_walk import CandidateWalk
from armport.sr_program import a32_branch

BASE = 0x1000
GOT = 0x9000


def word(value):
    return value.to_bytes(4, "little")


class _Section(dict):
    name = ".text"

    def __init__(self, data):
        super().__init__(sh_addr=BASE, sh_size=len(data))
        self._data = data

    def data(self):
        return self._data


class _Elf:
    def __init__(self, data, got=GOT):
        self.section = _Section(data)
        self.got = got

    def get_section(self, _index):
        return self.section

    def iter_sections(self):
        return iter(())

    def get_section_by_name(self, name):
        if name != ".dynamic" or self.got is None:
            return None
        tag = SimpleNamespace(entry=SimpleNamespace(d_tag="DT_PLTGOT", d_val=self.got))
        return SimpleNamespace(iter_tags=lambda: iter((tag,)))


def symbol(address, size, thumb, seeds=("arm_exidx",), **more):
    return _Symbol(f"f_{address:x}", 1, address, size, thumb, False,
                   identity_source="hidden", seed_sources=seeds, **more)


class CodePointerStateTests(unittest.TestCase):
    """LDR r4,[pc] / ADD r4,rX,r4 forms a pointer to an unwind entry at BASE+0x40."""

    def recover(self, middle, add, literal, got=GOT):
        body = bytearray(0x60)
        code = [0xE59F4018, *middle, add]  # LDR r4,[pc,#0x18] reads BASE+0x20
        for index, value in enumerate(code):
            body[index * 4:index * 4 + 4] = word(value)
        body[0x20:0x24] = word(literal & 0xFFFFFFFF)
        caller, callback = symbol(BASE, 0x40, False), symbol(BASE + 0x40, 0x20, None)
        candidates = {(1, item.address): item for item in (caller, callback)}
        found = recover_code_pointer_states(
            elf=_Elf(bytes(body), got), candidates=candidates, ranged=[caller, callback])
        return found, callback.thumb, callback.seed_sources

    def test_got_relative_pointer_gives_the_entry_its_low_bit(self):
        add = 0xE08C4004  # ADD r4, ip, r4
        for bit in (0, 1):
            found, thumb, seeds = self.recover([], add, BASE + 0x40 + bit - GOT)
            self.assertEqual((found, thumb), (1, bool(bit)))
            self.assertIn("got_relative_a32_code_pointer", seeds)

    def test_pc_relative_pointer_uses_the_add_address(self):
        found, thumb, seeds = self.recover([], 0xE08F4004, 0x40 - (4 + 8))
        self.assertEqual((found, thumb), (1, False))
        self.assertIn("pc_relative_a32_code_pointer", seeds)

    def test_register_must_survive_until_the_add(self):
        literal = BASE + 0x40 - GOT
        add = 0xE08C4004
        self.assertEqual(self.recover([0xE12FFF35], add, literal)[0], 1)  # BLX r5 keeps r4
        self.assertEqual(self.recover([0xE1A0E00F, 0xE594F000], add, literal)[0], 1)
        for clobber in (0xE3A04000, 0xEA000000, 0xE12FFF1E, 0xE594F000, 0xE8BD0010):
            with self.subTest(hex(clobber)):
                self.assertEqual(self.recover([clobber], add, literal)[0], 0)

    def test_near_misses_name_no_entry(self):
        add = 0xE08C4004
        self.assertEqual(self.recover([], add, BASE + 0x44 - GOT)[0], 0)
        self.assertEqual(self.recover([], add, BASE + 0x40 - GOT, got=None)[0], 0)


class GotIndexedNoreturnTests(unittest.TestCase):
    def find(self, name="__stack_chk_fail", roots=(), first=0xE59F3004):
        # LDR r3,[pc,#4]; MOV lr,pc; LDR pc,[r4,r3]; literal
        body = b"".join(map(word, (first, 0xE1A0E00F, 0xE794F003, 0x24)))
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        entries = [_Entry(i.address, 4, "instruction", "arm", i)
                   for i in decoder.disasm(body[:12], BASE)]
        slot = SimpleNamespace(type_name="R_ARM_GLOB_DAT", symbol_type="STT_FUNC", symbol=name)
        return got_indexed_noreturn_calls(
            entries=entries, roots=set(roots), body=body, start=BASE, relocations={GOT + 0x24: slot},
            got=GOT, capstone=capstone, arm_const=arm)

    def test_slot_follows_from_the_literal_without_the_base_register(self):
        self.assertEqual(self.find()[BASE + 8]["symbol"], "__stack_chk_fail")

    def test_returning_import_entry_and_other_producer_are_not_calls(self):
        self.assertEqual(self.find(name="memcpy"), {})
        self.assertEqual(self.find(roots=[BASE + 4]), {})
        self.assertEqual(self.find(first=0xE3A03024), {})


class EqualLinkCallTests(unittest.TestCase):
    """Two branches to one target with one return address, as hand patches write them."""

    TARGET = BASE + 0x100

    def walk(self, second_target=TARGET, extra=0xE12FFF1E, first=0xE28FE010):
        def branch(at, to):
            return int.from_bytes(a32_branch(at, to), "little")
        code = [
            0xE3500000,                              # 00 cmp r0,#0
            0x1A000003,                              # 04 bne 0x18
            first,                                   # 08 add lr,pc,#0x10 -> 0x20
            branch(BASE + 0xC, self.TARGET),         # 0c b X
            0xE1A00000, 0xE1A00000,                  # 10 unreached
            0xE28FE000,                              # 18 add lr,pc,#0 -> 0x20
            branch(BASE + 0x1C, second_target),      # 1c b X
            extra,                                   # 20 bx lr
        ]
        body = b"".join(map(word, code)) + bytes(0x100)
        return CandidateWalk(
            elf=_Elf(body), symbol=symbol(BASE, 0x24, False), mappings=[], relocations={},
            address_relocations={}, address_names={}, capstone=capstone, arm_const=arm,
            executable_sections=[(1, BASE, BASE + len(body), ".text")], symbol_by_address={},
        ).run()

    def test_first_pair_enters_the_equal_call(self):
        result = self.walk()
        self.assertEqual(result.evidence["equal_link_branches"], [{
            "instruction_offset": 0xC, "target_offset": 0x18, "return_instruction_offset": 0x20,
            "proof": "same_a32_link_value_and_branch_target"}])
        self.assertEqual([item["branch_instruction_offset"]
                          for item in result.evidence["direct_call_idioms"]], [0x1C])
        self.assertEqual(result.evidence["control_exit_summary"]["return_instruction_offsets"], [0x20])
        self.assertIn((self.TARGET, "a32_pc_to_lr_direct_call"),
                      {(item.address, item.source) for item in result.targets})

    def test_different_target_or_return_address_is_not_equal(self):
        for change in ({"second_target": self.TARGET + 4}, {"first": 0xE28FE00C}):
            with self.subTest(change):
                self.assertNotIn("equal_link_branches", self.walk(**change).evidence)

    def test_loader_branch_encoding(self):
        for source, target in ((0xC, 0x18), (0x40, 0x8)):
            decoded = next(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(a32_branch(source, target), source))
            self.assertEqual((decoded.mnemonic, int(decoded.op_str[1:], 0)), ("b", target))


if __name__ == "__main__":
    unittest.main()


class ConstantsAfterNoreturnTests(unittest.TestCase):
    """The assumed end of a function can lie past others that only a pointer names."""

    ABORT = BASE + 0x80

    def walk(self, *tail):
        code = [
            0xE92D4010,                              # 00 push {r4, lr}
            0xE59F0004,                              # 04 ldr r0, [pc, #4] (10)
            0xEB00001C,                              # 08 bl abort
            0xE1A00000,                              # 0c nop, never reached
            0x00012345,                              # 10 the constant
            *tail,
        ]
        size = len(code) * 4
        body = b"".join(map(word, code)).ljust(0x100, b"\0")
        return CandidateWalk(
            elf=_Elf(body), symbol=symbol(BASE, size, False), mappings=[], relocations={},
            address_relocations={}, address_names={}, capstone=capstone, arm_const=arm,
            executable_sections=[(1, BASE, BASE + len(body), ".text")], symbol_by_address={},
            known_noreturn_addresses={self.ABORT},
        ).run()

    def regions(self, *tail):
        return [(item["offset"], item["size"], item["kind"])
                for item in self.walk(*tail).evidence["regions"] if item["offset"] >= 0x14]

    def test_leftover_constants_are_data(self):
        self.assertEqual(self.regions(0x00054321, 0x00000007), [(0x14, 8, "data")])

    def test_a_following_function_is_left_unexplained(self):
        for prologue in (0xE92D4038, 0xE92D5FF0, 0xE52DE004, 0xE52DB004):
            with self.subTest(hex(prologue)):
                self.assertEqual(self.regions(0x00054321, prologue, 0xE12FFF1E),
                                 [(0x14, 4, "data"), (0x18, 8, "unexplained")])
                self.assertEqual(self.regions(prologue, 0xE12FFF1E), [(0x14, 8, "unexplained")])
