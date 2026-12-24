"""C# that Mono compiled ahead of time, from its assembly listing to proved code."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import capstone
from capstone import arm
from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.extract_instructions import known_noreturn_call
from armport.extract_models import _Mapping, _Symbol
from armport.extract import _attach_mono_handlers
from armport.extract_mono_aot import Handlers, _clauses, encoded_value, exception_handlers, mono_switch, switch_tables
from armport.extract_walk import CandidateWalk
from armport.mono_aot import MONO_LIBRARY, build_library, discarded_loads, literal_words, relocatable_listing

# A method with a three-case switch, one that ends by raising, one with a
# finally and a catch handler, a linkage entry, a trampoline table and helpers.
LISTING = """
.text 0
\t.globl methods
\t.type methods,#function
methods:
\t.type Game_Switch,#function
Game_Switch:
\t.long 0xe1a0c00d, 0xe92d5800, 0xe24dd008
\t.long 0xe3560003, 0x2a00000a
\t.long 0xe1a01106, 0xe59f0000, 0xea000000
\t.long slots + 8 - (Game_Switch + 44)
\t.long 0xe79f0000, 0xe0800001, 0xe5900000, 0xe1a0f000
\t.long 0xe3a00001, 0xe3a00002, 0xe3a00003
\t.long 0xe28dd008, 0xe89da800
\t.size Game_Switch,.-Game_Switch
\t.type Game_Throw,#function
Game_Throw:
\t.long 0xe1a0100e, 0xe59f0000
\tbl plt__jit_icall_mono_arch_throw_corlib_exception
\t.long 0x01000123
\t.size Game_Throw,.-Game_Throw
\t.type Game_Guard,#function
Game_Guard:
\t.long 0xe1a0c00d, 0xe92d5900, 0xe24dd018, 0xe1a0b00d
\t.long 0xe28fe004, 0xe510f02c, 0x00000000
\t.long 0xeb000000, 0xea000002
\t.long 0xe58be008, 0xe59bc008, 0xe1a0f00c
\t.long 0xe28bd018, 0xe89da900
\t.long 0xe3a00001, 0xeafffffb
\t.size Game_Guard,.-Game_Guard
\t.globl methods_end
\t.type methods_end,#function
methods_end:
.text 1
\t.globl method_addresses
\t.type method_addresses,#object
method_addresses:
\t.long Game_Switch, Game_Throw, Game_Guard
.text 1
\t.globl shared_trampoline
\t.type shared_trampoline,#function
shared_trampoline:
\t.long 0xe1a0400d, 0xe89d5fff, 0xe28dd038, 0xe12fff1e, 0xead11678
\t.size shared_trampoline,.-shared_trampoline
\t.globl shared_value_trampoline
\t.type shared_value_trampoline,#function
shared_value_trampoline:
\t.long 0xe1a0400d, 0xe89d5fff, 0xe1a0000c, 0xe28dd038, 0xe12fff1e, 0xead11678
\t.size shared_value_trampoline,.-shared_value_trampoline
\t.globl shared_trampoline_p
\t.type shared_trampoline_p,#object
shared_trampoline_p:
\t.long 0
\t.globl restore_context
\t.type restore_context,#function
restore_context:
\t.long 0xe590c000, 0xe580c048, 0xe590c008, 0xe580c040, 0xe590c004, 0xe580c038, 0xe280c00c, 0xe89cffff, 0xe6000010
\t.size restore_context,.-restore_context
\t.globl restore_context_p
\t.type restore_context_p,#object
restore_context_p:
\t.long 0
\t.globl specific_trampolines
\t.type specific_trampolines,#function
specific_trampolines:
\t.long 0xe92d5fff, 0xe59f1004, 0xe79f1001, 0xe12fff31, 0x100
\t.long 0xe92d5fff, 0xe59f1004, 0xe79f1001, 0xe12fff31, 0x100
\t.globl imt_thunks
\t.type imt_thunks,#function
imt_thunks:
\t.long 0xe92d0007, 0xe58d0008, 0xe8bd8003
\t.globl method_offsets
\t.type method_offsets,#object
method_offsets:
\t.long Game_Switch - methods, 0xffffffff, Game_Guard - methods
\t.globl ex_info
\t.type ex_info,#object
ex_info:
\t.byte 0,0,0, 64,6,1,2, 2,0,0,16,32,36, 0,0,1,3,0,16,32,56
\t.align 2
\t.globl ex_info_offsets
\t.type ex_info_offsets,#object
ex_info_offsets:
\t.long 0,0,3
\t.globl got_info
\t.type got_info,#object
got_info:
\t.byte 12,0, 17,0,1, 8,3,52,56,60
\t.align 2
\t.globl got_info_offsets
\t.type got_info_offsets,#object
got_info_offsets:
\t.long 0,2,5
\t.globl mono_aot_version
\t.type mono_aot_version,#object
mono_aot_version:
\t.string "VERSION"
\t.align 2
\t.globl plt
\t.type plt,#object
plt:
\t.type plt__jit_icall_mono_arch_throw_corlib_exception,#function
plt__jit_icall_mono_arch_throw_corlib_exception:
\t.long 0xe59fc000, 0xe79ff00c, 0x100, 0x20
\t.size plt__jit_icall_mono_arch_throw_corlib_exception,.-plt__jit_icall_mono_arch_throw_corlib_exception
\t.globl plt_end
\t.type plt_end,#function
plt_end:
.data
\t.globl mono_aot_file_info
\t.type mono_aot_file_info,#object
mono_aot_file_info:
\t.long 3,16,1,3,2,0,1,0,0,0,20,0,12
.bss
\t.local slots
\t.type slots,#object
\t.type mono_aot_Game_got,#object
mono_aot_Game_got:
slots:
\t.skip 16
"""

MONO = """
.globl mono_aot_register_module, mono_jit_set_aot_only
.type mono_aot_register_module,%function
.type mono_jit_set_aot_only,%function
mono_aot_register_module:
mono_jit_set_aot_only:
bx lr
"""

SWITCH, THROW, GUARD, STUB = "Game_Switch", "Game_Throw", "Game_Guard", "plt__jit_icall_mono_arch_throw_corlib_exception"


@unittest.skipUnless(shutil.which("arm-linux-gnueabihf-as"), "needs the ARM assembler")
class CompiledLibraryTests(unittest.TestCase):
    def build(self, version="66"):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        listing, output, mono = folder / "Game.s", folder / "libcsharp.so", folder / MONO_LIBRARY
        listing.write_text(LISTING.replace("VERSION", version))
        for command in (("as", "-o", f"{mono}.o"), ("ld", "-shared", "-soname", MONO_LIBRARY, f"{mono}.o", "-o", mono)):
            subprocess.run([f"arm-linux-gnueabihf-{command[0]}", *map(str, command[1:])], check=True,
                           input=MONO.encode() if command[0] == "as" else None)
        self.summary = build_library({"Game": listing}, mono, output)
        stream = output.open("rb")
        self.addCleanup(stream.close)
        elf = ELFFile(stream)
        self.symbols = {item.name: item for item in elf.get_section_by_name(".symtab").iter_symbols()}
        return elf

    def walk(self, elf, name):
        entry = self.symbols[name]
        index = entry["st_shndx"]
        section = elf.get_section(index)
        start = section["sh_addr"]
        names = {item["st_value"]: key for key, item in self.symbols.items() if item["st_info"]["type"] == "STT_FUNC"}
        mappings = sorted((_Mapping(item["st_value"], item.name[1]) for item in
                           elf.get_section_by_name(".symtab").iter_symbols() if item.name in {"$a", "$d"}),
                          key=lambda item: item.address)
        symbol = _Symbol(name, index, entry["st_value"], entry["st_size"], False, False,
                         identity_source="symtab", seed_sources=("symtab",))
        if symbol.address in exception_handlers(elf):
            _attach_mono_handlers(elf, {(index, symbol.address): symbol}, [])
        return CandidateWalk(
            elf=elf, symbol=symbol,
            mappings=mappings, relocations={}, address_relocations={}, address_names={},
            capstone=capstone, arm_const=arm,
            executable_sections=[(index, start, start + section["sh_size"], ".text")], symbol_by_address=names,
        ).run()

    def test_switch_reaches_every_recorded_case(self):
        elf = self.build()
        result = self.walk(elf, SWITCH)
        self.assertIsNone(result.error)
        table, = result.evidence["jump_tables"]
        self.assertEqual((table["kind"], table["target_offsets"]), ("mono_aot_switch", [52, 56, 60]))
        self.assertEqual(self.summary["functions"], 11)

    def test_other_format_version_proves_no_switch(self):
        elf = self.build("67")
        self.assertEqual(switch_tables(elf), {})
        self.assertIsNotNone(self.walk(elf, SWITCH).error)

    def test_constant_after_a_throw_is_not_code(self):
        result = self.walk(self.build(), THROW)
        self.assertIsNone(result.error)
        self.assertEqual(len([item for item in result.entries if item.kind == "instruction"]), 3)

    def test_linkage_entry_is_a_tail_transfer(self):
        self.assertIsNone(self.walk(self.build(), STUB).error)

    def test_position_labels_are_not_functions(self):
        self.build()
        for name in ("methods", "methods_end", "plt_end", "specific_trampolines", "imt_thunks"):
            self.assertEqual(self.symbols[f"{name}.Game"]["st_info"]["type"], "STT_OBJECT")

    def test_handlers_are_entries_of_their_method(self):
        elf = self.build()
        start = self.symbols[GUARD]["st_value"]
        self.assertEqual(exception_handlers(elf), {start: Handlers((start + 56,), (start + 36,))})
        result = self.walk(elf, GUARD)
        self.assertIsNone(result.error)
        call, = result.evidence["direct_call_idioms"]
        self.assertEqual((call["kind"], call["return_instruction_offset"]), ("a32_inline_word_indirect_load_call", 28))
        self.assertEqual(self.exits(result), {44: "terminal_a32_frame_slot_return"})

    def exits(self, result):
        return {item["instruction_offset"]: item["proof"] for item in result.evidence["terminal_indirect_branches"]}

    def test_runtime_helpers_leave_by_their_own_rules(self):
        elf = self.build()
        for name, expected in {
            "shared_trampoline.Game": {12: "terminal_a32_caller_context_return"},
            "shared_value_trampoline.Game": {16: "terminal_a32_caller_context_return"},
            "specific_trampolines_1.Game": {12: "terminal_a32_linked_jump_with_inline_argument"},
            "imt_thunks_0.Game": {8: "terminal_a32_stored_stack_slot_jump"},
            "restore_context.Game": {28: "exact_mono_a32_restore_context_v1"},
        }.items():
            with self.subTest(name):
                result = self.walk(elf, name)
                self.assertIsNone(result.error)
                self.assertEqual(self.exits(result), expected)


class RecordTests(unittest.TestCase):
    def test_only_discarded_loads_are_null_checks(self):
        load, own, call, use, end = 0xE595E000, 0xE59BE000, 0xEB000000, 0xE1A0000E, 0xE12FFF1E
        for words, found in (((load, 0xE3550000, call), [0]), ((load, 0xE8BD8000), [0]), ((load, use, call), []),
                             ((load, 0x0B000000, use), []), ((own, call), []), ((load, end), []), ((load,), [])):
            with self.subTest([hex(word) for word in words]):
                code = b"".join(word.to_bytes(4, "little") for word in words)
                self.assertEqual(discarded_loads(code, 0x1000, set()), [0x1000 + 4 * index for index in found])
        self.assertEqual(discarded_loads(load.to_bytes(4, "little") * 2, 0x1000, {0x1004}), [])

    def test_encoded_values(self):
        for data, value in ((b"\x7f", 127), (b"\x81\x02", 258), (b"\xc0\x01\x00\x00", 65536),
                            (b"\xff\xff\xff\xff\xfe", 0xFFFFFFFE)):
            with self.subTest(value):
                self.assertEqual(encoded_value(data, 0), (value, len(data)))

    def test_clauses(self):
        filtered = bytes((60, 6, 0, 1, 1, 4, 40, 8, 20, 24))
        self.assertEqual(_clauses(filtered, 0, 0x1000), ({0x1018}, {0x1028}))
        generic = bytes((60, 6, 0, 1, 0, 4, 1, 0xDB, 0, 0, 1, 0, 8, 20, 24))
        for record in (generic, bytes((60, 6, 0, 1, 2, 0, 0, 8, 20, 60)), bytes((60, 6, 0, 1, 3, 0, 0, 8, 20, 24))):
            with self.subTest(record), self.assertRaisesRegex(InputError, "SR_MONO_AOT_CLAUSE"):
                _clauses(record, 0, 0x1000)

    def test_changed_dispatch_is_not_a_switch(self):
        words = [0xE59F0000, 0xEA000000, 0x100, 0xE79F0000, 0xE0800001, 0xE5900000, 0xE1A0F000]
        slot = 0x1000 + 12 + 8 + 0x100

        def prove(code, cases=(0, 4)):
            body = b"".join(word.to_bytes(4, "little") for word in code)
            return mono_switch(address=0x1000 + 24, body=body, start=0x1000, tables={slot: cases})

        self.assertEqual(prove(words)["targets"], [0x1000, 0x1004])
        for index in (0, 1, 2, 3, 4, 5, 6):
            with self.subTest(index):
                self.assertIsNone(prove([word ^ (1 << 16 if at == 4 else 4) if at == index else word
                                         for at, word in enumerate(words)]))
        self.assertIsNone(prove(words, (0, 400)))

    def test_only_throw_helpers_never_return(self):
        for name in ("mono_arch_throw_exception", "mono_arch_rethrow_exception",
                     "native_mono_arm_throw_exception_by_token"):
            self.assertTrue(known_noreturn_call(f"plt__jit_icall_{name}"))
        self.assertFalse(known_noreturn_call("plt__jit_icall_mono_object_new_ptrfree"))

    def test_listing_without_a_method_table_is_refused(self):
        with self.assertRaisesRegex(InputError, "SR_MONO_AOT_LISTING"):
            relocatable_listing(".text\n")

    def test_constants_are_not_read_as_loads(self):
        # The word at 8 looks like another PC-relative load but is a constant.
        code = b"".join(word.to_bytes(4, "little") for word in (0xE59F0000, 0xEA000000, 0xE59F0000, 0, 0))
        self.assertEqual(literal_words(code, 0), {8})

    def decode(self, words, markers, noreturn=()):
        body = b"".join(word.to_bytes(4, "little") for word in words)
        section = type("Section", (), {"data": lambda _: body, "__getitem__": lambda _, key: {
            "sh_addr": 0x1000, "sh_size": len(body)}[key]})()
        elf = SimpleNamespace(get_section=lambda _: section, iter_segments=lambda: (),
                              get_section_by_name=lambda _: None)
        return CandidateWalk(
            elf=elf, symbol=_Symbol("f", 1, 0x1000, len(body), False, False, identity_source="symtab",
                                    seed_sources=("symtab",)),
            mappings=[_Mapping(0x1000 + offset, kind) for offset, kind in markers], relocations={},
            address_relocations={}, address_names={}, capstone=capstone, arm_const=arm,
            executable_sections=[(1, 0x1000, 0x3000, ".text")], symbol_by_address={},
            known_noreturn_addresses=set(noreturn),
        ).run()

    def test_register_call_returns_behind_the_branch(self):
        for branch, pc_write in ((0xE12FFF1C, "bx_interworking"), (0xE1A0F001, "alu_write_pc_interworking")):
            with self.subTest(hex(branch)):
                # PUSH {fp,lr}; MOV lr,pc; <branch>; MOV r0,#0; POP {fp,pc}
                result = self.decode([0xE92D4800, 0xE1A0E00F, branch, 0xE3A00000, 0xE8BD8800], [(0, "a")])
                self.assertIsNone(result.error)
                call, = result.evidence["direct_call_idioms"]
                self.assertEqual((call["kind"], call["return_instruction_offset"], call["target_pc_write"]),
                                 ("a32_mov_lr_pc_register_call", 12, pc_write))
                self.assertEqual(result.evidence["terminal_indirect_branches"], [])

    def test_marked_code_that_nothing_reaches_is_owned(self):
        # B over a dead "LDR r0,[pc]; B +; constant; LDR r0,[pc,r0]" block to BX lr.
        words = [0xEA000003, 0xE59F0000, 0xEA000000, 0x100, 0xE79F0000, 0xE12FFF1E]
        marked = self.decode(words, [(0, "a"), (12, "d"), (16, "a")])
        self.assertIsNone(marked.error)
        self.assertEqual(sorted(item.address - 0x1000 for item in marked.entries
                                if item.evidence == "unreachable_mapped_code"), [4, 8, 16])
        for markers in ([], [(0, "a")]):
            self.assertIsNotNone(self.decode(words, markers).error)

    def test_marked_code_resumes_after_a_constant_behind_a_throw(self):
        # BL throw; LDR r0,[pc]; B +; constant; LDR r0,[pc,r0]; BX lr
        words = [0xEB0003FE, 0xE59F0000, 0xEA000000, 0x100, 0xE79F0000, 0xE12FFF1E]
        result = self.decode(words, [(0, "a"), (12, "d"), (16, "a")], noreturn={0x2000})
        self.assertIsNone(result.error)
        self.assertEqual(len([item for item in result.entries if item.kind == "instruction"]), 5)


if __name__ == "__main__":
    unittest.main()
