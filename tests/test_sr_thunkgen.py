from __future__ import annotations

import copy
import platform
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, stable_digest
from armport.sr_boundary import load_boundary_ledger
from armport.sr_thunkgen import (
    ThunkDataInputs,
    _prove_native_thunk_boundaries,
    audit_linux_linkage,
    audit_prebuilt_linkage,
    build_thunk_plan,
    compile_thunk_kit,
    generate_thunk_kit,
    run_linux_thunk_gate,
    validate_thunk_plan,
)


LEDGER = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")


class SrImportOperationTests(unittest.TestCase):
    def test_import_rows_distinguish_local_live_got_and_gl_routes(self):
        from armport.sr_import_contracts import IMPORT_CONTRACTS
        from armport.sr_marshal import _is_d4_entry

        local = IMPORT_CONTRACTS["strdup"]
        self.assertEqual(local.local_marshal_operation, "SR_MARSHAL_OP_STRDUP")
        self.assertIsNone(local.marshal_operation)
        live = IMPORT_CONTRACTS["getenv"]
        self.assertEqual(live.marshal_operation, "SR_MARSHAL_OP_GETENV")
        self.assertIsNone(live.local_marshal_operation)
        entry = {"kind": "import", "symbol": "getenv", "boundary_class": "HLE_DIRECT",
                 "return_class": "gptr(out,returned_object)",
                 "parameters": [{"class": "gptr(in,nul_terminated)"}]}
        self.assertTrue(_is_d4_entry(entry, host_results=True))
        entry["parameters"][0]["class"] = "int32"
        with self.assertRaisesRegex(InputError, "native result ABI differs"):
            _is_d4_entry(entry, host_results=True)
        buffer = IMPORT_CONTRACTS["glBufferData"]
        self.assertEqual(buffer.gl_lifetime_operation, "SR_MARSHAL_OP_GL_BUFFER_DATA")
        self.assertEqual(buffer.gl_shadow_operation, "SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED")
        self.assertEqual(IMPORT_CONTRACTS["qsort"].callback_kind, "SR_CALLBACK_QSORT")

    def test_native_dispatch_numbers_match_the_runtime_header(self):
        from armport.sr_import_contracts import HLE_NATIVE_IDS

        header = Path(__file__).resolve().parents[1] / "native/sr_hle/sr_hle.h"
        entries = re.findall(r"^\s*SR_HLE_OP_([A-Z0-9_]+)\s*=\s*(\d+),",
                             header.read_text(), re.MULTILINE)
        runtime = {symbol: int(number) for symbol, number in entries}
        self.assertEqual(len(runtime), len(entries))
        self.assertEqual(len(set(runtime.values())), len(entries))
        self.assertEqual(runtime, {symbol.lstrip("_").upper(): number
                                   for symbol, number in HLE_NATIVE_IDS.items()
                                   if symbol != "longjmp"})  # Shares siglongjmp's operation.


class SrThunkGeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LEDGER.is_file():
            raise unittest.SkipTest("accepted SR-D1 ledger is unavailable")
        cls.ledger = load_boundary_ledger(LEDGER)

    def test_plan_splits_shared_imports_by_calling_library(self) -> None:
        plan = build_thunk_plan(self.ledger, stub_mode=False, data_mode="device_libc")
        summary = plan["summary"]
        self.assertEqual(summary["libraries"], 2)
        self.assertEqual(summary["shared_symbol_splits"], 64)
        self.assertEqual(summary["per_importer_trampolines"], 399)
        memcpy = [item for item in plan["trampolines"] if item["symbol"] == "memcpy"]
        self.assertEqual(len(memcpy), 2)
        self.assertEqual(len({item["guest_address"] for item in memcpy}), 2)

    def test_full_plan_separates_direct_native_and_deferred_implementations(self) -> None:
        plan = build_thunk_plan(self.ledger, stub_mode=False, data_mode="device_libc")
        summary = plan["summary"]
        self.assertEqual(summary["direct_plt_thunks"], 214)
        self.assertEqual(summary["native_runtime_thunks"], 36)
        self.assertEqual(summary["stub_or_deferred_thunks"], 149)
        self.assertEqual(summary["reverse_templates"], 27)
        self.assertEqual(summary["data_objects"], 4)
        data = {item["symbol"]: item for item in plan["data_objects"]}
        self.assertEqual(data["_ctype_"]["representation"], "guest_pointer_object")
        self.assertEqual(data["_ctype_"]["pointer_size"], 4)
        self.assertEqual(data["_tolower_tab_"]["backing_guest_address"],
                         data["_ctype_"]["backing_guest_address"] + 1536)
        self.assertEqual(data["__sF"]["representation"], "zero_object")

    def test_stub_mode_is_complete_and_has_no_host_import_calls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d2-stub-") as temporary:
            output = Path(temporary) / "kit"
            plan = generate_thunk_kit(self.ledger, output, stub_mode=True)
            self.assertEqual(plan["summary"]["stub_or_deferred_thunks"], 399)
            self.assertNotIn("sr_host_import_", (output / "libMBExpMobile_so/sr_thunks.c").read_text())
            report = compile_thunk_kit(output)
            self.assertEqual((report["decision"], report["sources"]), ("PASS", 9))

    def test_full_kit_compiles_executes_classes_and_proves_plt_ownership(self) -> None:
        pattern_a = bytes(range(256)) * 6
        pattern_b = bytes(reversed(range(256))) * 6
        with tempfile.TemporaryDirectory(prefix="sr-d2-full-") as temporary:
            output = Path(temporary) / "kit"
            generate_thunk_kit(
                self.ledger, output, stub_mode=False,
                data_inputs=ThunkDataInputs(pattern_a, pattern_b),
            )
            compiled = compile_thunk_kit(output)
            gate = run_linux_thunk_gate(output)
            audit = audit_linux_linkage(output)
            self.assertEqual(compiled["decision"], "PASS")
            self.assertEqual(gate["classes"], [
                "int64_pair", "f32_softfp", "f64_softfp", "gptr", "window_range",
                "errno_sync", "lp64_signed_widening", "guest_slots", "pointer_array",
                "gl_buffer_offset", "reverse_entry", "data_initializer",
            ])
            self.assertEqual(audit["observed_direct_plt"], 214)
            self.assertEqual(audit["hidden_thunk_export_violations"], 0)
            linked = output / "linux-link"
            prebuilt = audit_prebuilt_linkage(
                output / "thunk-plan.json", linked, output / "original-audit.json",
                target="linux-aarch64",
            )
            self.assertEqual(prebuilt["observed_direct_plt"], 214)
            proved = audit_prebuilt_linkage(
                output / "thunk-plan.json", linked, output / "native-boundary-audit.json",
                target="linux-aarch64", prove_native_boundary=True,
            )
            self.assertEqual(proved["native_thunks_proved"], 36)
            self.assertEqual(proved["native_dispatch_thunks"], 36)
            self.assertEqual(proved["bundled_host_plt_overlaps"], 0)
            for image in self.ledger["sources"]:
                name = image["name"]
                proof = name.replace(".", "_") + ".so"
                (linked / name).rename(linked / proof)
            prebuilt = audit_prebuilt_linkage(
                output / "thunk-plan.json", linked, output / "proof-audit.json",
                target="linux-aarch64",
            )
            self.assertEqual(prebuilt["observed_direct_plt"], 214)
            (linked / "libMBExpMobile.so").symlink_to("libMBExpMobile_so.so")
            with self.assertRaisesRegex(InputError, "ambiguous linked library"):
                audit_prebuilt_linkage(
                    output / "thunk-plan.json", linked, output / "ambiguous-audit.json",
                    target="linux-aarch64",
                )
            (linked / "libMBExpMobile.so").unlink()
            (linked / "libMBExpMobile_so.so").rename(linked / "libMBExpMobile_other.so")
            with self.assertRaisesRegex(InputError, "linked library is missing"):
                audit_prebuilt_linkage(
                    output / "thunk-plan.json", linked, output / "missing-audit.json",
                    target="linux-aarch64",
                )
            assembly = (output / "libMBExpMobile_so/sr_thunks.S").read_text()
            self.assertIn("stp x15, x10", assembly)
            self.assertIn("stp q4, q5", assembly)
            self.assertIn("str w27, [x15, #SR_CTX_GUEST_SP]", assembly)
            reverse = (output / "sr_reverse_templates.S").read_text()
            for pair in ("x19, x20", "x21, x22", "x23, x24", "x25, x26", "x27, x28"):
                self.assertIn(f"stp {pair}", reverse)

    def test_lp64_scalars_widen_with_guest_signedness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d2-width-") as temporary:
            output = Path(temporary) / "kit"
            generate_thunk_kit(self.ledger, output, stub_mode=False,
                               data_inputs=ThunkDataInputs(bytes(1536), bytes(1536)))
            source = (output / "libMBExpMobile_so/sr_thunks.c").read_text()
        self.assertIn("extern void sr_host_import_39(uint32_t, int64_t, void *, uint32_t) "
                      "__asm__(\"glBufferData\");", source)
        self.assertIn("int64_t arg_1 = (int64_t)(int32_t)(f->core[1]);", source)
        self.assertNotIn("int64_t arg_1 = (int64_t)(f->core[1]);", source)
        self.assertIn("uint64_t arg_2 = (uint64_t)(f->core[2]);", source)

    def test_data_provenance_and_lengths_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d2-data-") as temporary:
            output = Path(temporary) / "kit"
            with self.assertRaisesRegex(InputError, "requires both"):
                generate_thunk_kit(self.ledger, output, stub_mode=False)
            with self.assertRaisesRegex(InputError, "1536"):
                generate_thunk_kit(
                    self.ledger, output, stub_mode=False,
                    data_inputs=ThunkDataInputs(b"bad", bytes(1536)),
                )

    def test_plan_identity_duplicate_slots_and_coverage_fail_closed(self) -> None:
        plan = build_thunk_plan(self.ledger, stub_mode=False, data_mode="device_libc")
        changed = copy.deepcopy(plan)
        changed["trampolines"][1]["guest_address"] = changed["trampolines"][0]["guest_address"]
        changed["thunk_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "thunk_plan_id"
        })
        with self.assertRaisesRegex(InputError, "duplicate importer slot"):
            validate_thunk_plan(changed, ledger=self.ledger)
        changed = copy.deepcopy(plan)
        changed["trampolines"].pop()
        changed["thunk_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "thunk_plan_id"
        })
        with self.assertRaisesRegex(InputError, "coverage"):
            validate_thunk_plan(changed, ledger=self.ledger)
        changed = copy.deepcopy(plan)
        changed["data_objects"][2]["backing_guest_address"] += 16
        changed["thunk_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "thunk_plan_id"
        })
        with self.assertRaisesRegex(InputError, "pointer DATA layout"):
            validate_thunk_plan(changed, ledger=self.ledger)

    def test_written_plan_round_trips_without_per_thunk_hashes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d2-roundtrip-") as temporary:
            output = Path(temporary) / "kit"
            generated = generate_thunk_kit(self.ledger, output, stub_mode=True)
            written = read_json(output / "thunk-plan.json")
            self.assertEqual(generated, written)
            self.assertFalse(any("sha256" in item for item in written["trampolines"]))


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"),
                     "native boundary fixtures require AArch64 gcc")
class SrNativeThunkBoundaryTests(unittest.TestCase):
    def prove(self, body: str, *, symbol: str = "malloc", include_symbol: bool = True,
              include_extent: bool = True) -> dict[str, int]:
        with tempfile.TemporaryDirectory(prefix="sr-d2-native-boundary-") as temporary:
            root = Path(temporary)
            source = root / "boundary.S"
            name = f"sr_thunk_{symbol}"
            assembly = ".text\n.p2align 2\n"
            if include_symbol:
                assembly += f".global {name}\n.hidden {name}\n.type {name}, %function\n{name}:\n"
            assembly += body + "\n"
            if include_symbol and include_extent:
                assembly += f".size {name}, .-{name}\n"
            assembly += (
                ".global sr_rt_hle_dispatch\n.type sr_rt_hle_dispatch, %function\n"
                "sr_rt_hle_dispatch:\nret\n.size sr_rt_hle_dispatch, .-sr_rt_hle_dispatch\n"
                ".global host_allocate\n.type host_allocate, %function\n"
                "host_allocate:\nmov x0, #1\nmov x1, #16\nb calloc\n"
                ".size host_allocate, .-host_allocate\n"
                '.section .note.GNU-stack,"",%progbits\n'
            )
            source.write_text(assembly, encoding="utf-8")
            library = root / "boundary.so"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-Wl,-z,max-page-size=16384", str(source),
                 "-o", str(library)], check=True, capture_output=True,
            )
            with library.open("rb") as stream:
                elf = ELFFile(stream)
                relocations = elf.get_section_by_name(".rela.plt")
                table = elf.get_section(relocations["sh_link"])
                self.assertIn("calloc", {
                    table.get_symbol(r["r_info_sym"]).name
                    for r in relocations.iter_relocations()
                })
                return _prove_native_thunk_boundaries(elf, [{
                    "symbol": symbol, "thunk_symbol": name,
                }])

    def test_host_allocation_slot_does_not_create_guest_trap_route(self) -> None:
        for symbol in ("malloc", "calloc", "free", "open"):
            with self.subTest(symbol=symbol):
                result = self.prove("brk #8\nret", symbol=symbol)
                self.assertEqual(result["native_trap_thunks"], 1)
                self.assertEqual(result["native_dispatch_thunks"], 0)

    def test_native_runtime_dispatch_and_conditional_trap_are_proved(self) -> None:
        for symbol, operation in (("malloc", 11), ("calloc", 3)):
            with self.subTest(symbol=symbol):
                result = self.prove(
                    "cbz w0, 1f\nstp x29, x30, [sp, #-16]!\n"
                    f"mov w1, #{operation}\nbl sr_rt_hle_dispatch\n"
                    "ldp x29, x30, [sp], #16\nret\n1: brk #8\nret",
                    symbol=symbol,
                )
                self.assertEqual(result["native_dispatch_thunks"], 1)

    def test_guest_plt_routes_and_indirect_calls_fail_closed(self) -> None:
        for body in ("b calloc", "bl calloc\nret", "br x16", "blr x16\nret"):
            with self.subTest(body=body):
                with self.assertRaisesRegex(InputError, "SR_D2_NATIVE_BOUNDARY"):
                    self.prove(body)

    def test_missing_extent_incomplete_decode_and_fallthrough_fail_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "missing or ambiguous"):
            self.prove("brk #8\nret", include_symbol=False)
        with self.assertRaisesRegex(InputError, "invalid executable function extent"):
            self.prove("brk #8\nret", include_extent=False)
        with self.assertRaisesRegex(InputError, "control flow leaves"):
            self.prove("nop")
        with self.assertRaisesRegex(InputError, "incomplete native decode"):
            self.prove(".word 0xffffffff")

    def test_wrong_dispatch_id_bypass_return_and_cycles_fail_closed(self) -> None:
        for body, reason in (
            ("mov w1, #3\nbl sr_rt_hle_dispatch\nret", "invalid native runtime operation"),
            ("ret", "return without native runtime dispatch"),
            ("cbz w0, 1f\nmov w1, #11\nbl sr_rt_hle_dispatch\n1: ret",
             "return without native runtime dispatch"),
            ("1: b 1b", "cyclic native control flow"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(InputError, reason):
                    self.prove(body)

    def test_return_address_and_stack_must_be_restored(self) -> None:
        for body in (
            "mov w1, #11\nbl sr_rt_hle_dispatch\nret",
            "mov w1, #11\nbl sr_rt_hle_dispatch\n"
            "adrp x9, :got:calloc\nldr x30, [x9, :got_lo12:calloc]\nret",
            "stp x29, x30, [sp, #-16]!\nmov w1, #11\nbl sr_rt_hle_dispatch\n"
            "str x0, [sp, #8]\nldp x29, x30, [sp], #16\nret",
            "stp x29, x30, [sp, #-16]!\nmov w1, #11\nbl sr_rt_hle_dispatch\n"
            "ldp x29, x30, [sp]\nret",
            "stp x29, x30, [sp, #-16]!\nmov w1, #11\nbl sr_rt_hle_dispatch\n"
            "str x0, [x9]\nldp x29, x30, [sp], #16\nret",
        ):
            with self.subTest(body=body), self.assertRaisesRegex(InputError, "unproved native return"):
                self.prove(body)
        for body in (
            "str x30, [sp, #-16]!\nmov w1, #11\nbl sr_rt_hle_dispatch\nldr x30, [sp], #16\nret",
            "sub sp, sp, #32\nstr x30, [sp, #24]\nmov w1, #11\nbl sr_rt_hle_dispatch\n"
            "ldr x30, [sp, #24]\nadd sp, sp, #32\nret",
            "stp x19, x30, [sp, #-16]!\nmov x19, x30\nmov w1, #11\nbl sr_rt_hle_dispatch\n"
            "mov x30, x19\nldr x19, [sp], #16\nret",
            "mov w1, #11\nb sr_rt_hle_dispatch",
        ):
            with self.subTest(body=body):
                self.assertEqual(self.prove(body)["native_dispatch_thunks"], 1)

    def test_cycle_changing_stack_is_rejected_without_state_growth(self) -> None:
        with self.assertRaisesRegex(InputError, "cyclic native control flow"):
            self.prove("1: sub sp, sp, #16\nb 1b")


if __name__ == "__main__":
    unittest.main()
