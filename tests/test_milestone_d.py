from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.elf_audit import audit_linked_elf
from armport.extract import scan_elf
from armport.inventory import (
    _collect_initializers,
    assess_module_eligibility,
    inventory_elf,
)
from armport.loader import run_loader_validation
from armport.module_builder import (
    plan_module_reconstruction,
    write_module_support,
)
from armport.object_verify import inspect_function_object
from armport.verify import Assembler

from .helpers import write_arm_elf


class MilestoneDTests(unittest.TestCase):
    def test_relative_initializer_uses_exact_slot_addend_target(self) -> None:
        class InitArray:
            name = ".init_array"

            def __getitem__(self, key: str):
                if key == "sh_type":
                    return "SHT_INIT_ARRAY"
                raise KeyError(key)

            def data(self) -> bytes:
                return struct.pack("<I", 0x174)

        class Elf:
            elfclass = 32
            little_endian = True

            def iter_sections(self):
                return iter([InitArray()])

        relocation = {
            "target": {"section_index": 7},
            "section_offset": 0,
            "symbol": None,
            "type": "R_ARM_RELATIVE",
        }
        result = _collect_initializers(
            Elf(),
            [{"index": 7, "name": ".init_array"}],
            [{"entries": [relocation]}],
            [
                {
                    "name": "hidden_init",
                    "type": "STT_FUNC",
                    "value": 0x174,
                }
            ],
        )

        self.assertEqual(result["entries"][0]["symbol"], "hidden_init")
        relocation["type"] = "R_ARM_ABS32"
        unresolved = _collect_initializers(
            Elf(),
            [{"index": 7, "name": ".init_array"}],
            [{"entries": [relocation]}],
            [
                {
                    "name": "hidden_init",
                    "type": "STT_FUNC",
                    "value": 0x174,
                }
            ],
        )
        self.assertIsNone(unresolved["entries"][0]["symbol"])

    def test_widens_only_exact_relocated_pointer_table(self) -> None:
        sample = (
            Path(__file__).parents[1]
            / "samples"
            / "armeabi-v7a"
            / "libandroidx.graphics.path.so"
        )
        if not sample.is_file():
            self.skipTest("pointer-table sample is not present")
        inventory = inventory_elf(sample)
        functions, _ = scan_elf(sample)
        plan = plan_module_reconstruction(sample, inventory, functions)

        table = next(
            item
            for item in plan["sections"]
            if item["name"] == ".data.rel.ro"
        )
        self.assertEqual(table["encoding"], "pointer_table")
        self.assertEqual(table["source_size"], 184)
        self.assertEqual(table["size"], 368)
        self.assertNotIn(
            "MODULE_DATA_RELOCATION_UNSUPPORTED",
            {item["code"] for item in plan["diagnostics"]},
        )

    @unittest.skipUnless(
        shutil.which("aarch64-linux-gnu-objcopy"),
        "GNU objcopy is required",
    )
    def test_reconstructs_relocation_free_alloc_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            with_data = root / "input-data.o"
            payload = root / "payload.bin"
            write_arm_elf(source)
            payload.write_bytes(b"source-free-constant\x00")
            subprocess.run(
                [
                    "aarch64-linux-gnu-objcopy",
                    "--add-section",
                    f".rodata={payload}",
                    "--set-section-flags",
                    ".rodata=alloc,load,readonly,data,contents",
                    source,
                    with_data,
                ],
                check=True,
                capture_output=True,
            )
            inventory = inventory_elf(with_data)
            functions, rejected = scan_elf(with_data)
            plan = plan_module_reconstruction(with_data, inventory, functions)
            eligibility = assess_module_eligibility(
                inventory, functions, rejected, plan
            )
            objects = write_module_support(
                with_data,
                plan,
                source_path=root / "module.S",
                object_path=root / "module.o",
                version_script_path=root / "exports.map",
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
            )

            readelf = subprocess.run(
                ["aarch64-linux-gnu-readelf", "-x", ".rodata", objects[0]],
                text=True,
                capture_output=True,
                check=True,
            )

        self.assertEqual(plan["status"], "supported")
        self.assertEqual(eligibility["status"], "eligible_native")
        self.assertEqual(plan["sections"][0]["name"], ".rodata")
        self.assertIn("source-f", readelf.stdout)

    def test_emits_bounded_arm_import_shim(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            write_arm_elf(source)
            plan = {
                "status": "supported",
                "sections": [],
                "initializers": [],
                "exports": [],
                "import_lowering_records": [
                    {
                        "source": "__aeabi_memcpy",
                        "kind": "tail_call",
                        "target": "memcpy",
                    }
                ],
            }
            objects = write_module_support(
                source,
                plan,
                source_path=root / "module.S",
                object_path=root / "module.o",
                version_script_path=root / "exports.map",
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
            )
            report, diagnostics = inspect_function_object(
                objects[0],
                symbol="__aeabi_memcpy",
                source_calls=["__aeabi_memcpy"],
            )

        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["calls"], ["memcpy"])
        self.assertEqual(diagnostics, [])

    def test_post_link_audit_detects_export_policy_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            object_path = root / "foo.o"
            library = root / "libfoo.so"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    ret\n.size foo, .-foo\n"
                    '.section .note.GNU-stack,"",%progbits\n'
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", object_path, source],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "aarch64-linux-gnu-ld",
                    "-shared",
                    "-z",
                    "noexecstack",
                    "-o",
                    library,
                    object_path,
                ],
                check=True,
                capture_output=True,
            )
            report = audit_linked_elf(
                library,
                module_plan={
                    "exports": ["required_export"],
                    "sections": [],
                    "initializers": [],
                    "dynamic": {
                        "needed": [],
                        "soname": None,
                        "rpath": [],
                        "runpath": [],
                        "bind_now": False,
                    },
                },
                translated_symbols={"foo"},
                strict_module=True,
            )

        codes = {item["code"] for item in report["diagnostics"]}
        self.assertEqual(report["status"], "failed")
        self.assertIn("ELF_EXPORT_MISSING", codes)
        self.assertIn("ELF_EXPORT_UNEXPECTED", codes)

    @unittest.skipUnless(
        shutil.which("aarch64-linux-gnu-as")
        and shutil.which("aarch64-linux-gnu-ld"),
        "GNU AArch64 tools are required",
    )
    def test_post_link_audit_resolves_relative_initializer_addend(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            object_path = root / "foo.o"
            library = root / "libfoo.so"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    ret\n.size foo, .-foo\n"
                    ".global hidden_init\n.hidden hidden_init\n"
                    ".type hidden_init, %function\nhidden_init:\n"
                    "    ret\n.size hidden_init, .-hidden_init\n"
                    '.section .init_array,"aw",%init_array\n'
                    ".xword hidden_init\n"
                    '.section .note.GNU-stack,"",%progbits\n'
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", object_path, source],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "aarch64-linux-gnu-ld",
                    "-shared",
                    "-z",
                    "noexecstack",
                    "-o",
                    library,
                    object_path,
                ],
                check=True,
                capture_output=True,
            )
            report = audit_linked_elf(
                library,
                module_plan={
                    "exports": ["foo"],
                    "sections": [],
                    "initializers": [
                        {
                            "section": ".init_array",
                            "symbol": "hidden_init",
                        }
                    ],
                    "dynamic": {
                        "needed": [],
                        "soname": None,
                        "rpath": [],
                        "runpath": [],
                        "bind_now": False,
                    },
                },
                translated_symbols={"foo", "hidden_init"},
                strict_module=True,
            )

        self.assertEqual(report["status"], "passed", report["diagnostics"])

    def test_loader_gate_requires_load_constructors_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "libfoo.so"
            library.write_bytes(b"fixture")
            runner = root / "loader.py"
            runner.write_text(
                (
                    "import json, sys\n"
                    "request = json.load(sys.stdin)\n"
                    "print(json.dumps({'status': 'ok', 'loaded': True, "
                    "'constructors': 'completed', 'resolved_exports': "
                    "request['expected_exports'], 'evidence': "
                    "{'runtime': 'test'}}))\n"
                ),
                encoding="utf-8",
            )

            result = run_loader_validation(
                library=library,
                expected_exports=["foo"],
                runner_command=f"python3 {runner}",
            )

        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["resolved_exports"], ["foo"])
        self.assertEqual(result["evidence"], {"runtime": "test"})
        self.assertFalse(result["execution_evidence_complete"])


if __name__ == "__main__":
    unittest.main()
