"""Real ELF artifact fixtures, with conversion/assembler boundaries supplied.

These validate construction and rejection only, not ARM32/native equivalence.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_gzip_jsonl, write_json
from armport.sr_contract import SR_CONTRACT_ID
from armport.io import tree_identity
from armport.sr_module import SR_RUNTIME_ABI_VERSION
from armport.sr_patch import NOP, _Elf, branch_bytes
from armport.sr_patch_build import apply_linked_mod, update_mod_map
from armport.sr_patch_data import LiteralImage
from armport.sr_symbolizer import load_symbolizer_artifact, symbolize_pc
from tests.fixtures.sr_patch_elf import elf_bytes


NAME, OLD_ID, BASE = "libfixture.so", "base-build-0001", 0x10000000


class SrPatchBuildTests(unittest.TestCase):
    def fixture(self, root, *, island=False):
        source = root / "source.so"
        source.write_bytes(elf_bytes(32, writes=[(0x100, bytes.fromhex("0200001a00f020e3"))]))
        srimg = root / f"{NAME}.srimg"
        srimg.write_bytes(source.read_bytes()[:0x300])
        segments = [{"rva": 0, "filesz": 0x300, "memsz": 0x300, "flags": 5, "align": 0x100}]
        image_body = {"schema_version": 1, "library": NAME, "guest_base": BASE, "rva_low": 0,
                      "rva_high": 0x300, "image_bytes": 0x300, "segments": segments, "relocations": 0}
        image_id = stable_digest({"schema": "sr_guest_image_v1", "library": NAME, "guest_base": BASE,
                                  "image_sha256": sha256_file(srimg), "relocations": 0})
        write_json(srimg.with_name(srimg.name + ".json"), {**image_body, "artifact_identity": image_id})
        ownership = root / "ownership.json"
        body = {"sections": []}
        write_json(ownership, {**body, "ledger_id": stable_digest(body)})
        census = root / "instances.jsonl.gz"
        write_gzip_jsonl(census, [])
        census_body = {"library": NAME, "sr_contract_id": SR_CONTRACT_ID, "gate": {"decision": "PASS"},
                       "inputs": {"source": {"sha256": sha256_file(source)},
                                  "executable_ownership": {"sha256": sha256_file(ownership)}},
                       "artifacts": {"instances": {"sha256": sha256_file(census)}}}
        write_json(root / "census-summary.json", {**census_body, "census_id": stable_digest(census_body)})
        kit = root / "link-kit"
        kit.mkdir()
        (kit / "boundary.txt").write_text("immutable C5 artifact fixture\n")
        table = {"library": NAME, "build_id": OLD_ID, "images": [{"name": NAME, "span": 0x300,
                 "byte_count": len(srimg.read_bytes().rstrip(b"\0"))}]}
        table["artifact_identity"] = stable_digest(table)
        manifest = {"schema": "armport_sr_c5_link_kit_v1", "build_id": OLD_ID, "libraries": [NAME], "tables": {NAME: table},
                    "artifact_identity": tree_identity(kit)}
        write_json(kit / "manifest.json", manifest)
        native = root / NAME
        symbols = [("sr_f_first", 0x200, 8, 2), ("sr_library_tables", 0x500, 184, 1),
                   ("sr_library_tables_build_id", 0x600, 0, 0), ("sr_library_tables_images", 0x680, 0, 0),
                   ("sr_library_tables_image_name_0", 0x640, 0, 0), ("sr_library_tables_image_bytes_0", 0x800, 0, 0),
                   ("sr_patch_island_test", 0x220, 16, 1), ("sr_patch_function_table_test", 0xc00, 128, 1)]
        def word(value, size=4):
            return value.to_bytes(size, "little")
        writes = [(0x200, NOP * 2), (0x220, NOP * 4), (0x500, word(SR_RUNTIME_ABI_VERSION)),
                  (0x510, word(0x600, 8)), (0x548, word(1)), (0x550, word(0x680, 8)),
                  (0x590, word(0x700, 8)), (0x598, word(1)), (0x59c, word(0)), (0x5a0, word(0x40)), (0x5a8, word(0x200, 8)),
                  (0x600, OLD_ID.encode() + b"\0"), (0x640, NAME.encode() + b"\0"),
                  (0x680, word(0x640, 8) + word(0x800, 8) + word(table["images"][0]["byte_count"]) + word(BASE) + word(0x300)),
                  (0x700, word(0) + word(8) + word(BASE + 0x100) + word(0)), (0x800, srimg.read_bytes())]
        native.write_bytes(elf_bytes(64, symbols=symbols, writes=writes, with_note=True))
        instructions = [{"function": "first", "symbol": "sr_f_first", "host_start": 0x200 + index * 4,
                         "host_end": 0x204 + index * 4, "guest_pc": BASE + 0x100 + index * 4,
                         "isa": "A32", "size": 4, "encoding": encoding, "instruction": label}
                        for index, encoding, label in ((0, "0200001a", "bne"), (1, "00f020e3", "nop"))]
        functions = [{"function": "first", "symbol": "sr_f_first", "host_start": 0x200, "host_end": 0x208,
                      "guest_entry": BASE + 0x100}]
        artifact = {"schema": "armport_sr_symbolizer_v1", "schema_version": 1, "build_id": OLD_ID,
                    "libraries": [{"library": NAME, "address_basis": "linked_elf_virtual_address",
                                   "instructions": instructions, "functions": functions}]}
        symbolizer = root / "sr-map.json.gz"
        with gzip.open(symbolizer, "wt") as stream:
            json.dump(artifact, stream)
        edit = {"kind": "instruction", "arm64_offset": 0x200, "file_offset": 0x200, "expected": NOP.hex(),
                "replacement": branch_bytes(0x200, 0x220).hex() if island else "3f2003d5", "rva": 0x100, "function": "first"}
        edits = [edit]
        if island:
            edits.append({**edit, "arm64_offset": 0x220, "file_offset": 0x220, "expected": (NOP * 2).hex(),
                          "replacement": (NOP + branch_bytes(0x224, 0x204)).hex()})
        body = {"schema": "armport_sr_patch_plan_v1", "decision": "CONVERTED", "sr_contract_id": SR_CONTRACT_ID,
                "library": NAME, "build_id": OLD_ID, "guest_base": BASE,
                "inputs": {key: sha256_file(path) for key, path in (("source", source), ("linked", native),
                           ("symbolizer", symbolizer), ("census", census), ("census_summary", root / "census-summary.json"))},
                "source_patches": [{"kind": "instruction", "rva": 0x100, "expected": "0200001a", "replacement": "00f020e3"}],
                "edits": edits, "instruction_map_updates": [{"function": "first", "rva": 0x100, "guest_pc": BASE + 0x100,
                    "isa": "A32", "size": 4, "it_cond": None, "replacement_encoding": "00f020e3", "host_start": 0x200,
                    "host_end": 0x204, "island_start": 0x220 if island else None, "island_end": 0x228 if island else None}],
                "affected_functions": ["first"], "accepted_exact_pcs": 0}
        plan = root / "plan.json"
        write_json(plan, {**body, "artifact_identity": stable_digest(body)})
        args = dict(link_kit=kit, symbolizer=symbolizer, linked={NAME: native}, plans={NAME: plan}, sources={NAME: source},
                    images={NAME: LiteralImage(srimg, ownership, kit)}, censuses={NAME: census})
        return args, artifact

    def test_inline_mod_preserves_inputs_updates_guest_image_ids_and_c7(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args, _ = self.fixture(root)
            original = {name: path.read_bytes() for name, path in (("source", args["sources"][NAME]), ("native", args["linked"][NAME]))}
            report = apply_linked_mod(**args, output=root / "mod")
            self.assertEqual(report["accepted_exact_pcs"], 0)
            self.assertEqual(report["decision"], "BUILT_AWAITING_VALIDATION")
            elf = _Elf(root / "mod/libraries" / NAME, machine="EM_AARCH64", bits=64)
            self.assertEqual(elf.read(0x600, len(OLD_ID)), report["build_id"].encode())
            self.assertNotEqual(elf.data[0x490:0x4a4], original["native"][0x490:0x4a4])
            self.assertEqual(elf.read(0x900, 4), bytes.fromhex("00f020e3"))
            self.assertEqual((root / "mod/sources" / NAME).read_bytes()[0x100:0x104], bytes.fromhex("00f020e3"))
            artifact = load_symbolizer_artifact(root / "mod" / report["outputs"]["symbolizer"]["path"])
            self.assertEqual(symbolize_pc(artifact, library=NAME, pc=0x200)["encoding"], "00f020e3")
            self.assertEqual(args["sources"][NAME].read_bytes(), original["source"])
            self.assertEqual(args["linked"][NAME].read_bytes(), original["native"])

    def test_two_mod_namespaces_publish_identical_binary_and_map_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args, _ = self.fixture(root)
            first = apply_linked_mod(**args, output=root / "one")
            second = apply_linked_mod(**args, output=root / "two")
            self.assertEqual(first, second)
            for path in (Path("mod-build.json"), Path("libraries") / NAME, Path(first["outputs"]["symbolizer"]["path"])):
                self.assertEqual((root / "one" / path).read_bytes(), (root / "two" / path).read_bytes())

    def test_stale_native_wrong_coordinates_and_missing_product_library_reject_before_write(self):
        for mutation in ("native", "offset", "library"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                args, _ = self.fixture(root)
                if mutation == "native":
                    path = args["linked"][NAME]
                    path.write_bytes(path.read_bytes()[:-1] + b"x")
                elif mutation == "offset":
                    path = args["plans"][NAME]
                    body = read_json(path)
                    body.pop("artifact_identity")
                    body["edits"][0]["file_offset"] += 4
                    write_json(path, {**body, "artifact_identity": stable_digest(body)})
                else:
                    args["linked"] = {}
                with self.assertRaises(InputError):
                    apply_linked_mod(**args, output=root / "rejected")
                self.assertFalse((root / "rejected").exists())

    def test_island_requires_reserved_runtime_map_and_attributes_both_extents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args, _ = self.fixture(root, island=True)
            with self.assertRaisesRegex(InputError, "reserved compact"):
                apply_linked_mod(**args, output=root / "rejected")
            self.assertFalse((root / "rejected").exists())
            report = apply_linked_mod(**args, output=root / "mod",
                                      function_table_reservations={NAME: "sr_patch_function_table_test"})
            artifact = load_symbolizer_artifact(root / "mod" / report["outputs"]["symbolizer"]["path"])
            for pc in (0x200, 0x220, 0x224):
                row = symbolize_pc(artifact, library=NAME, pc=pc)
                self.assertEqual(row["function"], "first")
                self.assertEqual(row["guest_pc"], BASE + 0x100)
            elf = _Elf(root / "mod/libraries" / NAME, machine="EM_AARCH64", bits=64)
            self.assertEqual(elf.local_pointer(0x590), 0xc00)
            self.assertEqual(int.from_bytes(elf.read(0x598, 4), "little"), 2)

    def test_island_map_never_envelopes_unrelated_code_or_accepts_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, artifact = self.fixture(Path(tmp), island=True)
            plan = read_json(args["plans"][NAME])
            modified = update_mod_map(artifact, {NAME: plan}, build_id="new-build")
            self.assertEqual([(row["host_start"], row["host_end"]) for row in modified["libraries"][0]["functions"]],
                             [(0x200, 0x208), (0x220, 0x228)])
            plan["instruction_map_updates"][0].update(island_start=0x204, island_end=0x20c)
            with self.assertRaisesRegex(InputError, "overlapping"):
                update_mod_map(artifact, {NAME: plan}, build_id="new-build")

    def test_omitted_shared_owner_or_unrelated_native_edit_rejects_before_write(self):
        for mutation in ("shared_owner", "unrelated_edit"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                args, artifact = self.fixture(root)
                plan_path = args["plans"][NAME]
                body = read_json(plan_path)
                body.pop("artifact_identity")
                if mutation == "shared_owner":
                    library = artifact["libraries"][0]
                    library["instructions"].append({**library["instructions"][0], "function": "shared"})
                    library["functions"].append({**library["functions"][0], "function": "shared"})
                    with gzip.open(args["symbolizer"], "wt") as stream:
                        json.dump(artifact, stream)
                    body["inputs"]["symbolizer"] = sha256_file(args["symbolizer"])
                else:
                    body["edits"][0].update(arm64_offset=0x204, file_offset=0x204)
                write_json(plan_path, {**body, "artifact_identity": stable_digest(body)})
                with self.assertRaisesRegex(InputError, "SR_MOD_MAP"):
                    apply_linked_mod(**args, output=root / "rejected")
                self.assertFalse((root / "rejected").exists())


if __name__ == "__main__":
    unittest.main()
