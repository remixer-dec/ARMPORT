from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.sr_contract import SR_CONTRACT_ID
from armport.sr_function import EmitLibrary
from armport.sr_patch_rebuild import prepare_patch_rebuild, reemit_patch_rebuild


class Section(dict):
    name = ".text"


class SrPatchRebuildTests(unittest.TestCase):
    def fixture(self, root):
        name, base, before, after = "libfixture.so", 0x10000000, "0200001a", "00f020e3"
        source = root / "source.so"
        original = bytes(8) + bytes.fromhex(before) + bytes(4)
        source.write_bytes(original)
        packets, ownership, census, scope = (root / item for item in ("packets.jsonl", "ownership.json", "instances.jsonl.gz", "scope.jsonl.gz"))
        write_jsonl(packets, [{"fixture": "packet parser is mocked only at its boundary"}])
        write_gzip_jsonl(scope, [{"rva": 8, "isa": "A32", "size": 4}])
        body = {"sections": [{"section_index": 0, "section": ".text", "size": 16,
                "regions": [{"offset": 0, "size": 16, "classification": "proved_instruction_bytes"}]}]}
        write_json(ownership, {**body, "ledger_id": stable_digest(body)})
        write_gzip_jsonl(census, [])
        library = EmitLibrary(name, source, packets, census, base, ownership)
        self.write_census(library, scope)
        emitted = root / "emit"
        (emitted / "functions").mkdir(parents=True)
        assembly = emitted / "functions/sr_f_fixture.s"
        assembly.write_text(".text\nnop\n")
        assembly.with_suffix(".o").write_bytes(b"fixture object; object reader is outside this suite")
        write_jsonl(emitted / "entries.jsonl", [])
        # A merged/empty range cannot be converted inline. Source staging must
        # still retain every owner and require a complete fresh re-emission.
        write_gzip_jsonl(emitted / "sr-map.jsonl.gz", [{"function": owner, "rva": 8, "guest_pc": base + 8,
                         "isa": "A32", "size": 4, "encoding": before, "host_start": 20, "host_end": 20}
                        for owner in ("first", "shared")])
        write_json(emitted / "emit-summary.json", {"library": name, "decision": "PASS", "image_base": base,
                   "source_digest": stable_digest({assembly.name: sha256_file(assembly)})})
        section = Section(sh_addr=0, sh_size=16, sh_flags=6, sh_type="SHT_PROGBITS")
        elf = SimpleNamespace(data=original, elf=SimpleNamespace(iter_sections=lambda: iter([section])),
                              offset=lambda rva, size, **kwargs: rva)
        functions = self.functions(before)
        declarations = [{"rva": 8, "expected": before, "replacement": after}]
        return library, emitted, elf, functions, declarations, scope

    def functions(self, encoding):
        return [SimpleNamespace(function_id=owner, pcs=[SimpleNamespace(rva=8, isa="A32", size=4,
                encoding=bytes.fromhex(encoding), it_cond=None)]) for owner in ("first", "shared")]

    def write_census(self, library, scope):
        body = {"library": library.name, "sr_contract_id": SR_CONTRACT_ID, "gate": {"decision": "PASS"},
                "inputs": {"source": {"sha256": sha256_file(library.source)},
                           "packets": {"sha256": sha256_file(library.packets)},
                           "executable_ownership": {"sha256": sha256_file(library.executable_ownership)},
                           "structural_scope": {"sha256": sha256_file(scope)}},
                "artifacts": {"instances": {"sha256": sha256_file(library.census)}}}
        write_json(library.census.with_name("census-summary.json"), {**body, "census_id": stable_digest(body)})

    def prepare(self, library, emitted, elf, functions, declarations, output):
        with patch("armport.sr_patch_rebuild._Elf", return_value=elf), \
                patch("armport.sr_patch_rebuild.load_library_functions", return_value=(functions, {}, {})):
            return prepare_patch_rebuild(library=library, emitted=emitted, build_id="base-build",
                                         patches=declarations, output=output)

    def test_merged_shared_owners_prepare_a_separate_immutable_mod_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            library, emitted, elf, functions, declarations, _ = self.fixture(root)
            original = library.source.read_bytes()
            result = self.prepare(library, emitted, elf, functions, declarations, root / "request")
            self.assertEqual(result["decision"], "REBUILD_REQUIRED")
            self.assertEqual(result["affected_owner_functions"], ["first", "shared"])
            self.assertEqual(result["accepted_exact_pcs"], 0)
            self.assertEqual(library.source.read_bytes(), original)
            self.assertEqual((root / "request/mod-source.so").read_bytes(), original[:8] + bytes.fromhex("00f020e3") + original[12:])

    def test_duplicate_wrong_preimage_and_layout_changes_leave_no_request_namespace(self):
        for mutation in ("duplicate", "preimage", "layout"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                library, emitted, elf, functions, declarations, _ = self.fixture(root)
                if mutation == "duplicate":
                    declarations += declarations[:]
                elif mutation == "preimage":
                    declarations[0]["expected"] = "ffffffff"
                else:
                    declarations[0]["replacement"] = "00bf"
                with self.assertRaises(InputError):
                    self.prepare(library, emitted, elf, functions, declarations, root / "request")
                self.assertFalse((root / "request").exists())

    def test_instruction_spans_preserve_every_owner_and_reject_partial_boundaries(self):
        for length in (8, 20, 24, 22):
            with self.subTest(length=length), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                library, emitted, elf, functions, declarations, scope = self.fixture(root)
                original = library.source.read_bytes() + bytes(16)
                library.source.write_bytes(original)
                elf.data = original
                elf.elf.iter_sections = lambda: iter([Section(sh_addr=0, sh_size=32,
                    sh_flags=6, sh_type='SHT_PROGBITS')])
                body = {'sections': [{'section_index': 0, 'section': '.text', 'size': 32,
                    'regions': [{'offset': 0, 'size': 32, 'classification': 'proved_instruction_bytes'}]}]}
                write_json(library.executable_ownership, {**body, 'ledger_id': stable_digest(body)})
                self.write_census(library, scope)
                rows = list(read_jsonl(emitted/'sr-map.jsonl.gz'))
                pcs = []
                for rva in range(12, 32, 4):
                    pcs.append(SimpleNamespace(rva=rva, isa='A32', size=4,
                        encoding=original[rva:rva+4], it_cond=None))
                    rows.append(dict(function='tail', rva=rva, guest_pc=library.image_base+rva,
                        isa='A32', size=4, encoding=original[rva:rva+4].hex()))
                functions.append(SimpleNamespace(function_id='tail', pcs=pcs))
                write_gzip_jsonl(emitted/'sr-map.jsonl.gz', rows)
                declarations = [dict(rva=8, expected=original[8:8+length].hex(),
                                     replacement=('00f020e3' * 6)[:length*2])]
                if length % 4:
                    with self.assertRaisesRegex(InputError, 'complete contiguous instruction span'):
                        self.prepare(library, emitted, elf, functions, declarations, root/'request')
                    self.assertFalse((root/'request').exists())
                else:
                    result = self.prepare(library, emitted, elf, functions, declarations, root/'request')
                    self.assertEqual(result['affected_owner_functions'], ['first', 'shared', 'tail'])
                    self.assertEqual(library.source.read_bytes(), original)
                    patched = (root/'request/mod-source.so').read_bytes()
                    self.assertEqual(patched[:8], original[:8])
                    self.assertEqual(patched[8+length:], original[8+length:])

    def reemit_fixture(self, root, *, fresh_census=True, status="qualified", encoding="00f020e3"):
        library, emitted, elf, functions, declarations, scope = self.fixture(root)
        self.prepare(library, emitted, elf, functions, declarations, root / "request")
        mod = EmitLibrary(library.name, root / "request/mod-source.so", library.packets,
                          library.census, library.image_base, library.executable_ownership)
        if fresh_census:
            self.write_census(mod, scope)
        a9 = root / "a9"
        write_gzip_jsonl(a9 / "sr-f-tier-exact-pcs.jsonl.gz", [{"library": library.name, "rva": 8,
                         "isa": "A32", "size": 4, "instance": {"isa": "A32", "encoding": encoding, "it_cond": None},
                         "tier": "F" if status == "qualified" else None, "status": status}])
        return mod, scope, a9

    def test_old_census_old_exact_instance_and_changed_trap_reject_before_emission(self):
        for mutation in ("old_census", "old_encoding", "changed_trap"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mod, scope, a9 = self.reemit_fixture(root, fresh_census=mutation != "old_census",
                                                   status="trap" if mutation == "changed_trap" else "qualified",
                                                   encoding="0200001a" if mutation == "old_encoding" else "00f020e3")
                with patch("armport.sr_patch_rebuild.load_a9_publication", return_value=({"report_id": "fixture"}, {})), \
                        patch("armport.sr_patch_rebuild.load_library_functions", return_value=(self.functions("00f020e3"), {}, {})), \
                        patch("armport.sr_patch_rebuild.emit_library") as emitter:
                    with self.assertRaises(InputError):
                        reemit_patch_rebuild(request=root / "request/rebuild-request.json", library=mod, structural=scope,
                                             a9=a9, output=root / "rebuilt")
                    emitter.assert_not_called()
                self.assertFalse((root / "rebuilt").exists())

    def test_reemission_stops_at_failed_construction_or_b2_and_never_claims_execution(self):
        for failure in ("construction", "b2", None):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mod, scope, a9 = self.reemit_fixture(root)
                with patch("armport.sr_patch_rebuild.load_a9_publication", return_value=({"report_id": "fixture"}, {})), \
                        patch("armport.sr_patch_rebuild.load_library_functions", return_value=(self.functions("00f020e3"), {}, {})), \
                        patch("armport.sr_patch_rebuild.emit_library", return_value={"decision": "FAIL" if failure == "construction" else "PASS", "functions": 2}), \
                        patch("armport.sr_patch_rebuild.verify_structural_library", return_value={"decision": "FAIL" if failure == "b2" else "PASS", "s_tier_published": failure != "b2",
                              "promotion": {"exact_pcs": {"numerator": 1, "denominator": 1}}}) as verifier, \
                        patch("armport.sr_patch_rebuild.emitted_bundle_identity", return_value="fixture"):
                    if failure:
                        with self.assertRaises(InputError):
                            reemit_patch_rebuild(request=root / "request/rebuild-request.json", library=mod, structural=scope,
                                                 a9=a9, output=root / "rebuilt")
                        self.assertFalse((root / "rebuilt/re-emission.json").exists())
                        if failure == "construction":
                            verifier.assert_not_called()
                    else:
                        result = reemit_patch_rebuild(request=root / "request/rebuild-request.json", library=mod,
                                                     structural=scope, a9=a9, output=root / "rebuilt")
                        self.assertEqual(result["decision"], "REEMITTED")
                        self.assertEqual(result["accepted_exact_pcs"], 0)
                        self.assertIn("patched_source_native_differential_and_replay", result["follow_up"])
                        self.assertEqual(read_json(root / "rebuilt/re-emission.json")["decision"], "REEMITTED")


if __name__ == "__main__":
    unittest.main()
