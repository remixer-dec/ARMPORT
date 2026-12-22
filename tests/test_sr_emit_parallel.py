from __future__ import annotations

import json
import os
import pickle
import shutil
import struct
import subprocess
import tempfile
import unittest
from collections import Counter, defaultdict
from dataclasses import replace
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from armport import sr_assembly, sr_function
from armport.sr_emission_object import emission_object_map
from armport.sr_decode import UnsupportedEncoding, decode
from armport.sr_function import Emitted, _emit_parallel
from armport.sr_program import _Pc
from armport.sr_template_core import TemplateInstance
from armport.sr_map_records import _share_record_values
from armport.sr_verify_struct import _binding_object_facts
from armport.sr_work_cache import BoundedWorkCache


def _fixture_functions(*_args, **_kwargs):
    """Two A32 functions (mov; bx lr) standing in for a loaded library."""
    functions = []
    for ordinal, start in enumerate((0x1000, 0x2000)):
        pcs = [_Pc(start + 4 * offset, "A32", 4, bytes.fromhex(encoding),
                               None, "owned_packet")
               for offset, encoding in enumerate(("0100a0e3", "1eff2fe1"))]
        functions.append(sr_function._Function(
            ordinal, f"fixture-{ordinal}", "original-symbol", start, "arm", pcs,
            [(start, "arm", "primary_function_entry")], returns={start + 4}))
    return functions, {}, {}


def _fixture_library(directory):
    artifact = directory / "fixture-input"
    artifact.write_bytes(b"frozen fixture")
    library = sr_function.EmitLibrary("fixture", artifact, artifact, artifact, 0x10000000)
    policy = sr_function.EmissionOptions(
        engine_lowering_version="region-v2", guest_optimizations=("flag-liveness",),
        guest_flag_boundary="aapcs", fp_status_liveness="auto")
    return library, policy


def _patch_fixture_emission(stack):
    """Make emit_library emit the fixture; returns the status-proof and cache-bind mocks."""
    census = {("A32", encoding, None):
              TemplateInstance("A32", bytes.fromhex(encoding), None,
                                           {"base_mnemonic": name})
              for encoding, name in (("0100a0e3", "mov"), ("1eff2fe1", "bx"))}
    proof = {"schema": "armport_fp_status_liveness_v1", "decision": "EAGER"}
    stack.enter_context(patch.object(sr_function, "load_library_functions",
                                     side_effect=_fixture_functions))
    stack.enter_context(patch.object(sr_function, "load_census_templates", return_value=census))
    stack.enter_context(patch.object(sr_function, "attach_landing_pads",
                                     return_value=SimpleNamespace(summary=lambda: {})))
    stack.enter_context(patch("armport.sr_guest_flags.flag_helper_entries", return_value={}))
    prove_status = stack.enter_context(patch("armport.sr_fp_liveness.library_status_proof",
                                             return_value=proof))
    bind = stack.enter_context(patch(
        "armport.sr_static_stage_cache.BoundedWorkCache",
        side_effect=lambda path, **_: BoundedWorkCache(path, reserve_bytes=0)))
    return prove_status, bind


class _StubEmitter:
    def __init__(self, resolver, function, *args, **kwargs):
        self.function = function

    def emit(self):
        ordinal = self.function.ordinal
        text = f"sr_f_{ordinal}:\n  bl sr_thunk_{ordinal % 3}\n  b sr_thunk_x\n  ret\n"
        records = [{"function": f"f{ordinal}", "rva": ordinal * 4 + index, "isa": "A32",
                    "template_hash": "ab" * 32, "shared_tail": False,
                    "peephole": {"rewritten": False, "rules": [], "version": "v2"}}
                   for index in range(3)]
        return Emitted(text, records, f"sr_f_{ordinal}", Counter(return_=1))


def _resolver(count):
    functions = [SimpleNamespace(ordinal=ordinal, pcs=[0] * (ordinal % 5 + 1), catch_pads={})
                 for ordinal in range(count)]
    return SimpleNamespace(functions=functions, extra_entries=defaultdict(set),
                           continuations=defaultdict(set))


class ParallelEmissionTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-as") and shutil.which("aarch64-linux-gnu-ld"),
                         "requires GNU AArch64 tools")
    def test_assembly_batch_preserves_map_relocations_and_linked_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = []
            standalone = []
            for entry, callee in (("sr_f_10001000", "sr_f_10002000"),
                                  ("sr_f_10002000", "sr_f_10001000")):
                source = root / f"{entry}.s"
                source.write_text(f'''.arch armv8-a
.text
.p2align 2
.globl {entry}
.type {entry}, %function
{entry}:
sr_region_guard_00001000:
nop
adrp x0, .Ldescriptor
add x0, x0, :lo12:.Ldescriptor
bl {callee}
.Lpc:
b .Lend
.p2align 3
.word 7
.Lend:
ret
.size {entry}, .-{entry}
.section .data.rel.ro.sr_eh,"aw",%progbits
.p2align 3
.Ldescriptor:
.xword .Lpc
.text
.section .sr_map,"",%progbits
.p2align 2
.word 0x10001000
.byte 1, 4, 0, 0
.word .Lpc - {entry}
.word .Lend - {entry}
.word 0
.section .note.GNU-stack,"",%progbits
''')
                original = root / f"{entry}-standalone.o"
                subprocess.run(["aarch64-linux-gnu-as", "-o", original, source],
                               check=True, capture_output=True)
                sources.append(source)
                standalone.append(original)
            with patch.object(sr_assembly, "_assemble_one", wraps=sr_assembly._assemble_one) as assemble:
                result = sr_function._assemble_all(sources, assembler="aarch64-linux-gnu-as",
                                                   workers=2, keep_map=False)
            self.assertEqual(assemble.call_count, 1)
            self.assertEqual(result["assembled"], 2)
            self.assertEqual(result["failures"], [])
            self.assertEqual(result["unstripped"], [])
            objects = [source.with_suffix(".o") for source in sources]
            for before, after in zip(standalone, objects, strict=True):
                self.assertEqual(result["object_maps"][after.stem], emission_object_map(before))
                self.assertEqual(_binding_object_facts(before), _binding_object_facts(after))
                with after.open("rb") as stream:
                    self.assertIsNone(ELFFile(stream).get_section_by_name(".sr_map"))
            def link(name, inputs):
                path = root / name
                subprocess.run(["aarch64-linux-gnu-ld", "-shared", "-o", path, *inputs],
                               check=True, capture_output=True)
                with path.open("rb") as stream:
                    elf = ELFFile(stream)
                    return {section.name: (section["sh_addr"], section.data())
                            for section in elf.iter_sections() if section["sh_flags"] & 2}
            self.assertEqual(link("standalone.so", standalone), link("batch.so", objects))

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-as"), "requires GNU AArch64 assembler")
    def test_batch_failure_preserves_source_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = [root / f"sr_f_{index}.s" for index in range(2)]
            for source, instruction in zip(sources, ("ret", "invalid_instruction"), strict=True):
                source.write_text(f".arch armv8-a\n.text\n.p2align 2\n{source.stem}:\n{instruction}\n"
                                  '.section .sr_map,"",%progbits\n.word 0\n'
                                  '.section .note.GNU-stack,"",%progbits\n')
            result = sr_function._assemble_all(sources, assembler="aarch64-linux-gnu-as", workers=2)
            self.assertEqual(result["assembled"], 1)
            self.assertEqual([row["source"] for row in result["failures"]], [sources[1].name])
            self.assertIn("invalid_instruction", result["failures"][0]["error"])
            self.assertTrue(sources[0].with_suffix(".o").is_file())

    def test_function_emission_cache_replays_source_and_map_across_worker_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            library, policy = _fixture_library(directory)
            artifact = library.source
            cache = directory / "cache"
            with ExitStack() as stack:
                prove_status, bind = _patch_fixture_emission(stack)
                cold = sr_function.emit_library(library, directory / "cold", workers=1,
                                                emission_workers=2, static_cache_root=cache,
                                                options=policy)
                self.assertEqual(cold["decision"], "PASS")
                with patch.object(sr_function.FunctionEmitter, "emit",
                                  side_effect=AssertionError("cache hit regenerated source")), \
                        patch.object(sr_function, "_prepare_emission_flags",
                                     side_effect=AssertionError("cache hit recomputed flags")):
                    warm = sr_function.emit_library(library, directory / "warm", workers=1,
                                                    emission_workers=1, static_cache_root=cache,
                                                    options=policy)
                self.assertEqual(prove_status.call_count, 1)
                self.assertEqual(bind.call_count, 2)
                artifact.write_bytes(b"updated fixture")
                from armport.sr_emission_cache import FunctionEmissionCache

                invalidated = FunctionEmissionCache(library, policy, cache)
                functions, _, _ = _fixture_functions()
                self.assertIsNone(invalidated.restore_flags(functions))
                first = functions[0]
                self.assertIsNone(invalidated.restore(first, sr_function.entry_symbol(
                    library.image_base + first.start)))
            self.assertEqual(cold, warm)
            original = directory / "cold" / library.name
            replay = directory / "warm" / library.name
            for artifact in original.rglob("*"):
                if artifact.is_file():
                    self.assertEqual(artifact.read_bytes(),
                                     (replay / artifact.relative_to(original)).read_bytes())

    def test_interrupted_emission_resumes_from_published_functions(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            library, policy = _fixture_library(directory)
            cache = directory / "cache"
            emit = sr_function.FunctionEmitter.emit
            emitted = []

            def interrupt_second(self):
                emitted.append(self.function.ordinal)
                if self.function.ordinal == 1:
                    raise KeyboardInterrupt
                return emit(self)

            def record(self):
                emitted.append(self.function.ordinal)
                return emit(self)

            with ExitStack() as stack:
                _patch_fixture_emission(stack)
                with patch.object(sr_function.FunctionEmitter, "emit", interrupt_second), \
                        self.assertRaises(KeyboardInterrupt):
                    sr_function.emit_library(library, directory / "stopped", workers=1,
                                             emission_workers=1, static_cache_root=cache,
                                             options=policy)
                emitted.clear()
                with patch.object(sr_function.FunctionEmitter, "emit", record):
                    resumed = sr_function.emit_library(library, directory / "resumed", workers=1,
                                                       emission_workers=1, static_cache_root=cache,
                                                       options=policy)
                self.assertEqual(emitted, [1])
                fresh = sr_function.emit_library(library, directory / "fresh", workers=1,
                                                 emission_workers=1, options=policy)
            self.assertEqual(resumed, fresh)
            original = directory / "fresh" / library.name
            replay = directory / "resumed" / library.name
            for artifact in original.rglob("*"):
                if artifact.is_file():
                    self.assertEqual(artifact.read_bytes(),
                                     (replay / artifact.relative_to(original)).read_bytes())

    def test_emission_bytes_do_not_depend_on_the_host_architecture(self):
        # The x86_64 route emits on amd64 and qualifies on arm64 (docker/).
        # Emitted bytes must not vary with the host, and the shared cache must
        # not replay one architecture's work for the other.
        emit = sr_function.FunctionEmitter.emit
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            directory = Path(tmp)
            library, policy = _fixture_library(directory)
            _patch_fixture_emission(stack)
            cache = directory / "cache"
            native = sr_function.emit_library(library, directory / "native", workers=1,
                                              emission_workers=1, static_cache_root=cache,
                                              options=policy)
            with patch("platform.machine", return_value="x86_64"), \
                    patch.object(sr_function.FunctionEmitter, "emit", autospec=True,
                                 side_effect=emit) as emitted:
                foreign = sr_function.emit_library(library, directory / "x86_64", workers=1,
                                                   emission_workers=1, static_cache_root=cache,
                                                   options=policy)
            self.assertEqual(emitted.call_count, 2)
            self.assertEqual(native, foreign)
            original, other = directory / "native" / library.name, directory / "x86_64" / library.name
            files = sorted(path.relative_to(original) for path in original.rglob("*") if path.is_file())
            self.assertEqual(files, sorted(path.relative_to(other) for path in other.rglob("*")
                                           if path.is_file()))
            for name in files:
                self.assertEqual((original / name).read_bytes(), (other / name).read_bytes(), name)

    def test_emission_workers_use_prepared_decodes_without_changing_output(self):
        from armport.sr_contract import get_sr_contract
        from armport.sr_template_lint import TemplateLinter

        source = (
            (0x1000, (0xe3a00001, "mov")), (0x1004, (0xe12fff1e, "bx")),
            (0x2000, (0xe3001234, "movw")), (0x2004, (0xe12fff1e, "bx")),
        )
        pcs = [_Pc(rva, "A32", 4, word.to_bytes(4, "little"), None, "owned_packet")
               for rva, (word, _) in source]
        census = {(pc.isa, pc.encoding.hex(), pc.it_cond):
                  TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {"base_mnemonic": name})
                  for pc, (_, (_, name)) in zip(pcs, source, strict=True)}
        functions = [
            sr_function._Function(i, f"fixture-{i}", f"fixture_{i}", start, "arm", pcs[2*i:2*i+2],
                                  [(start, "arm", "primary_function_entry")], returns={start + 4})
            for i, start in enumerate((0x1000, 0x2000))
        ]
        unused = Path("/unused")
        library = sr_function.EmitLibrary("fixture", unused, unused, unused, 0x10000000)
        resolver = sr_function._Resolver(library, functions, {}, {})
        resolver.build()
        contract, registry = get_sr_contract(), sr_function.product_registry()
        linter = TemplateLinter(contract)
        baseline = [sr_function.FunctionEmitter(resolver, function, census, registry, contract,
                                                template_linter=linter).emit()
                    for function in functions]
        counts = sr_function._prepare_decodes(functions, library.image_base)
        self.assertEqual(counts["decoder_calls"], len(pcs))
        with patch("armport.sr_template_core.decode", side_effect=AssertionError("unexpected decode")):
            sr_function._discover_functions(resolver, census, registry, contract, linter, 2, lambda *_: None)
            prepared = _emit_parallel(resolver, census, registry, contract,
                                      options={}, linter=linter, workers=2, progress=lambda *_: None)
        self.assertEqual([item.text for item in prepared], [item.text for item in baseline])
        self.assertEqual([list(item.records) for item in prepared], [item.records for item in baseline])

    def test_prepared_decode_reuses_shared_copies_and_rejections(self):
        def pc(rva, encoding):
            return _Pc(rva, "A32", len(encoding), encoding, None, "owned_packet")

        first = pc(0x1000, bytes.fromhex("0000a0e1"))
        duplicate = pc(0x1000, first.encoding)
        unsupported = pc(0x1004, b"\x00")
        functions = [SimpleNamespace(pcs=[first]), SimpleNamespace(pcs=[duplicate, unsupported])]
        counts = sr_function._prepare_decodes(functions, 0x10000000)
        self.assertEqual(counts, {"decoder_calls": 2, "pc_copies": 3, "unsupported": 1})
        self.assertIs(first.decoded, duplicate.decoded)
        self.assertEqual(first.decoded.address, 0x10001000)
        self.assertIsInstance(unsupported.decoded, str)

    def test_prepared_decode_relocates_only_position_independent_encodings(self):
        rows = [("A32", "0100a0e3"), ("A32", "fefffeea"), ("A32", "04009fe5"), ("A32", "0f00a0e1"),
                ("A32", "00f020e3"), ("T16", "0148"), ("T16", "01a0"), ("T16", "08b1"),
                ("T32", "dff80400"), ("T32", "fff7feff"), ("T32", "4ff00100")]
        for isa, encoding in rows:
            raw = bytes.fromhex(encoding)
            pcs = [_Pc(rva, isa, len(raw), raw, None, "owned_packet")
                   for rva in (0x1000, 0x1004, 0x2000, 0x2002 if isa != "A32" else 0x2008)]
            sr_function._prepare_decodes([SimpleNamespace(pcs=pcs)], 0x10000000)
            for pc in pcs:
                try:
                    expected = decode(isa, raw, 0x10000000 + pc.rva, None)
                except UnsupportedEncoding as failure:
                    expected = str(failure)
                self.assertEqual(pc.decoded, expected, (isa, encoding, hex(pc.rva)))

    def test_workers_write_sources_and_return_them_cleared(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sr_function, "FunctionEmitter", _StubEmitter):
            directory = Path(tmp)
            resolver = _resolver(40)
            items = _emit_parallel(resolver, {}, None, None, options={}, linter=None, workers=3,
                                   progress=lambda *args: None, function_dir=directory)
            for function, item in zip(resolver.functions, items, strict=True):
                expected = _StubEmitter(None, function).emit()
                self.assertEqual(item.text, "")
                self.assertEqual((directory / f"{item.symbol}.s").read_text(), expected.text)
                self.assertEqual(item.imports, (f"sr_thunk_{function.ordinal % 3}", "sr_thunk_x"))
                self.assertEqual(list(item.records), expected.records)
            # Equal values are one object across chunks.
            self.assertIs(items[0].records[0]["peephole"], items[-1].records[2]["peephole"])
            self.assertIs(items[0].records[0]["template_hash"], items[-1].records[0]["template_hash"])

    def test_recycled_workers_emit_identical_items(self):
        class PidEmitter(_StubEmitter):
            def emit(self):
                item = super().emit()
                item.engine_counts = {"pid": os.getpid()}
                return item

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sr_function, "FunctionEmitter", PidEmitter), \
                patch.object(sr_function, "_EMISSION_WORKER_TASKS", 1):
            directory = Path(tmp)
            resolver = _resolver(40)
            chunks = sr_function._function_chunks(resolver.functions, 3)
            items = _emit_parallel(resolver, {}, None, None, options={}, linter=None, workers=3,
                                   progress=lambda *args: None, function_dir=directory)
            self.assertEqual(len({item.engine_counts["pid"] for item in items}), len(chunks))
            for function, item in zip(resolver.functions, items, strict=True):
                expected = _StubEmitter(None, function).emit()
                self.assertEqual((directory / f"{item.symbol}.s").read_text(), expected.text)
                self.assertEqual(list(item.records), expected.records)

    def test_without_directory_text_is_returned(self):
        with patch.object(sr_function, "FunctionEmitter", _StubEmitter):
            items = _emit_parallel(_resolver(5), {}, None, None, options={}, linter=None, workers=2,
                                   progress=lambda *args: None)
        self.assertTrue(all(item.text and item.imports is None for item in items))


class ShareRecordValuesTests(unittest.TestCase):
    def test_sharing_is_type_exact_and_serialization_identical(self):
        rows = [{"a": {"x": True}}, {"a": {"x": 1}}, {"a": {"x": 1.0}}, {"a": [1, 2]}, {"a": (1, 2)},
                {"a": {"x": True}}, {"a": "s", "b": ["s"]}, {"a": "s", "b": ["s"]}]
        before = [json.dumps(row, sort_keys=True) for row in rows]
        copies = pickle.loads(pickle.dumps(rows))
        shared = {}
        _share_record_values(copies, shared)
        self.assertEqual([json.dumps(row, sort_keys=True) for row in copies], before)
        self.assertEqual([type(row["a"]) for row in copies], [type(row["a"]) for row in rows])
        self.assertIs(copies[0]["a"], copies[5]["a"])
        self.assertIsNot(copies[0]["a"], copies[1]["a"])
        self.assertIsNot(copies[1]["a"], copies[2]["a"])
        self.assertIs(type(copies[2]["a"]["x"]), float)
        self.assertIs(copies[6]["b"], copies[7]["b"])


class CompactMapRecordTests(unittest.TestCase):
    @staticmethod
    def rows():
        region = {"cold_symbol": "cold", "outlined": False}
        return [{"guest_pc": 0x1000, "rva": 0x1000, "peephole": {"rules": []}, "transfer": "next"},
                {"guest_pc": 0x1004, "rva": 0x1004, "engine_region": region, "nzcv_live": 3},
                # Preserved baseline rows already carry the bound fields.
                {"symbol": "old", "guest_pc": 0x1008, "host_start": 9, "host_end": 9, "rva": 0x1008}]

    def test_rows_round_trip_with_key_order_and_shared_values(self):
        rows, schemas = self.rows(), {}
        owner = sr_function.OwnerRecords(rows, schemas)
        self.assertEqual([list(row.items()) for row in owner], [list(row.items()) for row in rows])
        self.assertIs(owner[1]["engine_region"], rows[1]["engine_region"])
        self.assertEqual((len(owner), owner[-1], owner[0]), (3, rows[2], rows[0]))
        self.assertIs(sr_function.OwnerRecords(self.rows()[:1], schemas)._schemas[0], owner._schemas[0])

    def test_bound_fields_match_in_place_assignment(self):
        expected = self.rows()
        owner = sr_function.OwnerRecords(self.rows(), {})
        owner.symbol = "sr_f"
        for index, row in enumerate(expected):
            row["symbol"] = "sr_f"
            row["host_start"], row["host_end"] = 4 * index, 4 * index + 4
        owner.bind_host(expected)
        self.assertEqual([list(row.items()) for row in owner], [list(row.items()) for row in expected])
        with self.assertRaises(ValueError):
            owner.bind_host(expected[:2])
        library = sr_function.MapRecords([owner, sr_function.OwnerRecords(self.rows()[:1], {})])
        self.assertEqual((len(library), len(list(library))), (4, 4))

    def test_owner_host_binding_equals_record_binding(self):
        data = b"".join(struct.pack("<IBBHIII", row["guest_pc"], 0, 0, 0, 8 * index, 8 * index + 8, 0)
                        for index, row in enumerate(self.rows()))
        maps = {"sr_f": (data, 64, {"cold": 12})}
        plain = self.rows()
        for row in plain:
            row["symbol"] = "sr_f"
        sr_assembly._attach_host_ranges(Path("/unused"), plain, object_maps=maps)
        owner = sr_function.OwnerRecords(self.rows(), {})
        owner.symbol = "sr_f"
        sr_function._attach_owner_host_ranges(Path("/unused"), [owner], object_maps=maps)
        self.assertEqual([list(row.items()) for row in owner], [list(row.items()) for row in plain])
        self.assertEqual(owner[1]["engine_region"], {"outlined": False, "cold_offset": 4})


class RuntimeOwnerPreservationTests(unittest.TestCase):
    def test_worker_written_owner_is_compared_from_disk_and_replaced(self):
        self.check_preserved_transfer('resume')

    def test_unresolved_code_transfers_preserve_baseline_before_scope_selection(self):
        for transfer in ('trap:SR_UNOWNED', 'trap:SR_ISA_MISMATCH'):
            with self.subTest(transfer=transfer):
                self.check_preserved_transfer(transfer)

    def check_preserved_transfer(self, transfer):
        from armport.io import sha256_file, stable_digest, write_gzip_jsonl, write_json
        from armport.sr_runtime_owner_baseline import preserve_runtime_owners
        with tempfile.TemporaryDirectory() as tmp:
            baseline, current = Path(tmp, "baseline"), Path(tmp, "current")
            (baseline / "functions").mkdir(parents=True)
            current.mkdir()
            source = {"function": "f", "guest_pc": 16, "rva": 16, "size": 4, "isa": "A32",
                      "encoding": "00", "instruction": "bl", "it_cond": None,
                      "ownership": "owned_packet", "shared_tail": False}
            old_rows = [{**source, "transfer": transfer, "symbol": "sr_f_f", "template_hash": "old"},
                        {**source, "function": "g", "guest_pc": 32, "rva": 32, "transfer": "return",
                         "symbol": "sr_f_g"}]
            old_text = ".globl sr_f_f\nsr_f_f:\n  bl sr_thunk_a\n"
            (baseline / "functions" / "sr_f_f.s").write_text(old_text)
            (baseline / "functions" / "sr_f_g.s").write_text(".globl sr_f_g\nsr_f_g:\n")
            write_gzip_jsonl(baseline / "sr-map.jsonl.gz", old_rows)
            write_json(baseline / "emit-summary.json", {
                "decision": "PASS", "functions": 2, "assembly": {"assembled": 2, "failures": 0},
                "source_digest": stable_digest({p.name: sha256_file(p) for p in
                                                sorted((baseline / "functions").glob("*.s"))})})
            # f was written by a worker (text cleared); g kept its text.
            (current / "sr_f_f.s").write_text(
                ".globl sr_f_f\nsr_f_f:\n  bl sr_thunk_a\n"
                "  b sr_region_cold_1234\nsr_region_cold_1234:\n"
                "  bl sr_candidate_only_helper\n  nop\n")
            f = Emitted("", [{**source, "transfer": transfer, "template_hash": "new"}], "sr_f_f",
                         Counter(), imports=("sr_thunk_a",))
            g = Emitted(".globl sr_f_g\nsr_f_g:\n", [{**old_rows[1]}], "sr_f_g", Counter())
            items, report = preserve_runtime_owners([f, g], baseline, function_dir=current)
            self.assertEqual(items[0].text, old_text)
            self.assertIsNone(items[0].imports)  # rewritten over the worker's file
            self.assertEqual(items[0].records[0]["template_hash"], "old")
            self.assertIs(items[1], g)
            self.assertEqual(report["preserved_owners"], 1)
            self.assertEqual(report['runtime_transfer_counts'], {transfer: 1})
            # An owner the baseline lacks, or whose source changed, keeps its new translation.
            added = Emitted("", [{**source, "function": "h", "guest_pc": 48, "rva": 48,
                                  "transfer": transfer}], "sr_f_h", Counter())
            items, report = preserve_runtime_owners([f, g, added], baseline, function_dir=current)
            self.assertEqual(items[0].text, old_text)
            self.assertIs(items[2], added)
            self.assertEqual(report["owners_without_baseline"], ["h"])
            grown = replace(f, records=[*f.records, {**source, "guest_pc": 20, "rva": 20,
                                                     "transfer": "return"}])
            items, report = preserve_runtime_owners([grown, g], baseline, function_dir=current)
            self.assertIs(items[0], grown)
            self.assertEqual((report["preserved_owners"], report["owners_without_baseline"]), (0, ["f"]))
            if transfer != 'resume':  # the callee is translated now: never restore the trap
                repaired = replace(f, records=[{**f.records[0], "transfer": "direct"}])
                items, report = preserve_runtime_owners([repaired, g], baseline, function_dir=current)
                self.assertIs(items[0], repaired)
                self.assertEqual(report["owners_without_baseline"], ["f"])
            with self.assertRaisesRegex(sr_function.InputError, 'same library'):
                preserve_runtime_owners([added], baseline, function_dir=current)
            with self.assertRaises(sr_function.InputError):
                preserve_runtime_owners([f, g], baseline)
            (current / 'sr_f_f.s').write_text(
                '.globl sr_f_f\nsr_f_f:\n  bl sr_different_provider\n')
            with self.assertRaisesRegex(sr_function.InputError, 'runtime dependencies'):
                preserve_runtime_owners([f, g], baseline, function_dir=current)

    def test_scope_admission_rejects_unresolved_transfers_but_retains_real_faults(self):
        from armport.io import write_gzip_jsonl
        from armport.sr_runtime_owner_baseline import require_isolated_runtime_contract
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            selected = SimpleNamespace(emission_dir=directory, function_id='selected')
            for transfer in ('resume', 'trap:SR_UNOWNED', 'trap:SR_ISA_MISMATCH'):
                write_gzip_jsonl(directory/'sr-map.jsonl.gz',
                    [{'function': 'selected', 'transfer': transfer}])
                with self.subTest(transfer=transfer), self.assertRaisesRegex(
                        sr_function.InputError, 'isolated_runtime_contract_missing'):
                    require_isolated_runtime_contract([selected])
            write_gzip_jsonl(directory/'sr-map.jsonl.gz', [
                {'function': 'selected', 'transfer': 'trap:SR_UNSUPPORTED'},
                {'function': 'selected', 'transfer': 'dynamic_call'},
                {'function': 'unselected', 'transfer': 'trap:SR_UNOWNED'}])
            require_isolated_runtime_contract([selected])


if __name__ == "__main__":
    unittest.main()
