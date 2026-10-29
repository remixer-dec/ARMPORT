from __future__ import annotations

import json
import pickle
import tempfile
import unittest
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport import sr_function
from armport.sr_function import _Emitted, _emit_parallel, _share_record_values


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
        return _Emitted(text, records, f"sr_f_{ordinal}", Counter(return_=1))


def _resolver(count):
    functions = [SimpleNamespace(ordinal=ordinal, pcs=[0] * (ordinal % 5 + 1), catch_pads={})
                 for ordinal in range(count)]
    return SimpleNamespace(functions=functions, extra_entries=defaultdict(set),
                           continuations=defaultdict(set))


class ParallelEmissionTests(unittest.TestCase):
    def test_workers_write_sources_and_return_them_cleared(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sr_function, "_FunctionEmitter", _StubEmitter):
            directory = Path(tmp)
            resolver = _resolver(40)
            items = _emit_parallel(resolver, {}, None, None, options={}, linter=None, workers=3,
                                   progress=lambda *args: None, function_dir=directory)
            for function, item in zip(resolver.functions, items, strict=True):
                expected = _StubEmitter(None, function).emit()
                self.assertEqual(item.text, "")
                self.assertEqual((directory / f"{item.symbol}.s").read_text(), expected.text)
                self.assertEqual(item.imports, (f"sr_thunk_{function.ordinal % 3}", "sr_thunk_x"))
                self.assertEqual(item.records, expected.records)
            # Equal values are one object across chunks.
            self.assertIs(items[0].records[0]["peephole"], items[-1].records[2]["peephole"])
            self.assertIs(items[0].records[0]["template_hash"], items[-1].records[0]["template_hash"])

    def test_without_directory_text_is_returned(self):
        with patch.object(sr_function, "_FunctionEmitter", _StubEmitter):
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
            f = _Emitted("", [{**source, "transfer": transfer, "template_hash": "new"}], "sr_f_f",
                         Counter(), imports=("sr_thunk_a",))
            g = _Emitted(".globl sr_f_g\nsr_f_g:\n", [{**old_rows[1]}], "sr_f_g", Counter())
            items, report = preserve_runtime_owners([f, g], baseline, function_dir=current)
            self.assertEqual(items[0].text, old_text)
            self.assertIsNone(items[0].imports)  # rewritten over the worker's file
            self.assertEqual(items[0].records[0]["template_hash"], "old")
            self.assertIs(items[1], g)
            self.assertEqual(report["preserved_owners"], 1)
            self.assertEqual(report['runtime_transfer_counts'], {transfer: 1})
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
