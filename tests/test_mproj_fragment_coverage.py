from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.extract import scan_elf
from armport.io import sha256_file, stable_digest
from armport.mproj_bindings import MprojBindingProfile
from armport.mproj_bridge import MprojFragment, parse_mproj_cache
from armport.mproj_fragment_ir import (
    build_mproj_fragment_graph,
    measure_mproj_source_coverage,
)
from .helpers import write_arm_elf
from .mproj_support.cache import _cache
from .mproj_support.units import _unit_evidence, _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojFragmentCoverageTests(unittest.TestCase):
    def test_fragment_ir_accounts_for_fragments_futures_and_backend_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.o"
            write_arm_elf(source)
            source_stat = source.stat()
            cache = replace(
                _cache(),
                source_size=source_stat.st_size,
                source_inode=source_stat.st_ino,
                source_device=source_stat.st_dev,
                source_mtime_seconds=source_stat.st_mtime_ns // 1_000_000_000,
                source_mtime_nanoseconds=source_stat.st_mtime_ns % 1_000_000_000,
                fragments=(
                    MprojFragment(
                        0x1000,
                        0,
                        1,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(0x1001, 1, 1, 1, 0, code=b"\xff" * 4),
                ),
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )

        self.assertEqual(len(graph.records), 3)
        self.assertTrue(graph.report["all_records_accounted"])
        self.assertEqual(graph.report["tier_counts"], {"E0": 1, "E1": 2})
        self.assertIn("MPROJ_A64_DECODE_INCOMPLETE", graph.report["backend_defect_counts"])
        self.assertTrue(
            graph.report["coverage"]["attribution_alone_does_not_count"]
        )
        self.assertTrue(
            all(
                item.body["frequency"]["graph_fan_in"] is not None
                for item in graph.records
            )
        )

    def test_fragment_ir_coverage_counts_only_executable_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            packets, rejected = scan_elf(source)
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            packet_digest = stable_digest(packets)
            ownership_cache = root / "ownership.jsonl.gz"

            report, frequencies = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
            )
            cached_report, cached_frequencies = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
            )
            fragment = cache.fragments[0]
            unit = _verification_unit(
                source_pc=fragment.guest_address,
                cache_start=fragment.code_offset_instructions * 4,
                exit_pc=fragment.guest_address + 4,
                cache_sha256=cache.sha256,
                source_sha256=sha256_file(source),
                owner_record_id=graph.records[0].record_id,
            )
            unit_report, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
                verification_units=(unit,),
                verification_unit_evidence=(_unit_evidence(unit),),
            )

        self.assertEqual(rejected, [])
        self.assertEqual(cached_report, report)
        self.assertEqual(cached_frequencies, frequencies)
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(report["executable"]["instructions"], 2)
        self.assertEqual(report["status"], "target_met_at_e1")
        self.assertTrue(report["target"]["met_at_e1"])
        self.assertTrue(report["accounting_complete"])
        self.assertEqual(len(frequencies), 1)
        self.assertEqual(frequencies[0]["static_source_instruction_mass"], 2)
        self.assertEqual(unit_report["verification_units"]["promoted"], 1)
        self.assertEqual(
            unit_report["certainty_cumulative"]["E3_or_stronger_instructions"],
            1,
        )
