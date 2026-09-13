from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.extract import scan_elf
from armport.mproj_bindings import MprojBindingProfile
from armport.mproj_bridge import MprojCacheError, MprojFragment, parse_mproj_cache
from armport.mproj_fragment_ir import (
    build_mproj_fragment_graph,
    measure_mproj_source_coverage,
)
from armport.mproj_static_closure import analyze_mproj_static_closure
from .helpers import write_arm_elf
from .test_milestone_k import _write_portable_cache


class MprojStaticClosureTests(unittest.TestCase):
    def test_static_closure_promotes_unique_overlapping_source_mass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            base_cache = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                base_cache,
                fragment_hash_slots=(0, 1),
                fragments=(
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        0,
                        0,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        1,
                        0,
                        1,
                        0,
                        code=b"\xff" * 4,
                    ),
                ),
                futures=(),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=8,
                code_image_size=8,
                code=bytes.fromhex("c0035fd6") + b"\xff" * 4,
                code_image=bytes.fromhex("c0035fd6") + b"\xff" * 4,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            packets, rejected = scan_elf(source)
            report, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
            )
            stale = {**graph.report, "runtime_sha256": "e" * 64}
            with self.assertRaisesRegex(MprojCacheError, "identity|stale"):
                analyze_mproj_static_closure(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                    graph_report=stale,
                    graph_records=(
                        item.as_record() for item in graph.records
                    ),
                )

        self.assertEqual(rejected, [])
        self.assertEqual(closure.report["e2_records"], 1)
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(
            report["certainty_cumulative"]["E2_or_stronger_instructions"], 2
        )
        self.assertEqual(report["exact_instruction_status"]["E2"], 2)

    def test_static_closure_uses_reachable_code_and_corrected_a64_access(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            # FMOV (immediate) writes S23; RET ends the reachable CFG.  The
            # trailing LDR is valid A64 data but must not create a fault need.
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            native = bytes.fromhex("17102e1ec0035fd6000040f9")
            fragment = replace(parsed.fragments[0], code=native)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(native),
                code_image_size=4 + len(native),
                code=bytes(4) + native,
                code_image=bytes(4) + native,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )

        decision = closure.decisions[0]
        self.assertTrue(decision.promoted)
        self.assertEqual(decision.blockers, ())
        self.assertEqual(decision.dependencies["decode"]["instruction_count"], 3)
        self.assertEqual(
            decision.dependencies["decode"]["reachable_instruction_count"], 2
        )
        self.assertFalse(decision.dependencies["fault_metadata"]["faultable"])
