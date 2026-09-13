"""Basic checkpoint for the seven TOFIX2 review boundaries."""

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as Record
import unittest
from unittest.mock import patch

import capstone

from armport.io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from armport.mproj_bridge import MprojBindingProfile, MprojCacheError
from armport.mproj_campaign_evidence import bind_campaign_replay, validate_campaign_replay_binding
from armport.mproj_coverage_scope import create_mproj_coverage_scope, validate_mproj_coverage_scope
from armport.mproj_emulator import _validate_fp_transfer_cache_shape
from armport.mproj_flag_ownership import source_fp_compare_transfer_plan
from armport.mproj_runtime_contracts import build_mproj_readonly_runtime_slot_records
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_unit_prioritization import admit_mproj_fp_semantics_units, prioritize_mproj_verification_units
from armport.mproj_verification_ir import (
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
)
from tests.mproj_support.units import _unit_evidence, _verification_unit
from tools.mproj_unit_campaign_accept import main as accept_main
from tools.mproj_unit_campaign_run import MprojWorkerProcessError, _run_phase
from tools.mproj_coverage_scope_freeze import _packet_instructions
from tools.mproj_coverage_scope_cohort_freeze import freeze_scope_cohort


def compare():
    return dict(side="arm32_source", mnemonic="vcmpe.f32",
                register_reads=["s0", "s1"], register_writes=["fpscr_nzcv"],
                operands=[dict(type="register", name=name) for name in ("s0", "s1")])


def transfer():
    return dict(side="arm32_source", mnemonic="vmrs",
                register_reads=["fpscr_nzcv"], register_writes=["cpsr"],
                operands=[dict(type="register", name=name) for name in ("apsr_nzcv", "fpscr")])


class Tofix2BasicTests(unittest.TestCase):
    def test_coverage_scope_packet_mode_flattens_arm_and_thumb_inputs(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            packets = root / "packets.jsonl"
            write_jsonl(packets, [
                {"function_id": "arm", "source_isa": "arm", "instructions": [
                    {"offset": 0, "size": 4}, {"offset": 4, "size": 4},
                ]},
                {"function_id": "thumb", "source_isa": "thumb", "instructions": [
                    {"offset": 0, "size": 2}, {"offset": 2, "size": 4},
                ]},
            ])
            ranges = {"arm": (0x1000, 0x1008, "arm"), "thumb": (0x2000, 0x2006, "thumb")}
            with patch("tools.mproj_coverage_scope_freeze._packet_ranges", return_value=ranges):
                records = tuple(_packet_instructions(root / "source", packets))
            self.assertEqual(
                [(item["guest_pc"], item["isa_state"], item["size"]) for item in records],
                [("0x1000", "arm", 4), ("0x1004", "arm", 4),
                 ("0x2000", "thumb", 2), ("0x2002", "thumb", 4)],
            )

    def test_coverage_scope_cohort_freeze_is_complete_and_dependency_closed(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"scope-cohort")
            from armport.io import sha256_file
            source_sha256 = sha256_file(source)
            outside = _verification_unit(
                source_pc=0x2000, cache_start=8, exit_pc=0x2004,
                source_sha256=source_sha256,
            )
            dependent = _verification_unit(
                source_pc=0x1004, cache_start=4, exit_pc=0x1008,
                source_sha256=source_sha256,
                successor_unit_ids=(outside.unit_id,),
            )
            retained = _verification_unit(
                source_pc=0x1000, cache_start=0, exit_pc=0x1004,
                source_sha256=source_sha256,
            )
            units = root / "units.jsonl"
            write_jsonl(units, [retained.as_record(), dependent.as_record(), outside.as_record()])
            scope = root / "scope.json"
            write_json(scope, create_mproj_coverage_scope(
                source_sha256=source_sha256,
                library="fixture.so",
                library_key="fixture",
                instructions=[
                    retained.source_instructions[0].as_record(),
                    dependent.source_instructions[0].as_record(),
                ],
            ))
            arguments = dict(
                source=source, coverage_scope=scope, units_path=units,
                anchor_paths=(), library="fixture.so", library_key="fixture",
                denominator=2, expected_input_units=3, expected_selected_units=1,
                expected_selected_exact_pcs=1, expected_outside_units=1,
                expected_mixed_units=0, expected_dependency_rejects=1,
            )
            report = freeze_scope_cohort(output=root / "frozen", **arguments)
            self.assertEqual(report["selected_units"], 1)
            frozen = tuple(read_jsonl(root / "frozen" / "units.jsonl.gz"))
            self.assertEqual([item["unit_id"] for item in frozen], [retained.unit_id])
            with self.assertRaisesRegex(MprojCacheError, "declared gates"):
                freeze_scope_cohort(
                    output=root / "near-miss", **{
                        **arguments, "expected_dependency_rejects": 0,
                    },
                )

    def test_coverage_scope_cohort_freeze_replaces_complete_static_owners(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"scope-owner-replacement")
            from armport.io import sha256_file
            source_sha256 = sha256_file(source)
            retained = _verification_unit(
                source_pc=0x1000, cache_start=0, exit_pc=0x1004,
                source_sha256=source_sha256,
            )
            old = _verification_unit(
                source_pc=0x1004, cache_start=4, exit_pc=0x1008,
                source_sha256=source_sha256, owner_fragment_index=7,
            )
            new = _verification_unit(
                source_pc=0x1004, cache_start=8, exit_pc=0x1008,
                source_sha256=source_sha256, owner_fragment_index=7,
            )
            units = root / "units.jsonl"
            regenerated = root / "regenerated.jsonl"
            write_jsonl(units, [retained.as_record(), old.as_record()])
            write_jsonl(regenerated, [new.as_record()])
            scope = root / "scope.json"
            write_json(scope, create_mproj_coverage_scope(
                source_sha256=source_sha256, library="fixture.so",
                library_key="fixture", instructions=[
                    retained.source_instructions[0].as_record(),
                    new.source_instructions[0].as_record(),
                ],
            ))
            arguments = dict(
                source=source, coverage_scope=scope, units_path=units,
                anchor_paths=(), library="fixture.so", library_key="fixture",
                denominator=2, expected_input_units=2,
                expected_selected_units=2, expected_selected_exact_pcs=2,
                expected_outside_units=0, expected_mixed_units=0,
                expected_dependency_rejects=0,
                regenerated_unit_paths=(regenerated,),
                replacement_owner_fragment_indices=(7,),
                expected_replaced_units=1, expected_regenerated_units=1,
            )
            report = freeze_scope_cohort(output=root / "frozen", **arguments)
            self.assertEqual(report["replacement_owners"], 1)
            frozen = tuple(read_jsonl(root / "frozen" / "units.jsonl.gz"))
            self.assertEqual({item["unit_id"] for item in frozen},
                             {retained.unit_id, new.unit_id})
            with self.assertRaisesRegex(MprojCacheError, "regenerated owner set"):
                freeze_scope_cohort(
                    output=root / "near-miss", **{
                        **arguments, "replacement_owner_fragment_indices": (8,),
                    },
                )

    def test_flag_cutpoints_and_static_compare_offsets(self):
        self.assertIsNotNone(source_fp_compare_transfer_plan((compare(), transfer())))
        for intervening in (
            dict(side="arm32_source", mnemonic="ldr", memory_accesses=[{}]),
            dict(side="arm32_source", mnemonic="beq", control_flow={"kind": "conditional_direct_branch"}),
        ):
            self.assertIsNone(source_fp_compare_transfer_plan((compare(), intervening, transfer())))
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        for start in (16, 80):
            decoded = {i.address: i for i in decoder.disasm(bytes.fromhex("1020211e1020211e"), start)}
            unit = Record(cache_start=start, cache_end=start + 8,
                          normalized_effects=(compare(), compare(), transfer()))
            # Skipping the first executed compare must still select ordinal 1.
            self.assertEqual(_validate_fp_transfer_cache_shape(unit, decoded, None)[start + 4], 1)
        for method in (
            "test_cache_fp_compare_publishes_fpscr_without_leaking_cpsr",
            "test_folded_single_fp_compare_transfers_to_fpscr_and_guest_cpsr",
            "test_final_vmrs_transfer_wins_over_earlier_integer_flag_repair",
        ):
            from tests import test_mproj_fpscr as fpscr
            getattr(fpscr.MprojFpscrTests(method), method)()

    def test_runtime_slots_reject_aliases_branches_and_loops(self):
        def slots(code):
            cache = Record(sha256="a" * 64, fragments=(Record(code_offset_instructions=0, code=bytes.fromhex(code)),))
            return build_mproj_readonly_runtime_slot_records(
                cache=cache, fragment_index=0, runtime_sha256="c" * 64,
                cache_start=0, cache_end=len(cache.fragments[0].code))
        self.assertEqual([r["offset"] for r in slots("1047c1281047c128")], [0, 4, 8, 12])
        for code in (
            "f8031f2a1047c128",  # mov w24,wzr; cursor load
            "400000b41047c1281047c128",  # cbz skips first cursor load
            "1047c128ffffff17",  # cursor load; backedge
            "900640f90200001410060091",  # scratch consumer behind a branch
        ):
            self.assertEqual(slots(code), ())

    def test_ledger_scope_rejects_cross_binary_and_outside_universe(self):
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        other = _verification_unit(source_pc=0x2000, cache_start=4, exit_pc=0x2004, source_sha256="e" * 64)
        with self.assertRaisesRegex(MprojCacheError, "source artifact"):
            validate_mproj_accepted_verification_unit_evidence(
                units=(first, other), evidence=(_unit_evidence(first), _unit_evidence(other)))
        scope = create_mproj_coverage_scope(source_sha256=first.source_sha256, library="fixture.so",
            library_key="fixture", instructions=[i.as_record() for i in first.source_instructions])
        arguments = dict(source_sha256=first.source_sha256, library="fixture.so", library_key="fixture",
                         denominator=len(first.source_instructions))
        validate_mproj_coverage_scope(scope, units=(first,), **arguments)
        outside = _verification_unit(source_pc=0x3000, cache_start=4, exit_pc=0x3004)
        with self.assertRaisesRegex(MprojCacheError, "outside"):
            validate_mproj_coverage_scope(scope, units=(outside,), **arguments)
        method = "test_accepted_evidence_allows_valid_independent_campaigns"
        from tests import test_mproj_verification_ir as verification_ir
        getattr(verification_ir.MprojVerificationIrTests(method), method)()

    def test_acceptance_binds_equal_count_artifacts_and_writes_matching_ledger(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"source")
            from armport.io import sha256_file
            units = tuple(_verification_unit(source_pc=pc, cache_start=0, exit_pc=pc + 4,
                source_sha256=sha256_file(source)) for pc in (0x1000, 0x2000))
            paths = []
            for index, unit in enumerate(units):
                path = root / f"cohort-{index}.jsonl"
                write_jsonl(path, [unit.as_record()])
                paths.append(path)
            evidence = root / "forward" / "merged" / "evidence.jsonl"
            reverse = root / "reverse" / "merged" / "evidence.jsonl"
            evidence.parent.mkdir(parents=True)
            reverse.parent.mkdir(parents=True)
            write_jsonl(evidence, [_unit_evidence(units[0]).as_record()])
            reverse.write_bytes(evidence.read_bytes())
            gate = measure_mproj_verification_unit_exact_pc_gate(
                units=(units[0],), evidence=(_unit_evidence(units[0]),))
            state = bind_campaign_replay(dict(status="passed", reverse_artifacts_byte_identical=True,
                merged_artifacts_byte_identical=True, minimum_forward_percent=100, **gate),
                source=source, units=paths[0], evidence=evidence)
            validate_campaign_replay_binding(state, campaign_root=root, units=paths[0], evidence=evidence)
            with self.assertRaisesRegex(MprojCacheError, "artifacts differ"):
                validate_campaign_replay_binding(state, campaign_root=root, units=paths[1], evidence=evidence)
            substitute = root / "substitute.jsonl"
            write_jsonl(substitute, [_unit_evidence(units[1]).as_record()])
            with self.assertRaisesRegex(MprojCacheError, "artifacts differ"):
                validate_campaign_replay_binding(state, campaign_root=root, units=paths[0], evidence=substitute)
            state_path = root / "campaign-state.json"
            write_json(state_path, state)
            prior = root / "prior.jsonl"
            write_jsonl(prior, [])
            scope = root / "scope.json"
            write_json(scope, create_mproj_coverage_scope(source_sha256=units[0].source_sha256,
                library="fixture.so", library_key="fixture",
                instructions=[i.as_record() for i in units[0].source_instructions]))
            output = root / "accepted"
            argv = ["accept", str(prior), str(prior), str(paths[0]), str(evidence),
                    "--campaign-state", str(state_path), "--coverage-scope", str(scope),
                    "--library", "fixture.so", "--library-key", "fixture",
                    "--denominator", str(gate["exact_pcs"]), "--output", str(output)]
            with patch("sys.argv", argv), redirect_stdout(StringIO()):
                self.assertEqual(accept_main(), 0)
            self.assertEqual(read_json(output / "coverage-ledger-report.json")["accepted_exact_pcs"], gate["exact_pcs"])

    def test_fp_admission_checks_scalar_and_lowering_shapes(self):
        for source_names, cache_code, expected in (
            (("s8", "s10", "s12"), "40292c1e", 1),  # fadd s0,s10,s12
            (("d8", "d10", "d12"), "44d52c0e", 0),  # vector fadd v4.2s,...
            (("s8", "s10", "s12"), "44d52c0e", 0),  # scalar source, vector lowering
        ):
            effect = dict(side="arm32_source", mnemonic="vadd.f32", register_reads=list(source_names[1:]),
                          register_writes=[source_names[0]], operands=[dict(type="register", name=n) for n in source_names])
            unit = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004, normalized_effects=(effect,))
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = Record(
                sha256=unit.cache_sha256,
                fragments=(
                    Record(
                        code_offset_instructions=0,
                        code=bytes.fromhex(cache_code),
                    ),
                ),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
            )
            plan = admit_mproj_fp_semantics_units(units=(unit,), candidate_priority_plan=prioritize_mproj_verification_units(units=(unit,)), cache=cache)
            self.assertEqual(plan["selected_units"], expected)
            self.assertEqual(plan["predeclared_e2_source_pcs"], len(unit.source_instructions) * expected)

    def test_neutral_execution_plan_identity_is_preserved(self):
        unit = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        neutral = mproj_semantic_repair_manifest(unit)
        self.assertEqual(neutral, dict(version=None, plan_id=None))
        from armport.mproj_unit_campaign import _prepare_unit_execution_plan
        analysis = Record(source_recipes=(), rejections=(), directed_recipes=())
        runner = Record(source_sha256=unit.source_sha256, cache=Record(sha256=unit.cache_sha256),
                        runtime_sha256=unit.runtime_sha256, backend_id="f" * 64)
        arguments = dict(runner=runner, unit=unit, anchor=None, differential_contract_id="e" * 64,
                         master_seed=1, instruction_limit=10, artifact_mode="identity", recipes=())
        with patch("armport.mproj_unit_planning._prepare_unit_analysis", return_value=analysis):
            current, _ = _prepare_unit_execution_plan(**arguments)
            with patch("armport.mproj_unit_planning.mproj_semantic_repair_manifest", return_value=dict(version=None, plan_id=None)):
                historical, _ = _prepare_unit_execution_plan(**arguments)
        self.assertTrue(current == historical)
        fp = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004,
                                         normalized_effects=(compare(), transfer()))
        self.assertTrue(stable_digest(mproj_semantic_repair_manifest(fp)) != stable_digest(neutral))

    def test_scheduler_stops_deferred_retries_on_terminal_failure(self):
        for terminal in ("ordinary", "exhausted"):
            calls = []
            def execute(**arguments):
                index = arguments["shard_index"]
                calls.append(index)
                if terminal == "ordinary" and index == 1:
                    raise MprojCacheError("fixture failure")
                raise MprojWorkerProcessError(returncode=-9, resource_exhausted=True)
            with TemporaryDirectory() as directory, patch("tools.mproj_unit_campaign_run._execute_shard", side_effect=execute), redirect_stdout(StringIO()):
                with self.assertRaises(MprojCacheError):
                    _run_phase(phase="forward", shard_indices=[0, 1], workers=1,
                               arguments=dict(output=Path(directory), max_resource_attempts=2))
            self.assertEqual(calls, [0, 1] if terminal == "ordinary" else [0, 1, 0])


if __name__ == "__main__":
    unittest.main()
