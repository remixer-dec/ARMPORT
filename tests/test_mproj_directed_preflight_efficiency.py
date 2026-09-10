"""Compatibility boundaries for directed-preflight indexing and patch merging."""

import pickle
import unittest
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import fields, replace
from types import SimpleNamespace
from unittest.mock import patch

from armport import mproj_unit_campaign as campaign
from armport import mproj_unit_preflight as preflight
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign import generate_mproj_state_recipes, materialize_mproj_generated_state
from armport.mproj_cfg import MprojDirectedPathRecipe
from armport.mproj_dispatcher import MprojDispatchKey
from armport.mproj_emulator import MprojConcreteMemoryPatch
from armport.mproj_verification_ir import MprojVerificationUnit, mproj_source_path_outcome
from tests.test_mproj_regression_suite import _unit


def _recipe(overrides):
    return MprojDirectedPathRecipe.create(
        target_outcome_id="a" * 64, branch_guest_pc=0x1000,
        desired_outcome="taken", gpr_overrides={}, vector_u32_overrides={},
        guest_data_u32_overrides={}, elf_memory_u32_overrides=overrides,
        nzcv_override=None, derivation="test_elf_merge",
    )


def _legacy_patches(base, overrides):
    """The prior scan algorithm is an independent compatibility oracle."""
    result = list(base)
    for address, value in overrides:
        data = value.to_bytes(4, "little")
        if any(item.address == address and item.data == data for item in result):
            continue
        if any(address < item.address + len(item.data)
               and item.address < address + 4 for item in result):
            raise MprojCacheError("MPROJ_CFG_RECIPE: overlap")
        result.append(MprojConcreteMemoryPatch(
            f"directed_elf_u32_{address:08x}", address, data,
        ))
    return tuple(sorted(result, key=lambda item: item.address))


class _SourceRunner:
    """Small source interpreter; production preparation and worker code run normally."""

    directed_writable_elf_ranges = ()
    directed_immutable_elf_regions = ()

    def __init__(self, inputs):
        self.inputs = inputs
        self.unit_owner = None
        self.unit_resets = 0

    @property
    def dispatcher(self):
        return self

    def require(self, key):
        return key

    def corrected_source_effects(self, unit):
        return unit.normalized_effects

    def reset_unit_execution_state(self):
        self.unit_owner = None
        self.unit_resets += 1

    def materialize_writable_elf_state(self, state, **_arguments):
        return state

    def run_arm(self, *, state, paired_exit_automaton, instruction_limit, **_arguments):
        unit = paired_exit_automaton.unit
        if self.unit_owner is not None and self.unit_owner != unit.unit_id:
            raise AssertionError("mutable state crossed the unit boundary")
        self.unit_owner = unit.unit_id
        if instruction_limit != self.inputs.instruction_limit:
            raise AssertionError("worker instruction limit drifted")
        base = materialize_mproj_generated_state(
            key=unit.entry_cutpoints[0].key, recipe=self.inputs.base_recipe,
        )
        if state.boundary.gpr_r0_r14[2] != base.boundary.gpr_r0_r14[2]:
            raise AssertionError("worker seed drifted")
        compare, branch = unit.normalized_effects
        if compare.get("fixture_missing_edge"):
            return SimpleNamespace(branch_trace=[])
        taken = state.boundary.gpr_r0_r14[0] == compare["operands"][1]["value"]
        pc = unit.source_instructions[1].guest_pc
        outcome = mproj_source_path_outcome(
            instruction_guest_pc=pc, outcome="taken" if taken else "fallthrough",
            target_guest_pc=branch["control_flow"]["target_guest_pc"] if taken else pc + 4,
            target_scope="boundary",
        )
        return SimpleNamespace(branch_trace=[outcome])


def _initialize_fixture_worker(cache_path, source_path, runtime, inputs):
    # This function is imported in each actual spawn child, not inherited as
    # a parent mock. Exercise the production initializer and worker entrypoint.
    with (
        patch.object(preflight, "parse_mproj_cache", return_value=object()),
        patch.object(preflight, "MprojUnicornBoundaryRunner", return_value=_SourceRunner(inputs)),
    ):
        campaign._initialize_directed_preflight_worker(cache_path, source_path, runtime, inputs)


def _fixture_executor(**arguments):
    arguments["initializer"] = _initialize_fixture_worker
    return ProcessPoolExecutor(**arguments)


def _branch_unit(pc, *, missing_edge=False):
    base = _unit(source_pcs=(pc, pc + 4))
    effects = (
        {"side": "arm32_source", "mnemonic": "cmp",
         "register_reads": ["r0"], "register_writes": ["cpsr"],
         "operands": [{"type": "register", "name": "r0"},
                      {"type": "immediate", "value": 8}],
         "flags": {"writes_nzcv": True}, "fixture_missing_edge": missing_edge},
        {"side": "arm32_source", "mnemonic": "beq",
         "register_reads": ["cpsr"], "register_writes": ["pc"], "operands": [],
         "control_flow": {"kind": "conditional_direct_branch", "mnemonic": "beq",
                          "target_guest_pc": pc + 16}},
    )
    return MprojVerificationUnit.create(**{
        **{field.name: getattr(base, field.name)
           for field in fields(base) if field.name != "unit_id"},
        "normalized_effects": effects,
    })


class DirectedPreflightEfficiencyTests(unittest.TestCase):
    def test_parallel_rejects_misassociated_results_and_recipe_count_drift(self):
        inputs = campaign._prepare_directed_preflight_inputs(
            anchors=(), master_seed=7, instruction_limit=123,
        )
        runner = _SourceRunner(inputs)
        runner.source_path = "/fixture/source"
        runner.runtime_sha256 = "b" * 64
        units = (_branch_unit(0x1000), _branch_unit(0x2000))
        for wrong_ordinal, reason in (
            (True, "result does not match submitted unit"),
            (False, "recipe construction is nondeterministic"),
        ):
            class Executor:
                def __init__(self, **_arguments):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *_arguments):
                    return False

                def submit(self, _function, ordinal, _unit):
                    future = Future()
                    future.set_result((
                        1 - ordinal if wrong_ordinal else ordinal,
                        {"generated": 2 if wrong_ordinal else 3},
                    ))
                    return future

            with self.subTest(reason=reason):
                with patch.object(preflight, "ProcessPoolExecutor", Executor):
                    with self.assertRaisesRegex(MprojCacheError, reason):
                        campaign.preflight_mproj_directed_source_recipes_parallel(
                            runner=runner, cache_path="/fixture/cache", units=units,
                            anchors=(), master_seed=7, workers=2, instruction_limit=123,
                        )

    def test_spawned_workers_match_serial_reverse_and_fresh_run_inputs(self):
        units = tuple(_branch_unit(0x1000 + i * 32) for i in range(8))
        for workers, seed, limit, selected in (
            (2, 7, 123, units),
            (3, 19, 321, tuple(reversed(units))),
            (2, 29, 77, (*units[:-1], _branch_unit(0x1800, missing_edge=True))),
        ):
            with self.subTest(workers=workers, seed=seed):
                inputs = campaign._prepare_directed_preflight_inputs(
                    anchors=(), master_seed=seed, instruction_limit=limit,
                )
                runner = _SourceRunner(inputs)
                runner.source_path = "/fixture/source"
                runner.runtime_sha256 = "b" * 64
                serial = campaign.preflight_mproj_directed_source_recipes(
                    runner=runner, units=selected, anchors=(),
                    master_seed=seed, instruction_limit=limit,
                )
                self.assertEqual(runner.unit_resets, len(selected))
                with patch.object(preflight, "ProcessPoolExecutor", _fixture_executor):
                    parallel = campaign.preflight_mproj_directed_source_recipes_parallel(
                        runner=runner, cache_path="/fixture/cache", units=selected,
                        anchors=(), master_seed=seed, workers=workers, instruction_limit=limit,
                    )
                self.assertEqual(parallel, serial)
                self.assertEqual(parallel["generated"], 16)
                if seed == 29:
                    self.assertEqual(parallel["status"], "blocked")
                    self.assertEqual(parallel["reason_counts"], {"DIRECTED_SOURCE_EDGE_NOT_REACHED": 2})
                else:
                    self.assertEqual(parallel["status"], "passed")
                    self.assertEqual(parallel["reached"], 16)

    def test_worker_inputs_are_prepared_once_and_survive_spawn_serialization(self):
        anchors = tuple(SimpleNamespace(anchor_id=str(i)) for i in range(32))
        with patch.object(preflight, "generate_mproj_state_recipes",
                          wraps=generate_mproj_state_recipes) as generate:
            inputs = campaign._prepare_directed_preflight_inputs(
                anchors=anchors, master_seed=7, instruction_limit=123,
            )
            restored = pickle.loads(pickle.dumps(inputs))
            self.assertEqual(restored, inputs)
            runner = object()
            with (
                patch.object(preflight, "parse_mproj_cache", return_value=object()),
                patch.object(preflight, "MprojUnicornBoundaryRunner", return_value=runner),
                patch.object(preflight, "_directed_preflight_worker_runner", None),
                patch.object(preflight, "_directed_preflight_worker_inputs", None),
                patch.object(preflight, "_preflight_directed_source_recipes",
                             return_value={"status": "passed"}) as execute,
            ):
                campaign._initialize_directed_preflight_worker(
                    "/fixture/cache", "/fixture/source", "b" * 64, restored,
                )
                unit = _unit(source_pcs=(0x1000, 0x1004))
                for ordinal in range(8):
                    result = campaign._run_directed_preflight_worker(ordinal, unit)
                    self.assertEqual(result, (ordinal, {"status": "passed"}))
                    self.assertIs(execute.call_args.kwargs["inputs"], restored)
                    self.assertIs(execute.call_args.kwargs["runner"], runner)
                self.assertEqual(execute.call_count, 8)
            self.assertEqual(generate.call_count, 1)

    def test_parallel_empty_cohort_still_rejects_invalid_shared_inputs(self):
        anchor = SimpleNamespace(anchor_id="duplicate")
        for workers in (1, 2):
            for anchors, limit, reason in (
                ((anchor, anchor), 10, "duplicate anchor"),
                ((), 0, "invalid limit"),
            ):
                with self.subTest(workers=workers, reason=reason):
                    with self.assertRaisesRegex(MprojCacheError, reason):
                        campaign.preflight_mproj_directed_source_recipes_parallel(
                            runner=object(), cache_path=None, units=(),
                            anchors=anchors, master_seed=7, workers=workers,
                            instruction_limit=limit,
                        )

    def test_elf_patch_merge_preserves_full_state_and_rejects_overlaps(self):
        initial = materialize_mproj_generated_state(
            key=MprojDispatchKey.from_guest_id(0x1000, 0),
            recipe=generate_mproj_state_recipes(7)[0],
        )
        # Include exact duplicates, adjacent intervals, unsorted base patches,
        # both overlap directions, and containment in variable-length patches.
        for address in (0x4000, 0x8800):
            base = (
                MprojConcreteMemoryPatch("wide", address + 32, bytes(12)),
                MprojConcreteMemoryPatch("word", address, (3).to_bytes(4, "little")),
                MprojConcreteMemoryPatch("unaligned", address + 66, bytes(9)),
            )
            state = replace(initial, elf_memory_patches=base)
            for overrides in (
                {}, {address: 3}, {address + 4: 7, address + 28: 9},
                {address: 4}, {address + 32: 0}, {address + 36: 0},
                {address + 64: 0}, {address + 72: 0},
            ):
                with self.subTest(address=address, overrides=overrides):
                    recipe = _recipe(overrides)
                    try:
                        expected = _legacy_patches(base, recipe.elf_memory_u32_overrides)
                    except MprojCacheError:
                        with self.assertRaisesRegex(MprojCacheError, "MPROJ_CFG_RECIPE"):
                            campaign._materialize_directed_path_state(state=state, recipe=recipe)
                    else:
                        actual = campaign._materialize_directed_path_state(state=state, recipe=recipe)
                        expected_state = replace(state, elf_memory_patches=expected)
                        self.assertEqual(actual.as_record(include_data=True), expected_state.as_record(include_data=True))
                        self.assertEqual(actual.concrete_state_id, expected_state.concrete_state_id)
                        self.assertEqual(state.elf_memory_patches, base)
            with self.assertRaisesRegex(MprojCacheError, "MPROJ_CFG_RECIPE"):
                _recipe({address + 16: 1, address + 18: 2})


if __name__ == "__main__":
    unittest.main()
