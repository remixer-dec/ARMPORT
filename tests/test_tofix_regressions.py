"""Regressions for the confirmed defects assessed in .tofix.md."""

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from types import SimpleNamespace as Record
from unittest.mock import Mock, patch
import unittest

import capstone
import unicorn
from unicorn import arm64_const

from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign import (
    GUEST_DATA_BASE, generate_mproj_state_recipes, materialize_mproj_generated_state,
)
from armport.mproj_cfg import MprojDirectedPathRecipe
from armport.mproj_dispatcher import MprojDispatchKey
from armport.mproj_emulator import (
    MprojUnicornBoundaryRunner,
    _CacheVectorDefinitions, _CacheVectorSlice, _cache_joined_gpr_pair_matches,
    _host_vector_register, _vector_register_shape,
)
from armport.mproj_unit_campaign import (
    _materialize_directed_fault_state, _materialize_solved_access_pages,
)
from armport.mproj_unicorn_resources import _OwnedEngine, UnicornMeasurements


def initial_state():
    return materialize_mproj_generated_state(
        key=MprojDispatchKey.from_guest_id(0x1000, 0),
        recipe=generate_mproj_state_recipes(master_seed=89)[0],
    )


class ConfirmedEmulatorFixTests(unittest.TestCase):
    def test_alias_write_order_projects_latest_bytes_and_preserves_other_lanes(self):
        runner = object.__new__(MprojUnicornBoundaryRunner)
        runner._concrete_exit_state = lambda **values: values["vector_image"]
        for q in (0, 5):
            d, s = q * 2, q * 4
            for sequence in (
                [(f"d{d}", 2, b"abcdefgh"), (f"s{s}", 7, b"WXYZ"),
                 (f"d{d}", 9, b"12345678")],
                [(f"q{q}", 2, b"abcdefghijklmnop"),
                 (f"d{d}", 7, b"12345678"), (f"s{s}", 9, b"WXYZ")],
            ):
                definitions = _CacheVectorDefinitions()
                expected = bytearray(256)
                engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
                engine.mem_map(0x1000, 4096)
                for guest, host, data in sequence:
                    definitions[guest] = _CacheVectorSlice(host, f"q{host}", 0, len(data))
                    engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{host}"), int.from_bytes(data, "little"))
                    offset, width = _vector_register_shape(guest)
                    expected[offset:offset + width] = data
                captured = runner._capture_cache_state(
                    engine=engine, initial=initial_state(),
                    next_key=MprojDispatchKey.from_guest_id(0x1004, 0),
                    profile=Record(vector_bindings=(), capture_vectors=lambda *args: bytes(256)),
                    native_sp=0x1000, fault_restart=None, apply_fault_adjustment=False,
                    projection=Record(project_vector_image=lambda **values: values["executed"]),
                    projected_vector_registers=definitions, fpscr_nzcv=0,
                )
                self.assertEqual(captured, bytes(expected))
                # A new unrelated guest cannot steal surviving host bytes.
                with self.assertRaisesRegex(MprojCacheError, "clobbers live guest bytes"):
                    definitions["d30"] = _CacheVectorSlice(9, "d9", 0, 8)

    def test_packed_gpr_transfer_requires_explicit_construction(self):
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        for low, high, joined in ((0, 1, 16), (5, 8, 20)):
            arguments = dict(cache_start=0, before_offset=4, joined_register=f"x{joined}",
                             low_guest=f"r{low}", high_guest=f"r{high}")
            # ORR Xd, Xn, Xm, LSL #32 packs the two entry words.
            word = 0xAA000000 | (high << 16) | (32 << 10) | (low << 5) | joined
            code = word.to_bytes(4, "little")
            decoded = {item.address: item for item in decoder.disasm(code, 0)}
            self.assertTrue(_cache_joined_gpr_pair_matches(decoded=decoded, **arguments))
            engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
            engine.mem_map(0x1000, 4096)
            engine.mem_write(0x1000, code)
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{low}"), 0x12345678)
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{high}"), 0x9ABCDEF0)
            engine.emu_start(0x1000, 0x1004)
            self.assertEqual(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{joined}")), 0x9ABCDEF012345678)
            bad = (word ^ (1 << 10)).to_bytes(4, "little")
            self.assertFalse(_cache_joined_gpr_pair_matches(
                decoded={item.address: item for item in decoder.disasm(bad, 0)}, **arguments))
            self.assertFalse(_cache_joined_gpr_pair_matches(decoded={}, **arguments))
        self.assertFalse(_cache_joined_gpr_pair_matches(
            decoded={}, cache_start=0, before_offset=4,
            joined_register="x2", low_guest="r2", high_guest="r3"))

    def test_guest_register_limits_are_separate_from_host_views(self):
        for name, expected in (("s31", (124, 4)), ("d31", (248, 8)), ("q15", (240, 16))):
            self.assertEqual(_vector_register_shape(name), expected)
        for name in ("s32", "s63", "d32", "q16", "s-1", "v0"):
            self.assertIsNone(_vector_register_shape(name))
        self.assertEqual(_host_vector_register("q31"), (31, 16))

    def test_identical_elf_declarations_avoid_readback_on_map_and_restore(self):
        for start in (0x1000, 0x5000):
            for file_size in (0, 2048, 4096):
                data = b"a" * file_size
                baseline = data + bytes(4096 - file_size)
                elf = Record(name="elf", start=start, data=data, memory_size=4096, permissions="rw")
                state = _materialize_solved_access_pages(initial_state(), ((start, 4),), elf_regions=(elf,))
                guest = next(item for item in state.memory if item.start == start)
                self.assertEqual(guest.data, baseline)
                runner = object.__new__(MprojUnicornBoundaryRunner)
                runner.measurements = UnicornMeasurements()
                runner.elf_regions = (elf,)
                runner._elf_page_templates = {start: baseline}
                runner._elf_page_permissions = {start: 3}
                state = Record(memory=(guest,), elf_memory_patches=())
                engine = _OwnedEngine(unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM), runner.measurements)
                runner._map_shared_memory(engine, state)
                for _ in range(2):
                    self.assertIs(engine.logical_read(start, baseline), baseline)
                    self.assertEqual(runner.measurements.counts["readback_bytes"], 0)
                    engine.mem_write(start, b"changed")
                    self.assertEqual(engine.logical_read(start, baseline)[:7], b"changed")
                    runner._restore_shared_memory(engine, state, dirty={"elf"}, prior_overlays=set())
                    runner.measurements.counts["readback_bytes"] = 0
                # Differing and partial overlays must still read back memory.
                for overlay in (
                    replace(guest, data=b"z" + baseline[1:]),
                    replace(guest, start=start - 4),
                    replace(guest, permissions="r"),
                ):
                    engine.dirty_pages.clear()
                    runner._mark_initial_overlaps(engine, Record(memory=(overlay,)))
                    self.assertIn(start // 4096, engine.dirty_pages)

    def test_directed_fault_rehomes_dependency_into_immutable_elf(self):
        for start in (0x4000, 0x9000):
            pointer = GUEST_DATA_BASE + 0x1400
            elf = Record(name="literal", start=start, data=pointer.to_bytes(4, "little") + bytes(4092),
                         memory_size=4096, permissions="r")
            common = dict(access_engine_version="paired-ordered-events-v3-per-event-restart",
                          access_size=4, source_condition="al")
            equation = {"coefficients": {"r0": 1}, "constant": 0}
            accesses = (
                {**common, "access_event_ordinal": 0, "fault_id": "load", "source_address": {"base": "r0"},
                 "source_entry_address_equation": equation},
                {**common, "access_event_ordinal": 1, "fault_id": "fault", "source_address": {"base": "r1"},
                 "source_entry_address_equation": {
                     "coefficients": {}, "constant": 0, "load_coefficients": {"0": 1},
                     "load_value_model": "per-load-ssa-v1", "load_materializations": [{
                         "ordinal": 0, "destination_register": "r1", "width": 4, "address_equation": equation,
                     }],
                 }},
            )
            recipe = MprojDirectedPathRecipe.create(
                target_outcome_id="a" * 64, branch_guest_pc=0x1008, desired_outcome="fallthrough",
                gpr_overrides={0: start}, vector_u32_overrides={}, guest_data_u32_overrides={},
                nzcv_override=None, derivation="immutable_dependency",
            )
            arguments = dict(state=initial_state(), recipe=recipe, accesses=accesses, focus_fault_id="fault")
            solved = _materialize_directed_fault_state(elf_regions=iter((elf,)), **arguments)
            region = next(item for item in solved.memory if item.start == start)
            self.assertEqual(region.data, elf.data)
            self.assertEqual(region.permissions, "r")
            self.assertEqual(solved.boundary.gpr_r0_r14[0], start)
            # An ambiguous immutable source must not silently choose a value.
            with self.assertRaisesRegex(MprojCacheError, "ambiguous"):
                _materialize_directed_fault_state(elf_regions=(elf, elf), **arguments)


class CachePlanFailureTests(unittest.TestCase):
    def test_pool_death_reports_stop_without_writing_or_retrying(self):
        from concurrent.futures.process import BrokenProcessPool
        from tools import mproj_unit_cache_plan as plan

        for counters, expected, reason in (
            ((None, None), 1, "UNCONFIRMED_WORKER_DEATH decision=STOP"),
            ((2, 2), 1, "UNCONFIRMED_WORKER_DEATH decision=STOP"),
            ((2, 3), 137, "CONFIRMED_OOM decision=RETRY_WITH_FEWER_WORKERS"),
        ):
            executor = Mock()
            executor.submit.side_effect = BrokenProcessPool()
            output = StringIO()
            with (
                patch("sys.argv", ["plan", "source", "cache", "units", "anchors", "--runtime", "runtime",
                                   "--plans", "plans", "--report", "report", "--workers", "2"]),
                patch.object(plan, "read_jsonl", return_value=[{}, {}]),
                patch.object(plan.MprojVerificationUnit, "from_record", return_value=Record()),
                patch.object(plan, "sha256_file", return_value="opaque"),
                patch.object(plan, "effective_cpu_limit", return_value=2),
                patch.object(plan, "_cgroup_oom_kills", side_effect=counters),
                patch.object(plan, "ProcessPoolExecutor", return_value=executor) as factory,
                patch.object(plan, "write_jsonl") as write_plans,
                patch.object(plan, "write_json") as write_report,
                redirect_stdout(output),
            ):
                self.assertEqual(plan.main(), expected)
            self.assertIn(reason, output.getvalue())
            factory.assert_called_once()
            executor.shutdown.assert_called_once_with(wait=True, cancel_futures=True)
            write_plans.assert_not_called()
            write_report.assert_not_called()
