"""One lightweight checkpoint for the reviewed trust and mapping boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as Record
import unittest

import capstone

from armport.io import stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_emulator import (
    MprojUnicornBoundaryRunner,
    _CacheVectorDefinitions,
    _CacheVectorSlice,
    _GuestVectorWrites,
    _cache_joined_gpr_pair_matches,
    _folded_accumulator_input,
    _merge_vector_live_values,
    _validate_native_memory_guard,
)
from armport.mproj_integration_contracts import MprojIntegrationContractError
from armport.mproj_integration_stages import (
    IntegrationToolFailure,
    SemanticPreflightAdapter,
)
from armport.mproj_unit_integration import RUN_STAGES
from armport.mproj_unicorn_resources import _OwnedEngine, UnicornMeasurements
from armport.mproj_verification_ir import require_mproj_source_boundary


class MprojReviewBoundaryTests(unittest.TestCase):
    def test_review_boundary_smoke(self) -> None:
        # Syntax includes operator tools, which are not imported by the runner.
        root = Path(__file__).resolve().parents[1]
        for name in (
            "src/armport/mproj_emulator.py",
            "src/armport/mproj_execution_fpscr.py",
            "src/armport/mproj_execution_flags.py",
            "src/armport/mproj_execution_vectors.py",
            "src/armport/mproj_execution_images.py",
            "src/armport/mproj_execution_faults.py",
            "src/armport/mproj_cfg_models.py",
            "src/armport/mproj_cfg_graph.py",
            "src/armport/mproj_cfg_solver.py",
            "src/armport/mproj_builder_models.py",
            "src/armport/mproj_builder_delimiters.py",
            "src/armport/mproj_builder_linear.py",
            "src/armport/mproj_builder_cfg.py",
            "src/armport/mproj_builder_runtime.py",
            "src/armport/mproj_verification_ir.py",
            "src/armport/mproj_unit_integration.py",
            "src/armport/mproj_integration_stage_audit.py",
            "src/armport/mproj_integration_stage_base.py",
            "src/armport/mproj_integration_stage_campaign.py",
            "src/armport/mproj_integration_stage_canary.py",
            "src/armport/mproj_integration_stage_plan.py",
            "src/armport/mproj_integration_stage_preflight.py",
            "src/armport/mproj_integration_stages/__init__.py",
            "src/armport/mproj_integration_artifacts.py",
            "src/armport/mproj_integration_contracts.py",
            "src/armport/mproj_campaign_evidence.py",
            "src/armport/mproj_fp_semantics.py",
            "src/armport/mproj_flag_ownership.py",
            "src/armport/mproj_memory_events.py",
            "tools/mproj_fp_semantics_cohort_freeze.py",
            "tools/mproj_regression_suite_qualify.py",
            "tools/mproj_unit_campaign_run.py",
        ):
            compile((root / name).read_text(), name, "exec")

        require_mproj_source_boundary((Record(source_sha256="source-a"),), source_sha256="source-a")
        with self.assertRaises(MprojCacheError):
            require_mproj_source_boundary((Record(source_sha256="source-b"),), source_sha256="source-a")

        # Repeat at distinct guest ranges and host allocations; no fixed-PC rule.
        for guest_d, host in ((0, 4), (6, 13)):
            d, low, high = f"d{guest_d}", f"s{2 * guest_d}", f"s{2 * guest_d + 1}"
            wide = _CacheVectorSlice(host, f"d{host}", 0, 8)
            narrow = _CacheVectorSlice(host, f"s{host}", 0, 4)
            image = bytes(range(256))
            self.assertEqual(
                _merge_vector_live_values([(low, narrow), (d, wide)], image),
                _merge_vector_live_values([(d, wide), (low, narrow)], image),
            )
            with self.assertRaises(MprojCacheError):
                _merge_vector_live_values([(low, narrow), (high, narrow)], bytes(256))
            definitions = _CacheVectorDefinitions()
            definitions[d] = wide
            relocated = _CacheVectorSlice(host + 1, f"s{host + 1}", 0, 4)
            definitions[low] = relocated
            self.assertEqual(definitions.definitions[guest_d * 8 + 4], (host, 4))
            definitions[d] = wide
            self.assertTrue(definitions.matches(low, narrow))
            self.assertFalse(definitions.matches(low, relocated))
            self.assertIn(high, _GuestVectorWrites((d,)))
            with self.assertRaises(MprojCacheError):
                definitions[f"d{guest_d + 1}"] = wide

        for address in (64, 160):
            branch = Record(
                address=address,
                size=4,
                mnemonic="b.ne",
                operands=(Record(type=capstone.CS_OP_IMM, imm=address + 8),),
                groups=(capstone.CS_GRP_JUMP,),
                group_name=lambda group: (
                    "jump" if group == capstone.CS_GRP_JUMP else ""
                ),
            )
            access = Record(
                address=address + 4,
                size=4,
                mnemonic="ldr",
                operands=(
                    Record(type=capstone.CS_OP_REG, reg=1),
                    Record(
                        type=capstone.CS_OP_MEM,
                        mem=Record(base=2, index=0, disp=0),
                    ),
                ),
                reg_name=lambda register: {1: "x0", 2: "x1"}[register],
                writeback=False,
            )
            descriptors = ({
                "source_effect_id": "load",
                "source_guest_pc": 0x1000,
                "cache_instruction_offset": address + 4,
                "cache_event_subordinal": 0,
                "source_event_subordinal": 0,
                "source_event_count": 1,
                "source_condition": "eq",
                "access_size": 8,
                "access_class": "read",
                "fault_granularity": None,
            },)
            _validate_native_memory_guard(branch, descriptors, {address + 4: access}, cache_end=address + 16)
            branch.mnemonic = "b.eq"
            with self.assertRaises(MprojCacheError):
                _validate_native_memory_guard(branch, descriptors, {address + 4: access}, cache_end=address + 16)
            branch.mnemonic = "b.ne"
            branch.operands = (
                Record(type=capstone.CS_OP_IMM, imm=address + 12),
            )
            with self.assertRaises(MprojCacheError):
                _validate_native_memory_guard(branch, descriptors, {address + 4: access}, cache_end=address + 16)

        self.assertFalse(_cache_joined_gpr_pair_matches(decoded={}, cache_start=0, before_offset=4, joined_register="x2", low_guest="r2", high_guest="r3"))
        for destination, source in (("s0", "s1"), ("s8", "s11")):
            move = {"mnemonic": "vmov.f32", "register_writes": (destination,), "operands": ({"type": "register", "name": destination}, {"type": "register", "name": source})}
            self.assertEqual(_folded_accumulator_input((move,), 1, destination, "f32"), source)
            with self.assertRaises(MprojCacheError):
                _folded_accumulator_input(({**move, "mnemonic": "vmovne.f32"},), 1, destination, "f32")
            with self.assertRaises(MprojCacheError):
                _folded_accumulator_input((move, {"mnemonic": "cmp", "register_writes": ("cpsr",)}), 2, destination, "f32")

        self.assertLess(RUN_STAGES.index("state-delta"), RUN_STAGES.index("semantic-preflight"))
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            audit = {"status": "blocked", "decision": "STOP"}
            write_json(directory / "audit.json", {**audit, "report_id": stable_digest(audit)})
            adapter = object.__new__(SemanticPreflightAdapter)
            with self.assertRaises(IntegrationToolFailure):
                adapter.execute(Record(input_path=lambda role: directory / "audit.json"), None)
            replay = directory / "forward-replay" / "merged" / "evidence.jsonl"
            replay.parent.mkdir(parents=True)
            replay.write_text("")
            state = {"authoritative_forward_phase": "forward-replay", "fresh_replay_required": True, "fresh_replay_completed": True}
            self.assertEqual(authoritative_campaign_evidence(directory, state), replay)
            with self.assertRaises(MprojIntegrationContractError):
                authoritative_campaign_evidence(directory, {**state, "fresh_replay_completed": False})

        class Memory:
            def __init__(self):
                self.data = bytearray(4096)
                self.permissions = None
            def mem_map(self, *args):
                pass
            def mem_protect(self, start, size, permissions):
                self.permissions = permissions
            def mem_write(self, start, data):
                self.data[start - 4096:start - 4096 + len(data)] = data

        runner = object.__new__(MprojUnicornBoundaryRunner)
        runner.measurements = UnicornMeasurements()
        runner._elf_page_templates = {4096: b"aaaabbbb" + bytes(4088)}
        runner._elf_page_permissions = {4096: 3}
        runner.elf_regions = (
            Record(name="writable", start=4096, data=b"aaaaaaaa", memory_size=8, permissions="rw"),
            Record(name="readonly", start=4100, data=b"bbbb", memory_size=4, permissions="r"),
        )
        runner._validate_elf_memory_patches = lambda state: None
        state = Record(memory=(), elf_memory_patches=())
        engine = _OwnedEngine(Memory(), runner.measurements)
        runner._map_shared_memory(engine, state)
        fresh = bytes(engine.raw.data), engine.raw.permissions
        engine.mem_write(4096, b"changed!")
        runner._restore_shared_memory(engine, state, dirty={"writable"}, prior_overlays=set())
        self.assertEqual((bytes(engine.raw.data), engine.raw.permissions), fresh)
