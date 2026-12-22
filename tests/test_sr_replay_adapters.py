"""Independent adapter family behavior, not a narrowed game replay cohort."""
from __future__ import annotations

import base64
import copy
import json
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from armport.io import write_json
from armport.sr_replay import ReplaySession, build_replay_plan
from armport.sr_replay_trace import buffer_record, write_trace
from armport.sr_replay_adapters import (GuestMemory, HandleTable, ReplayAdapters,
                                       ReplayContract, ReplayEffect)
from armport.sr_replay_payloads import load_payloads, write_payloads
from armport.sr_trace import BufferRule, TraceError, load_trace_plan
from tests.fixtures.sr_replay_fixture import meta, plan, record


class SrReplayAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sr-e2-adapters-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan_path, self.reference = self.root / "plan.json", self.root / "reference.trace"
        self.sidecar = self.root / "payloads.json"

    def save(self, imports, rows, payloads=None):
        p = plan(imports)
        write_json(self.plan_path, p)
        write_trace(self.reference, p, rows)
        if payloads is not None:
            write_payloads(self.sidecar, p, self.reference, payloads)
        return p

    def adapters(self, contracts, **kwargs):
        return ReplayAdapters(self.plan_path, self.reference, contracts, **kwargs)

    def session(self, adapters, symbols=None, **kwargs):
        return ReplaySession(self.plan_path, self.reference,
                             symbols if symbols is not None else list(adapters.contracts), adapters=adapters, **kwargs)

    def output_fixture(self, *, symbol="sample", count=4, address=100, result=4,
                       rule="result_min_arg", unit=1, data=b"test"):
        m = meta(0, symbol, ["gptr(out,bytes)", "int32"])
        m["buffers"] = [BufferRule(0, "post", rule, a=1, unit=unit).as_record()]
        row = record(symbol, 0, classes=["gptr(out,bytes)", "int32"], words=[[address], [count]], result=[result, 0])
        row["buffers"] = [buffer_record(0, "post", data)]
        p = self.save([m], [row], {(1, 0, 0, "post"): data})
        c = ReplayContract(("gptr(out,bytes)", "int32"), "int32", "outputs")
        return p, row, c

    def test_output_family_generalizes_symbol_address_unit_and_count(self):
        for index, (name, size, unit) in enumerate((("sample", 4, 1), ("another_api", 3, 2), ("third_api", 0, 4))):
            with self.subTest(name=name):
                if index:
                    self.root = self.root / name
                    self.root.mkdir()
                    self.plan_path, self.reference, self.sidecar = (self.root / n for n in ("plan.json", "reference.trace", "payloads.json"))
                data = bytes(range(size * unit))
                _, row, c = self.output_fixture(symbol=name, count=size, data=data, unit=unit, rule="arg")
                memory = GuestMemory(bytearray(b"?" * 64), base=500)
                a = self.adapters({name: c}, payloads=self.sidecar, memory=memory)
                s = self.session(a)
                actual = copy.deepcopy(row)
                actual["arguments"][0]["words"] = [507]
                actual["buffers"] = []
                self.assertEqual(s.enter(actual), {"result": row["result"], "errno": 0})
                self.assertEqual(memory.data[7:7+len(data)], data)
                s.finish()

    def test_output_validates_reference_extent(self):
        _, row, c = self.output_fixture(count=3, data=b"test")
        a = self.adapters({"sample": c}, payloads=self.sidecar, memory=GuestMemory(bytearray(256)))
        result = build_replay_plan(self.plan_path, self.reference, ["sample"], adapters=a)
        self.assertEqual(result["unsupported"], {"sample": "output_extent_capture_differs"})

    def test_fixed_output_extent_has_no_count_argument(self):
        m = meta(0, "locale_observation", ["gptr(out,bytes)"], "void")
        m["buffers"] = [BufferRule(0, "post", "fixed", a=2).as_record()]
        row = record("locale_observation", 0, classes=["gptr(out,bytes)"], words=[[100]], returned="void")
        row["buffers"] = [buffer_record(0, "post", b"US")]
        self.save([m], [row], {(1, 0, 0, "post"): b"US"})
        memory = GuestMemory(bytearray(2), base=500)
        session = self.session(self.adapters({"locale_observation": ReplayContract(("gptr(out,bytes)",), "void", "outputs")},
                                            memory=memory, payloads=self.sidecar))
        actual = copy.deepcopy(row)
        actual["arguments"][0]["words"] = [500]
        actual["buffers"] = []
        session.enter(actual)
        session.finish()
        self.assertEqual(memory.data, b"US")

    def test_legacy_adapter_descriptor_unchanged_by_optional_pointer_relation(self):
        from dataclasses import asdict
        _, _, c = self.output_fixture()
        a = self.adapters({"sample": c})
        expected = asdict(c)
        expected.pop("return_buffer_argument")
        self.assertEqual(a.descriptor(), {"contracts": {"sample": expected}, "effects": {}})

    def test_bounded_string_short_capture_requires_terminator_and_count_bound(self):
        for index, (data, count, actual_bytes, expected_error) in enumerate(((b"ab", 4, b"abx", "terminator"),
                                                        (b"abc", 2, b"abc", "input_extent_capture_differs"),
                                                        (b"a\0", 4, b"a\0\0", "early terminator"))):
            with self.subTest(data=data, count=count):
                self.reference = self.root / f"bounded-{index}.trace"
                m = meta(0, "bounded", ["gptr(in,bytes)", "uint32"])
                m["buffers"] = [BufferRule(0, "pre", "cstring_arg", a=1).as_record()]
                row = record("bounded", 0, classes=["gptr(in,bytes)", "uint32"], words=[[100], [count]])
                row["buffers"] = [buffer_record(0, "pre", data)]
                self.save([m], [row])
                a = self.adapters({"bounded": ReplayContract(("gptr(in,bytes)", "uint32"), "int32", "observe")},
                                  memory=GuestMemory(bytearray(actual_bytes), base=500))
                actual = copy.deepcopy(row)
                actual["arguments"][0]["words"] = [500]
                with self.assertRaisesRegex(TraceError, expected_error):
                    self.session(a).enter(actual)


    def test_numeric_extents_match_typed_checked_capture_arithmetic(self):
        row = record("numeric", 0, classes=["uint32", "uint32"], words=[[3], [5]], result=[4, 0])
        self.assertEqual(ReplayAdapters._extent(BufferRule(0, "post", "result_min_arg", a=0, unit=4).as_record(), row), 12)
        for returned, words in (("int32", [0xffffffff, 0]), ("int64_pair", [0, 0x80000000]), ("int64", [0xffffffff, 0xffffffff])):
            row.update(return_class=returned, result=words)
            self.assertEqual(ReplayAdapters._extent(BufferRule(0, "post", "result_mul_arg", a=1).as_record(), row), 0)
        row.update(return_class="uint64", result=[0xffffffff, 0xffffffff])
        for rule in (BufferRule(0, "post", "result_mul_arg", a=0), BufferRule(0, "post", "unknown")):
            with self.assertRaises(TraceError):
                ReplayAdapters._extent(rule.as_record(), row)
        row.update(return_class="f64_softfp", result=[0, 0])
        with self.assertRaisesRegex(TraceError, "numeric result"):
            ReplayAdapters._extent(BufferRule(0, "post", "result_min_arg", a=0).as_record(), row)
        row["arguments"][0]["words"] = [0xffffffff]
        with self.assertRaisesRegex(TraceError, "capture bound"):
            ReplayAdapters._extent(BufferRule(0, "post", "arg_mul_arg", a=0, b=1).as_record(), row)

    def test_extent_overflow_is_an_admission_reason_not_a_wrapped_success(self):
        _, _, c = self.output_fixture(count=0xffffffff, data=b"", rule="arg", unit=255)
        a = self.adapters({"sample": c}, memory=GuestMemory(bytearray(256)), payloads=self.sidecar)
        result = build_replay_plan(self.plan_path, self.reference, ["sample"], adapters=a)
        self.assertEqual(result["unsupported"], {"sample": "buffer_extent_contract_invalid"})

    def test_formatted_output_extents_include_nul_and_do_not_restore_failed_output(self):
        row = record("numeric", 0, classes=["uint32"], words=[[8]], result=[5, 0])
        bounded = BufferRule(0, "post", "result_nul_min_arg", a=0).as_record()
        unbounded = BufferRule(0, "post", "result_nul").as_record()
        self.assertEqual(ReplayAdapters._extent(unbounded, row), 6)
        for count, length in ((0, 0), (1, 1), (4, 4), (8, 6)):
            row["arguments"][0]["words"] = [count]
            self.assertEqual(ReplayAdapters._extent(bounded, row), length)
        row["result"] = [0xffffffff, 0]
        for rule in (bounded, unbounded):
            with self.assertRaisesRegex(TraceError, "failed formatting"):
                ReplayAdapters._extent(rule, row)
        row.update(return_class="uint64", result=[0xffffffff, 0xffffffff])
        self.assertEqual(ReplayAdapters._extent(bounded, row), 8)
        with self.assertRaisesRegex(TraceError, "capture bound"):
            ReplayAdapters._extent(unbounded, row)
        bounded["unit"] = 4
        with self.assertRaisesRegex(TraceError, "output unit"):
            ReplayAdapters._extent(bounded, row)

    def test_missing_payload_and_digest_only_reference_are_not_admitted(self):
        self.output_fixture()
        c = ReplayContract(("gptr(out,bytes)", "int32"), "int32", "outputs")
        a = self.adapters({"sample": c}, memory=GuestMemory(bytearray(256)))
        with self.assertRaisesRegex(TraceError, "output_payload_missing"):
            self.session(a)

    def test_string_terminator_and_unknown_output_extents_fail_closed(self):
        for index, kind in enumerate(("cstring", "wstring", "unknown")):
            m = meta(0, "text", ["gptr(out,bytes)"])
            m["buffers"] = [BufferRule(0, "post", kind).as_record()]
            row = record("text", 0, classes=["gptr(out,bytes)"], words=[[100]])
            row["buffers"] = [buffer_record(0, "post", b"text")]
            p = plan([m])
            write_json(self.plan_path, p)
            path = self.root / f"reference-{index}.trace"
            write_trace(path, p, [row])
            a = ReplayAdapters(self.plan_path, path, {"text": ReplayContract(("gptr(out,bytes)",), "int32", "outputs")})
            result = build_replay_plan(self.plan_path, path, ["text"], adapters=a)
            self.assertIn(result["unsupported"]["text"], {"output_extent_not_replay_complete", "output_extent_rule_not_supported"})

    def test_batch_memory_bounds_and_alias_conflicts_fail_before_any_write(self):
        memory = GuestMemory(bytearray(b"unchanged"), base=100)
        for writes in (((101, b"XX"), (108, b"too long")), ((101, b"abcd"), (102, b"XXX"))):
            with self.assertRaisesRegex(TraceError, "ADAPTER_MEMORY"):
                memory.write_many(writes)
            self.assertEqual(memory.data, b"unchanged")
        memory.write_many(((101, b"abcd"), (102, b"bc")))
        self.assertEqual(memory.data[1:5], b"abcd")

    def test_output_bounds_failure_is_terminal_and_preserves_memory(self):
        _, row, c = self.output_fixture()
        memory = GuestMemory(bytearray(b"original"), base=500)
        s = self.session(self.adapters({"sample": c}, payloads=self.sidecar, memory=memory))
        actual = copy.deepcopy(row)
        actual["buffers"] = []
        actual["arguments"][0]["words"] = [506]
        with self.assertRaisesRegex(TraceError, "ADAPTER_MEMORY"):
            s.enter(actual)
        self.assertEqual(memory.data, b"original")
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            s.enter(actual)

    def test_payload_roundtrip_is_trace_bound_immutable_and_exclusive(self):
        p, _, _ = self.output_fixture()
        a = self.adapters({})
        loaded = load_payloads(self.sidecar, p, a.trace_id, a.records)
        self.assertEqual(loaded[1, 0, 0, "post"], b"test")
        with self.assertRaises(TypeError):
            loaded[1, 0, 0, "post"] = b"fake"
        original = self.sidecar.read_bytes()
        with self.assertRaises(FileExistsError):
            write_payloads(self.sidecar, p, self.reference, {(1, 0, 0, "post"): b"test"})
        self.assertEqual(self.sidecar.read_bytes(), original)
        with self.assertRaisesRegex(TraceError, "PAYLOAD_BINDING"):
            load_payloads(self.sidecar, p, "00" * 32, a.records)

    def test_payload_corruption_unknown_coordinates_duplicates_and_boolean_keys_reject(self):
        p, _, _ = self.output_fixture()
        original = json.loads(self.sidecar.read_text())
        a = self.adapters({})
        mutations = (lambda b: b["buffers"][0].update(data_base64=base64.b64encode(b"fake").decode()),
                     lambda b: b["buffers"][0].update(argument=99),
                     lambda b: b["buffers"].append(copy.deepcopy(b["buffers"][0])),
                     lambda b: b["buffers"][0].update(thread=True),
                     lambda b: b["buffers"][0].update(data_base64="!!!"))
        for index, mutate in enumerate(mutations):
            changed = copy.deepcopy(original)
            mutate(changed)
            path = self.root / f"bad-{index}.json"
            write_json(path, changed)
            with self.assertRaisesRegex(TraceError, "PAYLOAD"):
                load_payloads(path, p, a.trace_id, a.records)

    def test_payload_writer_rejects_fabricated_bytes_before_creating_artifact(self):
        p, _, _ = self.output_fixture()
        path = self.root / "fake.json"
        with self.assertRaisesRegex(TraceError, "PAYLOAD_BINDING"):
            write_payloads(path, p, self.reference, {(1, 0, 0, "post"): b"fake"})
        self.assertFalse(path.exists())

    def test_typed_handle_creation_use_release_and_address_reuse(self):
        cls = "handle(Widget)"
        imports = [meta(0, "create", [], cls), meta(1, "inspect", [cls]), meta(2, "release", [cls])]
        rows = [record("create", 0, returned=cls, result=[100, 0]),
                record("inspect", 1, classes=[cls], words=[[100]], result=[7, 0]),
                record("release", 2, classes=[cls], words=[[100]]),
                record("create", 3, returned=cls, result=[100, 0]),
                record("inspect", 4, classes=[cls], words=[[100]], result=[8, 0])]
        self.save(imports, rows)
        ids = iter((500, 600))
        contracts = {"create": ReplayContract((), cls, "handle", handle_result="create"),
                     "inspect": ReplayContract((cls,), "int32", "handle"),
                     "release": ReplayContract((cls,), "int32", "handle", release_argument=0, release_result=0)}
        a = self.adapters(contracts, allocate_handle=lambda domain: next(ids))
        s = self.session(a)
        for index, row in enumerate(rows):
            actual = copy.deepcopy(row)
            if actual["arguments"]:
                actual["arguments"][0]["words"] = [500 if index < 3 else 600]
            result = s.enter(actual)
            self.assertEqual(result["result"][0], (500 if index == 0 else 600) if row["name"] == "create" else row["result"][0])
        s.finish()

    def test_handle_bindings_are_typed_injective_and_released_uses_reject(self):
        table = HandleTable()
        table.bind("handle(A)", 10, 100)
        table.bind("handle(B)", 10, 100)
        with self.assertRaisesRegex(TraceError, "duplicate/aliased"):
            table.bind("handle(A)", 20, 100)
        table.release("handle(A)", 10)
        with self.assertRaisesRegex(TraceError, "unknown or released"):
            table.lookup("handle(A)", 10)
        self.assertEqual(table.lookup("handle(B)", 10), 100)

    def test_handle_lookup_never_fabricates_an_external_host_object(self):
        cls = "handle(External)"
        row = record("borrow", 0, returned=cls, result=[10, 0])
        self.save([meta(0, "borrow", [], cls)], [row])
        c = ReplayContract((), cls, "handle", handle_result="lookup")
        with self.assertRaisesRegex(TraceError, "external_handle_binding_missing"):
            self.session(self.adapters({"borrow": c}))
        handles = HandleTable()
        handles.bind(cls, 10, 900)
        s = self.session(self.adapters({"borrow": c}, handles=handles))
        self.assertEqual(s.enter(row)["result"], [900, 0])
        s.finish()

    def test_virtual_handle_live_consumer_and_guest_heap_pointer_results_are_blocked(self):
        cls = "handle(Widget)"
        self.save([meta(0, "create", [], cls), meta(1, "live_use", [cls])],
                  [record("create", 0, returned=cls, result=[10, 0])])
        a = self.adapters({"create": ReplayContract((), cls, "handle", handle_result="create")}, allocate_handle=lambda d: 100)
        with self.assertRaisesRegex(TraceError, "virtual_handle_live_consumer"):
            self.session(a)
        with self.assertRaisesRegex(TraceError, "ADAPTER_CONTRACT"):
            ReplayContract((), "gptr(out,heap)", "handle", handle_result="create")

    def test_effect_family_executes_provider_before_returning_reference_result(self):
        row = record("sink", 0, classes=["int32"], words=[[7]], result=[3, 0])
        row["errno"] = 9
        self.save([meta(0, "sink", ["int32"])], [row])
        calls = []
        c = ReplayContract(("int32",), "int32", "effect", effect="sink_semantics")
        a = self.adapters({"sink": c}, effects={"sink_semantics": ReplayEffect("v1", calls.append)})
        s = self.session(a)
        self.assertEqual(s.enter(row), {"result": [3, 0], "errno": 9})
        self.assertEqual((calls[0].symbol, calls[0].arguments), ("sink", ((7,),)))
        with self.assertRaises(FrozenInstanceError):
            calls[0].errno = 0
        s.finish()

    def test_effect_without_provider_is_blocked_and_provider_failure_is_terminal(self):
        row = record("sink", 0)
        self.save([meta(0, "sink", [])], [row])
        c = ReplayContract((), "int32", "effect", effect="sink")
        with self.assertRaisesRegex(TraceError, "effect_implementation_missing"):
            self.session(self.adapters({"sink": c}))
        def fail(call):
            raise RuntimeError("effect failed")
        s = self.session(self.adapters({"sink": c}, effects={"sink": ReplayEffect("v1", fail)}))
        with self.assertRaisesRegex(TraceError, "ADAPTER_EFFECT"):
            s.enter(row)
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            s.enter(row)

    def test_observer_requires_explicit_contract_and_exact_signature(self):
        row = record("custom_observer", 0, classes=["int32"], words=[[1]], result=[5, 0])
        self.save([meta(0, "custom_observer", ["int32"])], [row])
        with self.assertRaisesRegex(TraceError, "side_effect_contract_not_supported"):
            ReplaySession(self.plan_path, self.reference, ["custom_observer"])
        wrong = self.adapters({"custom_observer": ReplayContract((), "int32", "observe")})
        with self.assertRaisesRegex(TraceError, "adapter_abi_contract_differs"):
            self.session(wrong)
        a = self.adapters({"custom_observer": ReplayContract(("int32",), "int32", "observe")})
        s = self.session(a)
        self.assertEqual(s.enter(row)["result"], [5, 0])
        s.finish()

    def test_sampled_contract_cannot_become_a_passing_subset(self):
        row = record("observe", 0)
        self.save([meta(0, "observe", [], policy="sample")], [row])
        a = self.adapters({"observe": ReplayContract((), "int32", "observe")})
        with self.assertRaisesRegex(TraceError, "sampled_or_passthrough_reference"):
            self.session(a)

    def test_contracts_are_immutable_session_bound_and_part_of_one_replay_identity(self):
        row = record("observe", 0)
        self.save([meta(0, "observe", [])], [row])
        c = ReplayContract((), "int32", "observe")
        with self.assertRaises(FrozenInstanceError):
            c.family = "effect"
        a = self.adapters({"observe": c})
        report = build_replay_plan(self.plan_path, self.reference, ["observe"], adapters=a)
        self.assertIn("adapter_contracts", report)
        self.session(a)
        with self.assertRaisesRegex(TraceError, "ADAPTER_SESSION"):
            self.session(a)
        other = self.root / "other.trace"
        write_trace(other, load_trace_plan(self.plan_path), [record("observe", 0, result=[1, 0])])
        with self.assertRaisesRegex(TraceError, "ADAPTER_BINDING"):
            build_replay_plan(self.plan_path, other, ["observe"], adapters=a)

    def test_malformed_contract_lifecycle_variadic_and_missing_extents_fail_closed(self):
        for kwargs in ({"parameters": ["int32"], "return_class": "int32", "family": "observe"},
                       {"parameters": (), "return_class": "int32", "family": "effect"},
                       {"parameters": (), "return_class": "int32", "family": "handle", "release_argument": 0}):
            with self.assertRaisesRegex(TraceError, "ADAPTER_CONTRACT"):
                ReplayContract(**kwargs)
        for index, cls in enumerate(("varargs(c_format_arg_2)", "gfnptr(callback)", "gptr(out,bytes)")):
            p = plan([meta(0, "unsafe", [cls])])
            write_json(self.plan_path, p)
            path = self.root / f"unsafe-{index}.trace"
            write_trace(path, p, [record("unsafe", 0, classes=[cls], words=[[100]])])
            a = ReplayAdapters(self.plan_path, path, {"unsafe": ReplayContract((cls,), "int32", "observe")})
            self.assertEqual(build_replay_plan(self.plan_path, path, ["unsafe"], adapters=a)["decision"], "BLOCKED")

    def test_effect_checks_input_bytes_and_does_not_run_on_argument_divergence(self):
        m = meta(0, "sink_bytes", ["gptr(in,bytes)", "int32"])
        m["buffers"] = [BufferRule(0, "pre", "arg", a=1).as_record()]
        row = record("sink_bytes", 0, classes=["gptr(in,bytes)", "int32"], words=[[100], [4]], result=[4, 0])
        row["buffers"] = [buffer_record(0, "pre", b"data")]
        self.save([m], [row])
        c = ReplayContract(("gptr(in,bytes)", "int32"), "int32", "effect", effect="sink")
        calls = []
        effects = {"sink": ReplayEffect("v1", lambda call: calls.append(call.inputs[0][1]))}
        memory = GuestMemory(bytearray(b"data"), base=500)
        actual = copy.deepcopy(row)
        actual["arguments"][0]["words"] = [500]
        s = self.session(self.adapters({"sink_bytes": c}, memory=memory, effects=effects))
        self.assertEqual(s.enter(actual)["result"], [4, 0])
        self.assertEqual(calls, [b"data"])
        s.finish()
        calls.clear()
        wrong = self.session(self.adapters({"sink_bytes": c}, memory=GuestMemory(bytearray(b"fake"), base=500), effects=effects))
        with self.assertRaisesRegex(TraceError, "input memory differs"):
            wrong.enter(actual)
        self.assertEqual(calls, [])
        s = self.session(self.adapters({"sink_bytes": c}, memory=memory, effects=effects))
        actual["arguments"][1]["words"] = [5]
        with self.assertRaisesRegex(TraceError, "DIVERGENCE: arguments"):
            s.enter(actual)
        self.assertEqual(calls, [])

    def test_effect_output_validation_precedes_external_side_effect(self):
        _, row, _ = self.output_fixture()
        c = ReplayContract(("gptr(out,bytes)", "int32"), "int32", "effect", effect="io")
        calls = []
        a = self.adapters({"sample": c}, payloads=self.sidecar, memory=GuestMemory(bytearray(2), base=500),
                          effects={"io": ReplayEffect("v1", calls.append)})
        actual = copy.deepcopy(row)
        actual["arguments"][0]["words"] = [500]
        actual["buffers"] = []
        with self.assertRaisesRegex(TraceError, "ADAPTER_MEMORY"):
            self.session(a).enter(actual)
        self.assertEqual(calls, [])

    def test_reference_thread_payload_coordinates_survive_explicit_thread_mapping(self):
        m = meta(0, "output", ["gptr(out,bytes)", "int32"])
        m["buffers"] = [BufferRule(0, "post", "arg", a=1).as_record()]
        row = record("output", 0, thread=7, classes=["gptr(out,bytes)", "int32"], words=[[100], [2]], result=[2, 0])
        row["errno"] = -3
        row["buffers"] = [buffer_record(0, "post", b"ok")]
        self.save([m], [row], {(7, 0, 0, "post"): b"ok"})
        memory = GuestMemory(bytearray(8), base=500)
        c = ReplayContract(("gptr(out,bytes)", "int32"), "int32", "outputs")
        s = self.session(self.adapters({"output": c}, memory=memory, payloads=self.sidecar), thread_map={7: 90})
        actual = copy.deepcopy(row)
        actual["thread"] = 90
        actual["buffers"] = []
        actual["arguments"][0]["words"] = [502]
        # E1 exposes errno as its original unsigned 32-bit wire word.
        self.assertEqual(s.enter(actual), {"result": [2, 0], "errno": 0xfffffffd})
        self.assertEqual(memory.data[2:4], b"ok")
        s.finish()

    def test_zero_byte_null_output_and_guest_address_overflow(self):
        _, row, c = self.output_fixture(count=0, address=0, result=0, data=b"")
        memory = GuestMemory(bytearray(4), base=500)
        s = self.session(self.adapters({"sample": c}, payloads=self.sidecar, memory=memory))
        actual = copy.deepcopy(row)
        actual["buffers"] = []
        s.enter(actual)
        s.finish()
        with self.assertRaisesRegex(TraceError, "ADAPTER_MEMORY"):
            memory.write_many(((0xffffffff, b"XX"),))
        self.assertEqual(memory.data, bytes(4))

    def test_release_only_on_declared_success_and_use_after_release_is_terminal(self):
        cls = "handle(Widget)"
        imports = [meta(0, "release", [cls]), meta(1, "use", [cls])]
        rows = [record("release", 0, classes=[cls], words=[[10]], result=[1, 0]),
                record("use", 1, classes=[cls], words=[[10]]),
                record("release", 2, classes=[cls], words=[[10]]),
                record("use", 3, classes=[cls], words=[[10]])]
        self.save(imports, rows)
        table = HandleTable()
        table.bind(cls, 10, 500)
        contracts = {"release": ReplayContract((cls,), "int32", "handle", release_argument=0, release_result=0),
                     "use": ReplayContract((cls,), "int32", "handle")}
        s = self.session(self.adapters(contracts, handles=table))
        for row in rows[:3]:
            actual = copy.deepcopy(row)
            actual["arguments"][0]["words"] = [500]
            s.enter(actual)
        actual = copy.deepcopy(rows[3])
        actual["arguments"][0]["words"] = [500]
        with self.assertRaisesRegex(TraceError, "unknown or released"):
            s.enter(actual)
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            s.finish()

    def test_default_cohort_and_effect_revision_binding_are_not_weakened(self):
        self.save([meta(0, "getpid", []), meta(1, "unmodeled", [])],
                  [record("getpid", 0), record("unmodeled", 1)])
        a = self.adapters({"getpid": ReplayContract((), "int32", "observe")})
        report = build_replay_plan(self.plan_path, self.reference, ["getpid", "unmodeled"], adapters=a)
        self.assertEqual(report["decision"], "BLOCKED")
        self.assertEqual(report["symbols"], ["getpid", "unmodeled"])
        self.assertEqual(report["unsupported"], {"unmodeled": "side_effect_contract_not_supported"})
        c = ReplayContract((), "int32", "effect", effect="pid")
        ids = []
        for version in ("v1", "v2"):
            adapter = self.adapters({"getpid": c}, effects={"pid": ReplayEffect(version, lambda call: None)})
            ids.append(build_replay_plan(self.plan_path, self.reference, ["getpid"], adapters=adapter)["replay_plan_id"])
        self.assertNotEqual(*ids)

    def test_payload_resource_bound_and_duplicate_json_fields(self):
        from unittest.mock import patch
        p, _, _ = self.output_fixture()
        a = self.adapters({})
        with patch("armport.sr_replay_payloads.MAX_PAYLOAD_BYTES", 3):
            with self.assertRaisesRegex(TraceError, "PAYLOAD_LIMIT"):
                load_payloads(self.sidecar, p, a.trace_id, a.records)
        path = self.root / "duplicate-fields.json"
        path.write_text('{"schema":"a","schema":"b"}')
        with self.assertRaisesRegex(TraceError, "duplicate JSON field"):
            load_payloads(path, p, a.trace_id, a.records)

    def test_effect_callback_reentry_is_terminal_even_when_provider_catches_it(self):
        rows = [record("effect", 0), record("effect", 1)]
        self.save([meta(0, "effect", [])], rows)
        holder = []
        def reenter(call):
            try:
                holder[0].enter(rows[1])
            except TraceError:
                pass
        c = ReplayContract((), "int32", "effect", effect="callback")
        a = self.adapters({"effect": c}, effects={"callback": ReplayEffect("v1", reenter)})
        s = self.session(a)
        holder.append(s)
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            s.enter(rows[0])
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            s.finish()

    def test_unknown_scalar_class_and_observer_with_output_memory_are_not_admitted(self):
        m = meta(0, "observe", ["unknown_scalar"])
        row = record("observe", 0, classes=["unknown_scalar"], words=[[1]])
        self.save([m], [row])
        a = self.adapters({"observe": ReplayContract(("unknown_scalar",), "int32", "observe")})
        with self.assertRaisesRegex(TraceError, "adapter_abi_class_not_supported"):
            self.session(a)
        p = plan([meta(0, "output", ["gptr(out,bytes)", "int32"])])
        p["imports"][0]["buffers"] = [BufferRule(0, "post", "arg", a=1).as_record()]
        from armport.io import stable_digest
        p["trace_plan_id"] = stable_digest({k: v for k, v in p.items() if k != "trace_plan_id"})
        write_json(self.plan_path, p)
        path = self.root / "observer-output.trace"
        row = record("output", 0, classes=["gptr(out,bytes)", "int32"], words=[[100], [4]])
        row["buffers"] = [buffer_record(0, "post", b"test")]
        write_trace(path, p, [row])
        a = ReplayAdapters(self.plan_path, path, {"output": ReplayContract(("gptr(out,bytes)", "int32"), "int32", "observe")})
        with self.assertRaisesRegex(TraceError, "observer_has_output_memory"):
            ReplaySession(self.plan_path, path, ["output"], adapters=a)


if __name__ == "__main__":
    unittest.main()
