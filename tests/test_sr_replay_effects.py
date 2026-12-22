"""API effects checked against independent byte/file behavior, not canned returns."""
import copy
import io
import os
import tempfile
import unittest
from pathlib import Path

from armport.io import write_json
from armport.sr_replay import ReplaySession
from armport.sr_replay_trace import buffer_record, write_trace
from armport.sr_replay_adapters import EffectCall, GuestMemory, ReplayAdapters, ReplayContract
from armport.sr_replay_effects import (memory_contract, memory_effect, write_effect, strncpy_contract,
                                       strncpy_effect, memchr_contract, memchr_effect, file_write_effect)
from armport.sr_replay_payloads import write_payloads
from armport.sr_trace import BufferRule, TraceError
from tests.fixtures.sr_replay_fixture import meta, plan, record


class SrReplayEffectTests(unittest.TestCase):
    def test_real_file_write_preserves_os_position_and_rejects_unbound_before_effect(self):
        from dataclasses import replace
        with tempfile.TemporaryFile() as file:
            file.write(b"original")
            file.seek(2)
            effect = file_write_effect({7: file.fileno()})
            call = EffectCall("supplied_file_write", 1, 0, ((7,), (100,), (3,)), (3, 0), 0, (), ((1, b"XYZ"),))
            effect.apply(call)
            self.assertEqual(file.tell(), 5)
            file.seek(0)
            self.assertEqual(file.read(), b"orXYZnal")
            before = file.tell()
            with self.assertRaisesRegex(TraceError, "unbound descriptor"):
                effect.apply(replace(call, arguments=((8,), (100,), (3,))))
            self.assertEqual(file.tell(), before)
            effect.apply(replace(call, arguments=((7,), (0,), (0,)), result=(0, 0), inputs=((1, b""),)))
            self.assertEqual(file.tell(), before)

    def test_real_file_write_error_errno_must_match_actual_readonly_descriptor(self):
        import errno
        from dataclasses import replace
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sandbox"
            descriptor = os.open(path, os.O_CREAT | os.O_RDONLY, 0o600)
            try:
                effect = file_write_effect({9: descriptor})
                call = EffectCall("write_alias", 1, 0, ((9,), (100,), (1,)), (0xffffffff, 0), errno.EBADF, (), ((1, b"x"),))
                effect.apply(call)
                for change in (dict(errno=errno.EACCES), dict(result=(1, 0))):
                    with self.subTest(change=change), self.assertRaises(TraceError):
                        effect.apply(replace(call, **change))
                self.assertEqual(path.stat().st_size, 0)
            finally:
                os.close(descriptor)

    def test_file_provider_rejects_blocking_resources_and_ended_lifetimes(self):
        read, write = os.pipe()
        try:
            with self.assertRaisesRegex(TraceError, "regular sandbox file"):
                file_write_effect({1: write})
        finally:
            os.close(read); os.close(write)
        with tempfile.TemporaryFile() as file:
            effect = file_write_effect({2: file.fileno()})
        call = EffectCall("write_alias", 1, 0, ((2,), (100,), (1,)), (1, 0), 0, (), ((1, b"x"),))
        with self.assertRaisesRegex(TraceError, "lifetime ended"):
            effect.apply(call)
        with self.assertRaises(TraceError):
            file_write_effect({True: 1})

    def test_memchr_remaps_first_match_and_null_against_libc(self):
        import ctypes
        libc = ctypes.CDLL(None)
        libc.memchr.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t]
        libc.memchr.restype = ctypes.c_void_p
        for data, value in ((b"abb", ord("b")), (b"ab\0c", 0), (b"\xffx", 0x1ff),
                            (b"ab", ord("z")), (b"", 0)):
            with self.subTest(data=data, value=value), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = ctypes.create_string_buffer(data)
                found = libc.memchr(source, value, len(data))
                offset = found - ctypes.addressof(source) if found else None
                classes = ("gptr(in,bytes)", "int32", "uint32")
                returned = "gptr(out,returned_object)"
                m = meta(0, "caller_selected_search", list(classes), returned)
                m["buffers"] = [BufferRule(0, "pre", "arg", a=2).as_record()]
                row = record(m["symbol"], 0, classes=list(classes), words=[[100], [value], [len(data)]],
                             returned=returned, result=[100 + offset if offset is not None else 0, 0])
                row["buffers"] = [buffer_record(0, "pre", data)]
                p = plan([m]); write_json(root / "plan.json", p)
                write_trace(root / "reference.trace", p, [row])
                a = ReplayAdapters(root / "plan.json", root / "reference.trace",
                    {m["symbol"]: memchr_contract(classes, returned)}, memory=GuestMemory(bytearray(data), base=500),
                    effects={"memchr": memchr_effect()})
                s = ReplaySession(root / "plan.json", root / "reference.trace", [m["symbol"]], adapters=a)
                actual = copy.deepcopy(row)
                actual["arguments"][0]["words"] = [500]
                expected = 500 + offset if offset is not None else 0
                self.assertEqual(s.enter(actual)["result"], [expected, 0])
                s.finish()

    def test_memchr_near_miss_later_match_or_missing_match_rejects(self):
        from dataclasses import replace
        call = EffectCall("alias", 1, 0, ((100,), (ord("b"),), (3,)), (101, 0), 0, (), ((0, b"abb"),))
        effect = memchr_effect()
        effect.apply(call)
        for change in (dict(result=(102, 0)), dict(result=(0, 0)), dict(result=(103, 0)),
                       dict(inputs=()), dict(inputs=((0, b"ab"),)), dict(outputs=((100, b"x"),))):
            with self.subTest(change=change), self.assertRaises(TraceError):
                effect.apply(replace(call, **change))
        with self.assertRaises(TraceError):
            memchr_contract(("int32", "int32", "uint32"), "gptr(out,bytes)")

    def test_strncpy_replay_padding_truncation_empty_and_zero_without_overread(self):
        # libc supplies an independent byte oracle, including non-NUL truncation.
        import ctypes
        libc = ctypes.CDLL(None)
        libc.strncpy.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        libc.strncpy.restype = ctypes.c_void_p
        for source, count in ((b"abc", 7), (b"abcdef", 3), (b"", 4), (b"x", 1), (b"unused", 0)):
            with self.subTest(source=source, count=count), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source_buffer = ctypes.create_string_buffer(source)
                output_buffer = ctypes.create_string_buffer(max(count, 1))
                libc.strncpy(output_buffer, source_buffer, count)
                output = output_buffer.raw[:count]
                captured = source[:count]
                classes = ("gptr(inout,nul_terminated)", "gptr(in,nul_terminated)", "int32")
                returned = "gptr(out,returned_object)"
                m = meta(0, "supplied_copy", list(classes), returned)
                m["buffers"] = [BufferRule(1, "pre", "cstring_arg", a=2).as_record(), BufferRule(0, "post", "arg", a=2).as_record()]
                row = record("supplied_copy", 0, classes=list(classes), words=[[100], [200], [count]], result=[100, 0], returned=returned)
                row["buffers"] = [buffer_record(1, "pre", captured), buffer_record(0, "post", output)]
                p = plan([m]); write_json(root / "plan.json", p)
                write_trace(root / "reference.trace", p, [row])
                write_payloads(root / "payloads.json", p, root / "reference.trace", {(1, 0, 0, "post"): output})
                # A truncated source ends exactly at the window boundary.
                actual_source = captured + (b"\0" if len(captured) < count else b"")
                memory = GuestMemory(bytearray(b"?" * 16 + actual_source), base=500)
                a = ReplayAdapters(root / "plan.json", root / "reference.trace",
                    {"supplied_copy": strncpy_contract(classes, returned)}, memory=memory,
                    payloads=root / "payloads.json", effects={"strncpy": strncpy_effect()})
                s = ReplaySession(root / "plan.json", root / "reference.trace", ["supplied_copy"], adapters=a)
                actual = copy.deepcopy(row)
                actual["arguments"][0]["words"] = [500]
                actual["arguments"][1]["words"] = [516]
                actual["buffers"] = row["buffers"][:1]
                self.assertEqual(s.enter(actual)["result"], [500, 0])
                self.assertEqual(memory.read(500, count), output)
                s.finish()

    def test_strncpy_bad_padding_alias_overlap_and_missing_terminator_reject(self):
        from dataclasses import replace
        call = EffectCall("alias", 1, 0, ((100,), (200,), (4,)), (100, 0), 0, ((100, b"ab\0\0"),), ((1, b"ab"),))
        effect = strncpy_effect()
        effect.apply(call)
        for change in (dict(outputs=((100, b"abxx"),)), dict(result=(101, 0)),
                       dict(arguments=((200,), (200,), (4,))), dict(inputs=((1, b"a\0"),)),
                       dict(arguments=((100,), (0,), (4,))), dict(inputs=((1, b"toolong"),))):
            with self.subTest(change=change), self.assertRaises(TraceError):
                effect.apply(replace(call, **change))

    def test_memory_providers_generalize_and_restore_exact_return_alias(self):
        for operation, count, source, destination in (("memcpy", 6, 400, 500),
                                                    ("memmove", 9, 400, 403), ("memset", 7, 0x1234, 510)):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                classes = ("gptr(inout,bytes)", "int32" if operation == "memset" else "gptr(in,bytes)", "uint32")
                returned = "gptr(out,bytes)"
                symbol = "caller_supplied_api"
                m = meta(0, symbol, list(classes), returned)
                m["buffers"] = [BufferRule(0, "post", "arg", a=2).as_record()]
                data = bytes([source & 255]) * count if operation == "memset" else bytes(range(count))
                row = record(symbol, 0, classes=list(classes), words=[[100], [source if operation == "memset" else 200], [count]],
                             result=[100, 0], returned=returned)
                row["buffers"] = [buffer_record(0, "post", data)]
                if operation != "memset":
                    m["buffers"].insert(0, BufferRule(1, "pre", "arg", a=2).as_record())
                    row["buffers"].insert(0, buffer_record(1, "pre", data))
                p = plan([m]); write_json(root / "plan.json", p)
                write_trace(root / "reference.trace", p, [row])
                write_payloads(root / "payloads.json", p, root / "reference.trace", {(1, 0, 0, "post"): data})
                memory = GuestMemory(bytearray(256), base=350)
                if operation != "memset":
                    memory.write_many(((source, data),))
                actual = copy.deepcopy(row)
                actual["arguments"][0]["words"] = [destination]
                actual["arguments"][1]["words"] = [source]
                actual["buffers"] = [b for b in row["buffers"] if b["phase"] == "pre"]
                adapters = ReplayAdapters(root / "plan.json", root / "reference.trace",
                    {symbol: memory_contract(operation, classes, returned)}, memory=memory,
                    payloads=root / "payloads.json", effects={operation: memory_effect(operation)})
                session = ReplaySession(root / "plan.json", root / "reference.trace", [symbol], adapters=adapters)
                self.assertEqual(session.enter(actual), {"result": [destination, 0], "errno": 0})
                self.assertEqual(memory.read(destination, count), data)
                session.finish()

    def test_near_miss_bad_outputs_result_and_overlap_rejected(self):
        call = EffectCall("alias", 1, 0, ((100,), (200,), (3,)), (100, 0), 0, ((100, b"abc"),), ((1, b"abc"),))
        memory_effect("memcpy").apply(call)
        for replacement in (dict(result=(101, 0)), dict(outputs=((100, b"bad"),)),
                            dict(arguments=((100,), (101,), (3,))), dict(inputs=())):
            with self.subTest(replacement=replacement):
                from dataclasses import replace
                with self.assertRaises(TraceError):
                    memory_effect("memcpy").apply(replace(call, **replacement))
        with self.assertRaises(TraceError):
            memory_contract("memcpy", ("int32", "gptr(in,bytes)", "uint32"), "gptr(out,bytes)")

    def test_real_write_sink_and_short_write_result(self):
        file = io.BytesIO()
        def sink(fd, data):
            self.assertEqual(fd, 7)
            return file.write(data[:2])
        call = EffectCall("supplied_write", 1, 0, ((7,), (100,), (4,)), (2, 0), 0, (), ((1, b"abcd"),))
        write_effect(sink).apply(call)
        self.assertEqual(file.getvalue(), b"ab")
        from dataclasses import replace
        with self.assertRaises(TraceError):
            write_effect(sink).apply(replace(call, result=(4, 0)))
        before = file.getvalue()
        with self.assertRaises(TraceError):
            write_effect(sink).apply(replace(call, result=(0xffffffff, 0)))
        self.assertEqual(file.getvalue(), before)

    def test_zero_count_memory_and_unknown_operations(self):
        memory_effect("memcpy").apply(EffectCall("copy", 1, 0, ((0,), (0,), (0,)), (0, 0), 0,
                                                 ((0, b""),), ((1, b""),)))
        with self.assertRaises(TraceError):
            memory_effect("unknown")
        with self.assertRaises(TraceError):
            ReplayContract(("int32",), "gptr(out,bytes)", "effect", effect="x", return_argument=0)
