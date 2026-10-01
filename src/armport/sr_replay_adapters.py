"""Product-independent replay families with explicit, immutable API contracts.

This is the offline/controller implementation. Native thunk backends must wire
the same policies explicitly; importing this module does not enable native or
M1 replay. No semantic behavior is inferred from a symbol or a C prototype.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from .io import sha256_file
from .sr_replay_payloads import load_payloads
from .sr_trace import TraceError, _pointer_class

SCALAR_CLASSES = frozenset({"int32", "uint32", "int64_pair", "int64", "uint64", "f32_softfp", "f64_softfp"})


@dataclass(frozen=True)
class ReplayContract:
    """Supplied by the API implementation, not hardcoded to a target library.

    observe: explicitly declared side-effect-free values.
    outputs: observe plus complete bounded post-call bytes.
    handle: typed logical handles, never host objects or guest heap pointers.
    effect: an explicitly provided semantic implementation runs during replay.
    """
    parameters: tuple[str, ...]
    return_class: str
    family: str
    effect: str | None = None
    handle_result: str | None = None  # create or lookup
    release_argument: int | None = None
    release_result: int | None = None  # None means unconditional release
    return_argument: int | None = None  # Exact memory alias, never a host object
    write_only_arguments: tuple[int, ...] = ()
    return_buffer_argument: int | None = None  # NULL or strictly inside a captured input buffer

    def __post_init__(self) -> None:
        if (type(self.parameters) is not tuple or any(type(p) is not str for p in self.parameters) or
                type(self.return_class) is not str or self.family not in {"observe", "outputs", "handle", "effect"} or
                (self.effect is not None and (type(self.effect) is not str or not self.effect)) or
                (self.family == "effect") != (self.effect is not None) or
                self.handle_result not in {None, "create", "lookup"} or
                (self.handle_result is not None and not self.return_class.startswith("handle(")) or
                (self.family != "handle" and (self.handle_result is not None or self.release_argument is not None)) or
                (self.release_argument is not None and (type(self.release_argument) is not int or
                 not 0 <= self.release_argument < len(self.parameters) or
                 not self.parameters[self.release_argument].startswith("handle("))) or
                (self.release_result is not None and (self.release_argument is None or
                 type(self.release_result) is not int or not 0 <= self.release_result <= 0xffffffff)) or
                (self.return_argument is not None and (self.family != "effect" or
                 type(self.return_argument) is not int or not 0 <= self.return_argument < len(self.parameters) or
                 not self.return_class.startswith("gptr(") or
                 not self.parameters[self.return_argument].startswith("gptr("))) or
                type(self.write_only_arguments) is not tuple or
                any(type(i) is not int or not 0 <= i < len(self.parameters) or
                    self.family != "effect" or not self.parameters[i].startswith("gptr(inout,")
                    for i in self.write_only_arguments) or
                len(set(self.write_only_arguments)) != len(self.write_only_arguments)):
            raise TraceError("SR_E2_ADAPTER_CONTRACT: malformed family/signature/lifecycle")
        if self.return_buffer_argument is not None and (
                self.family != "effect" or self.return_argument is not None or
                type(self.return_buffer_argument) is not int or
                not 0 <= self.return_buffer_argument < len(self.parameters) or
                not self.return_class.startswith("gptr(") or
                not self.parameters[self.return_buffer_argument].startswith("gptr(in,")):
            raise TraceError("SR_E2_ADAPTER_CONTRACT: invalid returned buffer relation")


class GuestMemory:
    """A bounded guest byte window; batch validation precedes any write."""
    def __init__(self, data: bytearray, *, base: int = 0) -> None:
        if type(data) is not bytearray or type(base) is not int or base < 0 or base + len(data) > 1 << 32:
            raise TraceError("SR_E2_ADAPTER_MEMORY: invalid guest window")
        self.data, self.base = data, base

    def _offset(self, address: int, length: int) -> int:
        if (type(address) is not int or type(length) is not int or length < 0 or
                (length and not address) or address < self.base or address + length > self.base + len(self.data)):
            raise TraceError("SR_E2_ADAPTER_MEMORY: output outside writable guest window")
        return address - self.base

    def read(self, address: int, length: int) -> bytes:
        if type(address) is not int or not 0 <= address < 1 << 32 or type(length) is not int or length < 0:
            raise TraceError("SR_E2_ADAPTER_MEMORY: invalid guest address/length")
        if not length:
            return b""
        offset = self._offset(address, length)
        return bytes(self.data[offset:offset + length])

    def validate(self, writes: Sequence[tuple[int, bytes]]) -> None:
        ordered = sorted(writes, key=lambda item: item[0])
        for i, (address, data) in enumerate(ordered):
            if type(address) is not int or not 0 <= address < 1 << 32 or type(data) is not bytes:
                raise TraceError("SR_E2_ADAPTER_MEMORY: invalid output address/bytes")
            if not data:
                continue  # A zero extent does not dereference even a null pointer.
            self._offset(address, len(data))
            for previous_address, previous in ordered[:i]:
                start, end = address, min(address + len(data), previous_address + len(previous))
                if end > start and data[:end-start] != previous[start-previous_address:end-previous_address]:
                    raise TraceError("SR_E2_ADAPTER_MEMORY: inconsistent aliased outputs")

    def write_many(self, writes: Sequence[tuple[int, bytes]]) -> None:
        self.validate(writes)
        for address, data in writes:
            if not data:
                continue
            offset = self._offset(address, len(data))
            self.data[offset:offset + len(data)] = data


class HandleTable:
    """Typed injective live identities. Binding is an explicit controller action."""
    def __init__(self) -> None:
        self._forward: dict[tuple[str, int], int] = {}
        self._reverse: dict[tuple[str, int], int] = {}

    def bind(self, domain: str, reference: int, guest: int) -> None:
        if (not isinstance(domain, str) or not domain.startswith("handle(") or not domain.endswith(")") or
                type(reference) is not int or type(guest) is not int or
                not 0 < reference < 1 << 32 or not 0 < guest < 1 << 32):
            raise TraceError("SR_E2_ADAPTER_HANDLE: invalid typed handle binding")
        key, reverse = (domain, reference), (domain, guest)
        if key in self._forward or reverse in self._reverse:
            raise TraceError("SR_E2_ADAPTER_HANDLE: duplicate/aliased live handle")
        self._forward[key], self._reverse[reverse] = guest, reference

    def lookup(self, domain: str, reference: int) -> int:
        if reference == 0:
            return 0
        try:
            return self._forward[domain, reference]
        except KeyError as exc:
            raise TraceError("SR_E2_ADAPTER_HANDLE: unknown or released handle") from exc

    def release(self, domain: str, reference: int) -> int:
        guest = self.lookup(domain, reference)
        if not guest:
            raise TraceError("SR_E2_ADAPTER_HANDLE: null release requires an API-specific effect")
        del self._forward[domain, reference]
        del self._reverse[domain, guest]
        return guest

    def contains(self, domain: str, reference: int) -> bool:
        return (domain, reference) in self._forward


@dataclass(frozen=True)
class ReplayEffect:
    """Semantic provider, not permission to silently discard a side effect."""
    revision: str
    apply: Callable[["EffectCall"], None]

    def __post_init__(self) -> None:
        if type(self.revision) is not str or not self.revision or not callable(self.apply):
            raise TraceError("SR_E2_ADAPTER_EFFECT: missing implementation/revision")


@dataclass(frozen=True)
class EffectCall:
    symbol: str
    thread: int
    sequence: int
    arguments: tuple[tuple[int, ...], ...]
    result: tuple[int, int]
    errno: int
    outputs: tuple[tuple[int, bytes], ...]
    inputs: tuple[tuple[int, bytes], ...]  # argument index and verified captured bytes


class ReplayAdapters:
    """One reference-bound session, four families, no plugin framework.

    Effect implementations and logical handle allocation belong to the caller.
    Their revision labels are included in the existing replay-plan identity.
    Callers must provide semantic tests; no generic replay layer can prove an
    arbitrary external effect implementation correct from its signature.
    """
    def __init__(self, plan_path: Path, reference: Path,
                 contracts: Mapping[str, ReplayContract], *, payloads: Path | None = None,
                 memory: GuestMemory | None = None, handles: HandleTable | None = None,
                 allocate_handle: Callable[[str], int] | None = None,
                 effects: Mapping[str, ReplayEffect] | None = None) -> None:
        from .sr_replay import read_trace, trace_imports
        from .sr_trace import load_trace_plan

        plan = load_trace_plan(plan_path)
        self.trace_id = sha256_file(reference)
        self.plan_id = plan["trace_plan_id"]
        self.records = tuple(read_trace(reference, plan))
        self.imports = trace_imports(plan)
        if any(name not in self.imports or not isinstance(c, ReplayContract) for name, c in contracts.items()):
            raise TraceError("SR_E2_ADAPTER_CONTRACT: unknown import/invalid contract")
        self.contracts = MappingProxyType(dict(contracts))
        self.effects = MappingProxyType(dict(effects or {}))
        if any(type(key) is not str or not key or not isinstance(e, ReplayEffect) for key, e in self.effects.items()):
            raise TraceError("SR_E2_ADAPTER_EFFECT: invalid provider")
        if memory is not None and not isinstance(memory, GuestMemory):
            raise TraceError("SR_E2_ADAPTER_MEMORY: invalid guest window provider")
        if handles is not None and not isinstance(handles, HandleTable):
            raise TraceError("SR_E2_ADAPTER_HANDLE: invalid handle table")
        self.payloads = load_payloads(payloads, plan, self.trace_id, self.records) if payloads else MappingProxyType({})
        self.memory = memory
        self.handles = handles if handles is not None else HandleTable()
        self.allocate_handle = allocate_handle
        self.claimed = False
        self.in_effect = False
        self.by_name: dict[str, list[Mapping[str, Any]]] = {}
        self.creations: dict[str, set[tuple[str, int]]] = {}
        self.rules = {m["symbol"]: {(b["argument"], b["phase"]): b for b in m["buffers"]}
                      for m in self.imports.values()}
        for row in self.records:
            self.by_name.setdefault(row["name"], []).append(row)
            c = self.contracts.get(row["name"])
            if c is not None and c.handle_result == "create" and row["result"][0]:
                self.creations.setdefault(row["name"], set()).add((c.return_class, row["result"][0]))

    def descriptor(self) -> dict[str, Any]:
        contracts = {}
        for symbol, contract in sorted(self.contracts.items()):
            value = asdict(contract)
            # Preserve the descriptor of existing contracts/replay identities.
            if value["return_buffer_argument"] is None:
                value.pop("return_buffer_argument")
            contracts[symbol] = value
        return {"contracts": contracts,
                "effects": {s: e.revision for s, e in sorted(self.effects.items())}}

    def validate_binding(self, plan: Mapping[str, Any], trace_id: str) -> None:
        if self.plan_id != plan["trace_plan_id"] or self.trace_id != trace_id:
            raise TraceError("SR_E2_ADAPTER_BINDING: adapter reference/plan differs")

    def reason(self, symbol: str, selected: set[str]) -> str | None:
        from .sr_trace import _parameter_words

        c, meta = self.contracts[symbol], self.imports[symbol]
        if (c.parameters != tuple(p["class"] for p in meta["parameters"]) or c.return_class != meta["return_class"] or
                tuple((p["word"], p["width"]) for p in meta["parameters"]) != _parameter_words(c.parameters)):
            return "adapter_abi_contract_differs"
        if any(p.startswith(("varargs(", "gfnptr(")) for p in c.parameters):
            return "callback_or_variadic_replay_requires_adapter"
        if ((not _pointer_class(c.return_class) and c.return_class not in SCALAR_CLASSES | {"void"}) or
                any(not _pointer_class(p) and p not in SCALAR_CLASSES for p in c.parameters)):
            return "adapter_abi_class_not_supported"
        if c.family == "effect" and c.effect not in self.effects:
            return "effect_implementation_missing"
        if _pointer_class(c.return_class):
            if c.return_argument is not None or c.return_buffer_argument is not None:
                pass  # Exact result-to-argument alias is checked on every replacement.
            elif c.family != "handle" or c.handle_result is None or not c.return_class.startswith("handle("):
                return "pointer_result_requires_object_adapter"
            if c.handle_result == "create":
                if not callable(self.allocate_handle):
                    return "handle_allocator_missing"
                # A virtual object must not leak into a live host consumer.
                if any(any(p["class"] == c.return_class for p in m["parameters"]) and
                       m["symbol"] not in selected for m in self.imports.values()):
                    return "virtual_handle_live_consumer"
        pre = {b["argument"] for b in meta["buffers"] if b["phase"] == "pre"}
        post = {b["argument"] for b in meta["buffers"] if b["phase"] == "post"}
        if c.return_buffer_argument is not None and c.return_buffer_argument not in pre:
            return "returned_buffer_extent_not_declared"
        if c.family == "observe" and post:
            return "observer_has_output_memory"
        if c.family == "outputs" and not post:
            return "output_family_has_no_outputs"
        if c.family == "handle" and not c.handle_result and not any(p.startswith("handle(") for p in c.parameters):
            return "handle_family_has_no_handles"
        for i, cls in enumerate(c.parameters):
            if cls.startswith("handle("):
                continue  # Runtime binding is explicit, never inferred by alias matching.
            if _pointer_class(cls) and not cls.startswith("gptr("):
                return "struct_or_function_pointer_requires_adapter"
            if cls.startswith("gptr(") and (i not in pre | post or
                    (cls.startswith(("gptr(out,", "gptr(inout,")) and i not in post) or
                    (cls.startswith(("gptr(in,", "gptr(inout,")) and i not in pre and i not in c.write_only_arguments)):
                return "pointer_extent_not_declared"
        for rule in meta["buffers"]:
            if rule["phase"] == "post" and rule["length_kind"] in {"cstring", "wstring"}:
                # E1 excludes the terminator: those bytes are insufficient to restore a string.
                return "output_extent_not_replay_complete"
            if rule["phase"] == "post" and (rule["length_kind"] not in {
                    "arg", "arg_mul_arg", "result_min_arg", "result_mul_arg", "result_nul", "result_nul_min_arg", "fixed"} or rule.get("wide", False)):
                return "output_extent_rule_not_supported"
            if rule["phase"] == "pre" and rule["length_kind"] not in {"arg", "arg_mul_arg", "fixed", "cstring", "wstring", "cstring_arg"}:
                return "input_extent_rule_not_supported"
        required = {(b["argument"], b["phase"]) for b in meta["buffers"]}
        creatable = set().union(*(self.creations.get(s, set()) for s in selected))
        for row in self.by_name.get(symbol, []):
            handle_values = [(a["class"], a["words"][0]) for a in row["arguments"] if a["class"].startswith("handle(")]
            if c.handle_result == "lookup":
                handle_values.append((c.return_class, row["result"][0]))
            if any(ref and not self.handles.contains(domain, ref) and (domain, ref) not in creatable
                   for domain, ref in handle_values):
                return "external_handle_binding_missing"
            if {(b["argument"], b["phase"]) for b in row["buffers"]} != required:
                return "reference_buffer_capture_incomplete"
            for b in row["buffers"]:
                rule = self.rules[symbol][b["argument"], b["phase"]]
                kind = rule["length_kind"]
                try:
                    extent = self._extent(rule, row) if kind not in {"cstring", "wstring"} else None
                except TraceError:
                    return "buffer_extent_contract_invalid"
                if kind == "cstring_arg":
                    if b["length"] > extent:
                        return "input_extent_capture_differs"
                elif extent is not None and extent != b["length"]:
                    return "input_extent_capture_differs" if b["phase"] == "pre" else "output_extent_capture_differs"
                if b["phase"] == "post" and (row["thread"], row["sequence"], b["argument"], "post") not in self.payloads:
                    return "output_payload_missing"
        if post and self.memory is None:
            return "guest_memory_missing"
        if pre and c.family == "effect" and self.memory is None:
            return "input_memory_missing"
        return None

    @staticmethod
    def _extent(rule: Mapping[str, Any], row: Mapping[str, Any]) -> int:
        def argument(index):
            if type(index) is not int or not 0 <= index < len(row["arguments"]):
                raise TraceError("SR_E2_ADAPTER_CONTRACT: invalid extent argument")
            words = row["arguments"][index]["words"]
            if len(words) != 1 or type(words[0]) is not int or not 0 <= words[0] <= 0xffffffff:
                raise TraceError("SR_E2_ADAPTER_CONTRACT: invalid extent count width")
            return words[0]
        unit = rule.get("unit", 1)
        if type(unit) is not int or not 0 < unit <= 0xffffffff:
            raise TraceError("SR_E2_ADAPTER_CONTRACT: invalid extent unit")
        kind = rule["length_kind"]
        if kind == "fixed":
            value = rule["a"]
            if type(value) is not int or not 0 <= value <= 0xffffffff:
                raise TraceError("SR_E2_ADAPTER_CONTRACT: invalid fixed extent")
            length = value * unit
        elif kind in {"arg", "cstring_arg"}:
            if kind == "cstring_arg" and unit != 1:
                raise TraceError("SR_E2_ADAPTER_CONTRACT: bounded narrow string unit differs")
            length = argument(rule["a"]) * unit
        elif kind == "arg_mul_arg":
            length = argument(rule["a"]) * argument(rule["b"]) * unit
        elif kind in {"result_min_arg", "result_mul_arg", "result_nul", "result_nul_min_arg"}:
            returned = row["return_class"]
            if returned not in {"int32", "uint32", "int64", "int64_pair", "uint64"}:
                raise TraceError("SR_E2_ADAPTER_CONTRACT: unknown numeric result semantics")
            result = row["result"][0] | row["result"][1] << 32
            width = 32 if returned in {"int32", "uint32"} else 64
            result &= (1 << width) - 1
            if returned != "uint32" and returned != "uint64" and result & (1 << (width - 1)):
                if kind in {"result_nul", "result_nul_min_arg"}:
                    raise TraceError("SR_E2_ADAPTER_CONTRACT: failed formatting has no complete output extent")
                result = 0
            if kind in {"result_nul", "result_nul_min_arg"}:
                if unit != 1:
                    raise TraceError("SR_E2_ADAPTER_CONTRACT: formatted output unit differs")
                length = result + 1
                if kind == "result_nul_min_arg": length = min(length, argument(rule["a"]))
            else:
                count = argument(rule["a"])
                length = (min(result, count) if kind == "result_min_arg" else result * count) * unit
        else:
            raise TraceError("SR_E2_ADAPTER_CONTRACT: unknown numeric extent rule")
        if length > 64 * 1024 * 1024:
            raise TraceError("SR_E2_ADAPTER_CONTRACT: buffer extent exceeds capture bound")
        return length

    def check_handles(self, expected: Mapping[str, Any], actual: Mapping[str, Any]) -> None:
        for left, right in zip(expected["arguments"], actual["arguments"], strict=True):
            if left["class"].startswith("handle(") and self.handles.lookup(left["class"], left["words"][0]) != right["words"][0]:
                raise TraceError("SR_E2_ADAPTER_HANDLE: actual handle identity differs")

    def replace(self, expected: Mapping[str, Any], actual: Mapping[str, Any], pointers: Any) -> dict[str, Any]:
        from .sr_replay import buffer_record

        c = self.contracts[expected["name"]]
        writes = tuple((actual["arguments"][b["argument"]]["words"][0],
                        self.payloads[expected["thread"], expected["sequence"], b["argument"], "post"])
                       for b in expected["buffers"] if b["phase"] == "post")
        if writes:
            assert self.memory is not None  # Required by admission, not a runtime guess.
            self.memory.validate(writes)
        inputs = []
        if self.memory is not None:
            for buffer in expected["buffers"]:
                if buffer["phase"] != "pre":
                    continue
                arg = buffer["argument"]
                data = self.memory.read(actual["arguments"][arg]["words"][0], buffer["length"])
                if buffer_record(arg, "pre", data) != buffer:
                    raise TraceError("SR_E2_ADAPTER_MEMORY: input memory differs from captured bytes")
                rule = self.rules[expected["name"]][arg, "pre"]
                if rule["length_kind"] in {"cstring", "wstring", "cstring_arg"}:
                    width = 4 if rule["length_kind"] == "wstring" else 1
                    address = actual["arguments"][arg]["words"][0]
                    if len(data) % width or any(data[i:i+width] == bytes(width) for i in range(0, len(data), width)):
                        raise TraceError("SR_E2_ADAPTER_MEMORY: input string contains an early terminator")
                    bounded = rule["length_kind"] == "cstring_arg"
                    limit = self._extent(rule, actual) if bounded else None
                    if bounded and len(data) > limit:
                        raise TraceError("SR_E2_ADAPTER_MEMORY: bounded input string exceeds count")
                    if address and (not bounded or len(data) < limit) and self.memory.read(address + len(data), width) != bytes(width):
                        raise TraceError("SR_E2_ADAPTER_MEMORY: input string terminator differs")
                inputs.append((arg, data))
        result = list(expected["result"])
        if c.return_argument is not None:
            index = c.return_argument
            if result != [expected["arguments"][index]["words"][0], 0]:
                raise TraceError("SR_E2_ADAPTER_ALIAS: return is not the declared argument")
            result = [actual["arguments"][index]["words"][0], 0]
        if c.return_buffer_argument is not None:
            index = c.return_buffer_argument
            if result[1]:
                raise TraceError("SR_E2_ADAPTER_ALIAS: pointer result width differs")
            if result[0]:
                captured = next(b for b in expected["buffers"] if b["argument"] == index and b["phase"] == "pre")
                base = expected["arguments"][index]["words"][0]
                offset = result[0] - base
                address = actual["arguments"][index]["words"][0]
                if not base or not address or not 0 <= offset < captured["length"] or address + offset > 0xffffffff:
                    raise TraceError("SR_E2_ADAPTER_ALIAS: return outside declared input buffer")
                result = [address + offset, 0]
            if not pointers.equal(c.return_class, expected["result"][0], result[0]):
                raise TraceError("SR_E2_ADAPTER_ALIAS: returned buffer correspondence differs")
        if c.handle_result and result[0]:
            domain, reference = c.return_class, result[0]
            if c.handle_result == "create":
                # Validate uniqueness before running the allocator.
                if self.handles.contains(domain, reference):
                    raise TraceError("SR_E2_ADAPTER_HANDLE: duplicate creation")
                assert self.allocate_handle is not None
                try:
                    self.handles.bind(domain, reference, self.allocate_handle(domain))
                except Exception as exc:
                    raise TraceError("SR_E2_ADAPTER_HANDLE: allocation/binding failed") from exc
            result[0] = self.handles.lookup(domain, reference)
            if not pointers.equal(domain, reference, result[0]):
                raise TraceError("SR_E2_ADAPTER_HANDLE: handle alias differs")
        if c.effect:
            call = EffectCall(expected["name"], actual["thread"], actual["sequence"],
                              tuple(tuple(a["words"]) for a in actual["arguments"]),
                              tuple(result), expected["errno"], writes, tuple(inputs))
            try:
                self.in_effect = True
                if self.effects[c.effect].apply(call) is not None:
                    raise TraceError("SR_E2_ADAPTER_EFFECT: provider must return None or raise")
            except Exception as exc:
                raise TraceError("SR_E2_ADAPTER_EFFECT: semantic implementation failed") from exc
            finally:
                self.in_effect = False
        if writes:
            self.memory.write_many(writes)
        if c.release_argument is not None and (c.release_result is None or result[0] == c.release_result):
            arg = expected["arguments"][c.release_argument]
            domain, reference = arg["class"], arg["words"][0]
            guest = self.handles.release(domain, reference)
            pointers.forward.pop((domain, reference), None)
            pointers.reverse.pop((domain, guest), None)
        return {"result": result, "errno": expected["errno"]}
