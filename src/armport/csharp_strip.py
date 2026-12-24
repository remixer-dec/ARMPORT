"""Find the framework methods a Unity game cannot reach and empty their code.

Runs before Mono compiles the C# ahead of time. Metadata, tokens, the assembly GUID
and the string heaps stay as they are; only the IL of an unreachable method
becomes ``ldnull; throw``, written over its old body. Mono's ahead-of-time
compiler then makes a few instructions of it instead of the whole method.
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict

from .dotnet_metadata import _OPERANDS, _WIDE_OPERANDS, Metadata

# Assemblies that are the platform rather than the game. Everything else is a root.
FRAMEWORK = frozenset({"mscorlib", "System", "System.Core", "Mono.Security", "System.Xml", "System.Configuration",
                       "System.Security", "System.Data", "System.Drawing", "Mono.Data.Tds", "System.Transactions",
                       "System.EnterpriseServices", "Mono.Posix", "System.Web", "System.Runtime.Serialization",
                       "System.Xml.Linq", "Mono.Data.Sqlite", "Mono.CompilerServices.SymbolWriter"})
_VIRTUAL, _STATIC = 0x40, 0x10
# What these build runs only through the just-in-time compiler, which is off.
JIT_ONLY = frozenset({"System.Reflection.Emit"})
_STUB = bytes([0x0A, 0x14, 0x7A])  # Tiny header of 2 code bytes, ldnull, throw.
_LDSTR = 0x72
_TOKENS = {0x27, 0x28, 0x6F, 0x70, 0x71, 0x73, 0x74, 0x75, 0x79, *range(0x7B, 0x82), 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5,
           0xC2, 0xC6, 0xD0}
_WIDE_TOKENS = {0x06, 0x07, 0x15, 0x16, 0x1C}


class Assembly:
    def __init__(self, name: str, data: bytes):
        self.name, self.data = name, data
        md = self.md = Metadata(data)
        rows = md.rows

        def coded(bits, *tables):
            return 4 if max(rows[t] for t in tables) >= 1 << 16 - bits else 2

        s, b = md.string, md.blob
        self.method_parent = coded(3, 2, 1, 26, 6, 27)
        self.method_def_or_ref = coded(1, 6, 10)
        self.ca_type = coded(3, 6, 10)
        self.ca_parent = coded(5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)
        self.us = self._stream(b"#US")
        # Types: (namespace, name), with "Outer/Inner" for nested ones.
        enclosing = {}
        for n in range(rows[41]):
            at = md.row(41, n)
            enclosing[md.value(at, md.index(2)) - 1] = md.value(at + md.index(2), md.index(2)) - 1
        self.types = []
        method_lists, field_lists, self.extends = [], [], []
        for n in range(rows[2]):
            at = md.row(2, n) + 4
            self.types.append([md.text(at + s), md.text(at)])
            ext = at + 2 * s
            self.extends.append(md.value(ext, md.type_reference))
            field_lists.append(md.value(ext + md.type_reference, md.index(4)) - 1)
            method_lists.append(md.value(ext + md.type_reference + md.index(4), md.index(6)) - 1)
        for n in range(rows[2]):
            chain, outer = [], n
            while outer in enclosing:
                outer = enclosing[outer]
                chain.append(self.types[outer][1])
            if chain:
                self.types[n] = [self.types[outer][0], "/".join([*reversed(chain), self.types[n][1]])]
        self.types = [tuple(t) for t in self.types]
        method_lists.append(rows[6])
        field_lists.append(rows[4])
        self.method_owner, self.field_owner = [0] * rows[6], [0] * rows[4]
        self.type_methods = defaultdict(list)
        for t in range(rows[2]):
            for m in range(method_lists[t], method_lists[t + 1]):
                self.method_owner[m] = t
                self.type_methods[t].append(m)
            for f in range(field_lists[t], field_lists[t + 1]):
                self.field_owner[f] = t
        self.methods = []  # (name, flags, rva)
        for m in range(rows[6]):
            at = md.row(6, m)
            self.methods.append((md.text(at + 8), md.value(at + 6, 2), md.value(at, 4)))
        self.by_name = defaultdict(list)
        for t, key in enumerate(self.types):
            self.by_name[key].append(t)

    def _stream(self, wanted: bytes) -> int:
        data = self.data
        root = data.index(b"BSJB")
        cursor = root + 16 + struct.unpack_from("<I", data, root + 12)[0]
        count, cursor = struct.unpack_from("<H", data, cursor + 2)[0], cursor + 4
        for _ in range(count):
            end = data.index(b"\0", cursor + 8)
            if data[cursor + 8:end] == wanted:
                return root + struct.unpack_from("<I", data, cursor)[0]
            cursor = end + 4 - (end - cursor) % 4
        return 0

    def user_string(self, index: int) -> str:
        at = self.us + index
        first = self.data[at]
        if first < 0x80:
            size, at = first, at + 1
        elif first < 0xC0:
            size, at = ((first & 0x3F) << 8) | self.data[at + 1], at + 2
        else:
            size, at = int.from_bytes(self.data[at:at + 4], "big") & 0x1FFFFFFF, at + 4
        return self.data[at:at + size - 1].decode("utf-16-le", "replace") if size else ""

    def body(self, m: int):
        """(header start, code start, code end) of a method with IL, or None."""
        rva = self.methods[m][2]
        if not rva:
            return None
        start = self.md.offset(rva)
        head = self.data[start]
        if head & 3 == 2:
            return start, start + 1, start + 1 + (head >> 2)
        code = start + 4 * (self.data[start + 1] >> 4)
        return start, code, code + self.md.value(start + 4, 4)

    def instructions(self, m: int):
        """(opcode, wide, operand) of a method's IL."""
        span = self.body(m)
        if span is None:
            return
        data, at, end = self.data, span[1], span[2]
        while at < end:
            code = data[at]
            if code == 0xFE:
                op = data[at + 1]
                size = _WIDE_OPERANDS.get(op, 0)
                yield op, True, struct.unpack_from("<I", data, at + 2)[0] if size == 4 else None
                at += 2 + size
            elif code == 0x45:
                at += 5 + 4 * struct.unpack_from("<I", data, at + 1)[0]
            else:
                size = _OPERANDS.get(code, 0)
                yield code, False, struct.unpack_from("<I", data, at + 1)[0] if size == 4 else None
                at += 1 + size

    # Token resolution -------------------------------------------------
    def type_ref(self, row: int):
        """(assembly name or None, type key) of a TypeRef row."""
        md = self.md
        at = md.row(1, row)
        scope = md.value(at, md.scope)
        name, ns = md.text(at + md.scope), md.text(at + md.scope + md.string)
        tag, index = scope & 3, (scope >> 2) - 1
        if tag == 2:  # AssemblyRef
            ref = md.row(35, index) + 12 + md.blob
            return md.text(ref), (ns, name)
        if tag == 3:  # Nested in another TypeRef
            owner_asm, (ons, oname) = self.type_ref(index)
            return owner_asm, (ons, f"{oname}/{name}")
        return self.name, (ns, name)

    def coded_type(self, value: int):
        """TypeDefOrRef coded index -> (assembly, type key) or None."""
        tag, index = value & 3, (value >> 2) - 1
        if index < 0:
            return None
        if tag == 0:
            return self.name, self.types[index]
        if tag == 1:
            return self.type_ref(index)
        return self.type_spec(index)

    def type_spec(self, row: int):
        md = self.md
        blob = md.blobs + md.value(md.row(27, row), md.blob)
        at = blob + (1 if self.data[blob] < 0x80 else 2)
        if self.data[at] == 0x15:  # GENERICINST CLASS|VALUETYPE TypeDefOrRef
            at += 2
            value, size = self._compressed(at)
            return self.coded_type(value)
        if self.data[at] in (0x11, 0x12):
            value, _ = self._compressed(at + 1)
            return self.coded_type(value)
        return None

    def _compressed(self, at: int):
        first = self.data[at]
        if first < 0x80:
            return first, 1
        if first < 0xC0:
            return ((first & 0x3F) << 8) | self.data[at + 1], 2
        return int.from_bytes(self.data[at:at + 4], "big") & 0x1FFFFFFF, 4

    def member_ref(self, row: int):
        """(owner (assembly, type) or None, member name)."""
        md = self.md
        at = md.row(10, row)
        parent = md.value(at, self.method_parent)
        name = md.text(at + self.method_parent)
        tag, index = parent & 7, (parent >> 3) - 1
        if tag == 0:
            return (self.name, self.types[index]), name
        if tag == 1:
            return self.type_ref(index), name
        if tag == 3:
            return (self.name, self.types[self.method_owner[index]]), name
        if tag == 4:
            return self.type_spec(index), name
        return None, name

    def token(self, token: int):
        """What a token names: ('method', asm, m) / ('ref', owner, name) / ('type', owner) / ('field', ...)."""
        table, row = token >> 24, (token & 0xFFFFFF) - 1
        if row < 0:
            return None
        if table == 0x06:
            return "method", self.name, row
        if table == 0x0A:
            owner, name = self.member_ref(row)
            return "ref", owner, name
        if table == 0x2B:
            md = self.md
            value = md.value(md.row(43, row), self.method_def_or_ref)
            inner = (0x06 if value & 1 == 0 else 0x0A) << 24 | (value >> 1)
            return self.token(inner)
        if table == 0x02:
            return "type", (self.name, self.types[row])
        if table == 0x01:
            return "type", self.type_ref(row)
        if table == 0x1B:
            owner = self.type_spec(row)
            return ("type", owner) if owner else None
        if table == 0x04:
            return "type", (self.name, self.types[self.field_owner[row]])
        return None

    def attribute_constructors(self):
        md = self.md
        for n in range(md.rows[12]):
            value = md.value(md.row(12, n) + self.ca_parent, self.ca_type)
            tag, index = value & 7, (value >> 3) - 1
            yield self.token((0x06 if tag == 2 else 0x0A) << 24 | (index + 1))


def library_strings(data: bytes) -> set[str]:
    return {item.decode() for item in re.findall(rb"[A-Za-z_.`<>][A-Za-z0-9_.`<>/]{2,}", data)}


class Program:
    def __init__(self, assemblies: dict[str, bytes], native: list[bytes]):
        self.asm = {name: Assembly(name, data) for name, data in assemblies.items()}
        self.native_names = set().union(*(library_strings(item) for item in native))
        self.reached: set[tuple[str, int]] = set()
        self.live: set[tuple[str, int]] = set()
        self.names: set[str] = set(self.native_names)
        self.work: list[tuple[str, int]] = []
        self.method_names = defaultdict(list)
        for name, asm in self.asm.items():
            for m, (mname, _, _) in enumerate(asm.methods):
                self.method_names[mname].append((name, m))

    def types_of(self, owner):
        if owner is None:
            return []
        name, key = owner
        asm = self.asm.get(name)
        if asm is None:
            return []
        return [(name, t) for t in asm.by_name.get(key, ())]

    def reach(self, name: str, m: int):
        asm = self.asm[name]
        if name in FRAMEWORK and asm.types[asm.method_owner[m]][0] in JIT_ONLY:
            return
        if (name, m) not in self.reached:
            self.reached.add((name, m))
            self.work.append((name, m))
            self.make_live(name, self.asm[name].method_owner[m])

    def make_live(self, name: str, t: int):
        stack = [(name, t)]
        while stack:
            item = stack.pop()
            if item in self.live:
                continue
            self.live.add(item)
            asm = self.asm[item[0]]
            for m in asm.type_methods[item[1]]:
                mname, flags, _ = asm.methods[m]
                if flags & _VIRTUAL or mname in (".ctor", ".cctor", "Finalize") or mname in self.names \
                        or mname.startswith("InternalArray__"):
                    self.reach(item[0], m)
            base = asm.extends[item[1]]
            if base:
                stack += self.types_of(asm.coded_type(base))
            # The enclosing type of a nested one is reached by its name.
            key = asm.types[item[1]]
            if "/" in key[1]:
                stack += self.types_of((item[0], (key[0], key[1].rpartition("/")[0])))

    def add_name(self, value: str):
        if value in self.names:
            return
        self.names.add(value)
        for candidate in {value, *value.split(".")[-1:], *(value.split(",")[0].strip(),)}:
            for wanted in (candidate, "get_" + candidate, "set_" + candidate):
                self.names.add(wanted)
                for name, m in self.method_names.get(wanted, ()):
                    if (name, self.asm[name].method_owner[m]) in self.live:
                        self.reach(name, m)
        # A type named in a string, as reflection and Activator find it.
        text = value.split(",")[0].strip()
        if "." in text:
            ns, _, tname = text.rpartition(".")
            for asm in self.asm.values():
                for t in asm.by_name.get((ns, tname.replace("+", "/")), ()):
                    self.make_live(asm.name, t)

    def run(self):
        for name, asm in self.asm.items():
            if name not in FRAMEWORK:
                for m in range(len(asm.methods)):
                    self.reach(name, m)
            for target in asm.attribute_constructors():
                self.resolve(asm, target, attribute=True)
        # Types the runtime and the engine name: keep whole.
        for asm in self.asm.values():
            for t, (ns, tname) in enumerate(asm.types):
                if tname in self.native_names and (not ns or f"{ns}" in self.native_names
                                                   or f"{ns}.{tname}" in self.native_names or ns.split(".")[0] in self.native_names):
                    self.make_live(asm.name, t)
        while self.work:
            name, m = self.work.pop()
            asm = self.asm[name]
            for op, wide, operand in asm.instructions(m):
                if operand is None:
                    continue
                if not wide and op == _LDSTR:
                    self.add_name(asm.user_string(operand & 0xFFFFFF))
                elif op in (_WIDE_TOKENS if wide else _TOKENS):
                    self.resolve(asm, asm.token(operand))

    def resolve(self, asm: Assembly, target, attribute=False):
        if target is None:
            return
        if target[0] == "method":
            self.reach(target[1], target[2])
            if attribute:
                self.make_live(target[1], self.asm[target[1]].method_owner[target[2]])
        elif target[0] == "ref":
            for item in self.types_of(target[1]):
                owner = self.asm[item[0]]
                if attribute:
                    self.make_live(*item)
                for m in owner.type_methods[item[1]]:
                    if owner.methods[m][0] == target[2]:
                        self.reach(item[0], m)
                # Inherited: the member may sit on a base type.
                base = owner.extends[item[1]]
                hops = 0
                while base and hops < 20:
                    hops += 1
                    found = self.types_of(owner.coded_type(base))
                    if not found:
                        break
                    bname, bt = found[0]
                    basm = self.asm[bname]
                    for m in basm.type_methods[bt]:
                        if basm.methods[m][0] == target[2]:
                            self.reach(bname, m)
                    owner, base = basm, basm.extends[bt]
        elif target[0] == "type":
            for item in self.types_of(target[1]):
                self.make_live(*item)

    def stubs(self):
        """(assembly, method) of every framework method with IL that nothing reaches."""
        for name, asm in self.asm.items():
            if name in FRAMEWORK:
                for m in range(len(asm.methods)):
                    span = asm.body(m)
                    if (name, m) not in self.reached and span and span[2] - span[0] >= len(_STUB):
                        yield name, m

    def stripped(self) -> dict[str, bytes]:
        out = {name: bytearray(asm.data) for name, asm in self.asm.items()}
        for name, m in self.stubs():
            start = self.asm[name].body(m)[0]
            out[name][start:start + len(_STUB)] = _STUB
        return {name: bytes(data) for name, data in out.items()}


def strip_framework(assemblies: dict[str, bytes], native: list[bytes]) -> tuple[dict[str, bytes], dict[str, int]]:
    """``assemblies`` with unreachable framework method bodies emptied, and the count per assembly.

    ``native`` are the libraries that call into C# by name (Mono, the engine).
    The game's own assemblies are kept whole; they are the roots. Only the
    compiler sees the result: the APK keeps the original assemblies, and Mono
    matches compiled code to an assembly by its GUID, which does not change.
    """
    program = Program(assemblies, native)
    program.run()
    counts: dict[str, int] = defaultdict(int)
    for name, _method in program.stubs():
        counts[name] += 1
    return program.stripped(), dict(sorted(counts.items()))
