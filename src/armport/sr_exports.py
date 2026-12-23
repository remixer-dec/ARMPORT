"""SR-D5 APK export census and owner-local reverse-thunk generation.

The APK is the authority for Java loading and native declarations; the ARM32
ELFs are the authority for definitions and RVAs.  D1 supplies the reviewed
prototype contract and D4 supplies the marshalling boundary.  The generated
plan binds those inputs once, at the artifact boundary.
"""

from __future__ import annotations

import copy
import io
import re
import shutil
import struct
import subprocess
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .apk_libraries import armv7_library_entries
from .errors import InputError, ToolchainError
from .io import read_json, stable_digest, write_json
from .sr_boundary import load_boundary_ledger
from .sr_marshal import load_marshal_plan
from .sr_product import load_product_profile
from .sr_thunkgen import load_thunk_plan


SR_EXPORT_PLAN_SCHEMA: Final = "armport_sr_export_plan_v1"
SR_EXPORT_PLAN_VERSION: Final = 1
_ACC_NATIVE = 0x0100
_ACC_STATIC = 0x0008
_JNI_SLOTS: Final = (21, 22, 23, 25, 230)
# A declared ABI contract, independent of guest PCs. Method calls use the
# descriptor captured at lookup and are converted to the host JNI A variants.
_ACTIVITY_JNI_SLOTS: Final = (4, 6, 15, 16, 17, 21, 22, 23, 25, 31, 33,
                            34, 35, 36, 144, 145, 167, 168, 169, 170,
                            230, 260, 261, 262, 263)
_ACTIVITY_FIELD_JNI_SLOTS: Final = tuple(sorted((*_ACTIVITY_JNI_SLOTS, *range(94, 113))))
_ACTIVITY_ARRAY_JNI_SLOTS: Final = tuple(sorted((*_ACTIVITY_FIELD_JNI_SLOTS, 171, *range(199, 215))))
_ACTIVITY_VOID_JNI_SLOTS: Final = tuple(sorted((*_ACTIVITY_ARRAY_JNI_SLOTS, 61, 62, 63)))
_DEX_NAME = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")
_LIBRARY_NAME = re.compile(r"^[A-Za-z0-9_.+-]+$")


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise InputError("SR_D5_DEX: truncated uint16")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise InputError("SR_D5_DEX: truncated uint32")
    return struct.unpack_from("<I", data, offset)[0]


def _uleb128(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 35, 7):
        if offset >= len(data):
            raise InputError("SR_D5_DEX: truncated uleb128")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, offset
    raise InputError("SR_D5_DEX: oversized uleb128")


def _mutf8(data: bytes, offset: int) -> str:
    _, offset = _uleb128(data, offset)
    units: list[int] = []
    while True:
        if offset >= len(data):
            raise InputError("SR_D5_DEX: unterminated string")
        first = data[offset]
        offset += 1
        if first == 0:
            break
        if first < 0x80:
            units.append(first)
        elif first & 0xe0 == 0xc0:
            if offset >= len(data) or data[offset] & 0xc0 != 0x80:
                raise InputError("SR_D5_DEX: malformed MUTF-8")
            units.append(((first & 0x1f) << 6) | (data[offset] & 0x3f))
            offset += 1
        elif first & 0xf0 == 0xe0:
            if (offset + 1 >= len(data) or data[offset] & 0xc0 != 0x80 or
                    data[offset + 1] & 0xc0 != 0x80):
                raise InputError("SR_D5_DEX: malformed MUTF-8")
            units.append(((first & 0x0f) << 12) | ((data[offset] & 0x3f) << 6) |
                         (data[offset + 1] & 0x3f))
            offset += 2
        else:
            raise InputError("SR_D5_DEX: malformed MUTF-8")
    raw = b"".join(struct.pack(">H", item) for item in units)
    try:
        return raw.decode("utf-16-be", "surrogatepass")
    except UnicodeDecodeError as exc:
        raise InputError("SR_D5_DEX: malformed UTF-16 string") from exc


def _instruction_width(insns: Sequence[int], pc: int) -> int:
    word = insns[pc]
    opcode = word & 0xff
    if opcode == 0:
        payload = word >> 8
        if payload == 0:
            return 1
        if payload == 1:  # packed-switch-payload
            return 4 + 2 * insns[pc + 1]
        if payload == 2:  # sparse-switch-payload
            return 2 + 4 * insns[pc + 1]
        if payload == 3:  # fill-array-data-payload
            width = insns[pc + 1]
            count = insns[pc + 2] | (insns[pc + 3] << 16)
            return 4 + (width * count + 1) // 2
        raise InputError("SR_D5_DEX: unknown payload")
    if opcode in {0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c,
                  0x1f, 0x20, 0x22, 0x23, 0x29, 0xfe, 0xff}:
        return 2
    if (0x2d <= opcode <= 0x3d or 0x44 <= opcode <= 0x6d or
            0x90 <= opcode <= 0xaf or 0xd0 <= opcode <= 0xe2):
        return 2
    if opcode in {0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26,
                  0x2a, 0x2b, 0x2c} or 0x6e <= opcode <= 0x78 or opcode in {0xfc, 0xfd}:
        return 3
    if opcode in {0xfa, 0xfb}:
        return 4
    if opcode == 0x18:
        return 5
    return 1


def _clear_destination(constants: dict[int, str], opcode: int, word: int,
                       operands: Sequence[int]) -> None:
    destination: int | None = None
    if 0x0a <= opcode <= 0x0d or opcode in {0x12, 0x1c, 0x22}:
        destination = (word >> 8) & (0x0f if opcode == 0x12 else 0xff)
    elif opcode in {0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1f, 0x21}:
        destination = (word >> 8) & 0xff
    elif opcode in {0x20, 0x23} or 0x2d <= opcode <= 0x31:
        destination = (word >> 8) & 0x0f
    elif 0x44 <= opcode <= 0x58 or 0x7b <= opcode <= 0x8f or 0xb0 <= opcode <= 0xcf:
        destination = (word >> 8) & 0x0f
    elif 0x60 <= opcode <= 0x66 or 0x90 <= opcode <= 0xaf or 0xd0 <= opcode <= 0xe2:
        destination = (word >> 8) & 0xff
    if destination is not None:
        constants.pop(destination, None)
    if opcode in {0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c} or 0x32 <= opcode <= 0x3d:
        constants.clear()


def _scan_code_loads(data: bytes, code_offset: int, strings: Sequence[str],
                     methods: Sequence[tuple[str, str, str]],
                     load_method_ids: frozenset[int], caller: str) -> list[dict[str, Any]]:
    size = _u32(data, code_offset + 12)
    start = code_offset + 16
    if start + 2 * size > len(data):
        raise InputError("SR_D5_DEX: code item exceeds file")
    insns = [_u16(data, start + 2 * index) for index in range(size)]
    constants: dict[int, str] = {}
    result: list[dict[str, Any]] = []
    pc = 0
    while pc < len(insns):
        word = insns[pc]
        opcode = word & 0xff
        width = _instruction_width(insns, pc)
        if width <= 0 or pc + width > len(insns):
            raise InputError("SR_D5_DEX: malformed instruction width")
        operands = insns[pc + 1:pc + width]
        if opcode == 0x1a:
            index = operands[0]
            if index >= len(strings):
                raise InputError("SR_D5_DEX: string index exceeds table")
            constants[(word >> 8) & 0xff] = strings[index]
        elif opcode == 0x1b:
            index = operands[0] | (operands[1] << 16)
            if index >= len(strings):
                raise InputError("SR_D5_DEX: jumbo string index exceeds table")
            constants[(word >> 8) & 0xff] = strings[index]
        elif opcode in {0x01, 0x07}:  # move[/object] vA, vB
            target, source = (word >> 8) & 0x0f, (word >> 12) & 0x0f
            if source in constants:
                constants[target] = constants[source]
            else:
                constants.pop(target, None)
        elif opcode in {0x02, 0x08}:  # move/from16
            target, source = (word >> 8) & 0xff, operands[0]
            if source in constants:
                constants[target] = constants[source]
            else:
                constants.pop(target, None)
        elif opcode in {0x03, 0x09}:  # move/16
            target, source = operands[0], operands[1]
            if source in constants:
                constants[target] = constants[source]
            else:
                constants.pop(target, None)
        elif opcode in {0x71, 0x77}:
            method_index = operands[0]
            if method_index in load_method_ids:
                if opcode == 0x71:
                    count = (word >> 12) & 0x0f
                    packed = operands[1]
                    registers = [(packed >> (4 * item)) & 0x0f for item in range(4)]
                    registers.append((word >> 8) & 0x0f)
                else:
                    count = (word >> 8) & 0xff
                    registers = list(range(operands[1], operands[1] + count))
                if count != 1:
                    raise InputError(f"SR_D5_DEX_LOAD: malformed System.loadLibrary call in {caller}")
                if registers[0] not in constants:
                    # A helper given the name at run time, such as Unity's plugin loader.
                    result.append({"caller": caller, "code_unit": pc, "name": None})
                    pc += width
                    continue
                name = constants[registers[0]]
                if not _LIBRARY_NAME.fullmatch(name) or "/" in name:
                    raise InputError(f"SR_D5_DEX_LOAD: invalid library name in {caller}")
                result.append({"caller": caller, "code_unit": pc, "name": name})
        else:
            _clear_destination(constants, opcode, word, operands)
        pc += width
    return result


def _scan_dex(data: bytes, name: str) -> dict[str, Any]:
    if len(data) < 0x70 or not data.startswith(b"dex\n") or data[7] != 0:
        raise InputError(f"SR_D5_DEX: invalid header: {name}")
    if _u32(data, 0x20) != len(data) or _u32(data, 0x28) != 0x12345678:
        raise InputError(f"SR_D5_DEX: size or endian tag differs: {name}")
    string_count, string_offset = _u32(data, 0x38), _u32(data, 0x3c)
    type_count, type_offset = _u32(data, 0x40), _u32(data, 0x44)
    proto_count, proto_offset = _u32(data, 0x48), _u32(data, 0x4c)
    method_count, method_offset = _u32(data, 0x58), _u32(data, 0x5c)
    class_count, class_offset = _u32(data, 0x60), _u32(data, 0x64)
    strings = [_mutf8(data, _u32(data, string_offset + 4 * index))
               for index in range(string_count)]
    types = [strings[_u32(data, type_offset + 4 * index)] for index in range(type_count)]
    protos: list[str] = []
    for index in range(proto_count):
        _, return_index, parameters = struct.unpack_from(
            "<III", data, proto_offset + 12 * index
        )
        if return_index >= len(types):
            raise InputError("SR_D5_DEX: return type exceeds table")
        arguments: list[str] = []
        if parameters:
            count = _u32(data, parameters)
            arguments = [types[_u16(data, parameters + 4 + 2 * item)]
                         for item in range(count)]
        protos.append("(" + "".join(arguments) + ")" + types[return_index])
    methods: list[tuple[str, str, str]] = []
    for index in range(method_count):
        class_index, proto_index, name_index = struct.unpack_from(
            "<HHI", data, method_offset + 8 * index
        )
        if class_index >= len(types) or proto_index >= len(protos) or name_index >= len(strings):
            raise InputError("SR_D5_DEX: method index exceeds table")
        methods.append((types[class_index], strings[name_index], protos[proto_index]))
    load_ids = frozenset(
        index for index, item in enumerate(methods)
        if item == ("Ljava/lang/System;", "loadLibrary", "(Ljava/lang/String;)V")
    )
    native: list[dict[str, Any]] = []
    loads: list[dict[str, Any]] = []
    for class_index in range(class_count):
        class_data = _u32(data, class_offset + 32 * class_index + 24)
        if class_data == 0:
            continue
        counts = []
        for _ in range(4):
            value, class_data = _uleb128(data, class_data)
            counts.append(value)
        for _ in range(counts[0] + counts[1]):
            _, class_data = _uleb128(data, class_data)
            _, class_data = _uleb128(data, class_data)
        for kind, count in zip(("direct", "virtual"), counts[2:], strict=True):
            method_index = 0
            for _ in range(count):
                difference, class_data = _uleb128(data, class_data)
                method_index += difference
                flags, class_data = _uleb128(data, class_data)
                code, class_data = _uleb128(data, class_data)
                if method_index >= len(methods):
                    raise InputError("SR_D5_DEX: encoded method exceeds table")
                owner, method_name, descriptor = methods[method_index]
                label = f"{owner}->{method_name}{descriptor}"
                if flags & _ACC_NATIVE:
                    if code != 0:
                        raise InputError(f"SR_D5_DEX_NATIVE: native method has code: {label}")
                    native.append({"class": owner, "name": method_name,
                                   "descriptor": descriptor, "dispatch": kind,
                                   "static": bool(flags & _ACC_STATIC)})
                elif code != 0 and load_ids:
                    loads.extend(_scan_code_loads(
                        data, code, strings, methods, load_ids, label
                    ))
    return {"name": name, "native_methods": native, "load_library_calls": loads}


def scan_apk_dex(apk: Path) -> dict[str, Any]:
    if Path(apk).is_dir():
        # A from-scratch frontend has no original Java side: no DEX natives,
        # and the launcher loads every original library itself.
        return {"dex_files": [], "native_methods": [], "runtime_named_loads": [],
                "load_library_calls": [{"name": name[3:-3], "dex": None}
                                       for name in sorted(_apk_libraries(apk))]}
    try:
        with zipfile.ZipFile(apk) as archive:
            names = sorted(name for name in archive.namelist()
                           if _DEX_NAME.fullmatch(Path(name).name) and "/" not in name)
            if not names:
                raise InputError("SR_D5_APK: no classes*.dex")
            files = [_scan_dex(archive.read(name), name) for name in names]
    except (zipfile.BadZipFile, KeyError, OSError) as exc:
        raise InputError(f"SR_D5_APK: cannot read {apk}") from exc
    native = [dict(item, dex=file["name"]) for file in files
              for item in file["native_methods"]]
    loads = [dict(item, dex=file["name"]) for file in files
             for item in file["load_library_calls"]]
    return {"dex_files": names, "native_methods": native,
            "load_library_calls": [item for item in loads if item["name"] is not None],
            "runtime_named_loads": [item for item in loads if item["name"] is None]}


def _jni_escape(value: str) -> str:
    result: list[str] = []
    for character in value:
        if character.isascii() and character.isalnum():
            result.append(character)
        elif character in {"/", "."}:
            result.append("_")
        elif character == "_":
            result.append("_1")
        elif character == ";":
            result.append("_2")
        elif character == "[":
            result.append("_3")
        else:
            encoded = character.encode("utf-16-be", "surrogatepass")
            result.extend(f"_0{int.from_bytes(encoded[index:index + 2], 'big'):04x}"
                          for index in range(0, len(encoded), 2))
    return "".join(result)


def _jni_names(method: Mapping[str, Any]) -> tuple[str, str]:
    owner = str(method["class"])
    if not owner.startswith("L") or not owner.endswith(";"):
        raise InputError("SR_D5_DEX_NATIVE: malformed class descriptor")
    descriptor = str(method["descriptor"])
    close = descriptor.find(")")
    if not descriptor.startswith("(") or close < 0:
        raise InputError("SR_D5_DEX_NATIVE: malformed method descriptor")
    short = "Java_" + _jni_escape(owner[1:-1]) + "_" + _jni_escape(str(method["name"]))
    return short, short + "__" + _jni_escape(descriptor[1:close])


def _original_libraries(apk: Path):
    """Yield (archive path, library, bytes) from an APK or an armeabi-v7a directory."""
    if Path(apk).is_dir():
        for path in sorted(Path(apk).glob("lib*.so")):
            yield str(path), path.name, path.read_bytes()
        return
    with zipfile.ZipFile(apk) as archive:
        for library, entry in armv7_library_entries(archive).items():
            yield entry.filename, library, archive.read(entry)


def _apk_libraries(apk: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for name, library, raw in _original_libraries(apk):
        try:
            elf = ELFFile(io.BytesIO(raw))
        except Exception as exc:
            raise InputError(f"SR_D5_ELF: invalid {library}") from exc
        if elf["e_machine"] != "EM_ARM" or elf["e_type"] != "ET_DYN":
            raise InputError(f"SR_D5_ELF: expected ARM ET_DYN: {library}")
        dynamic = elf.get_section_by_name(".dynsym")
        if dynamic is None:
            raise InputError(f"SR_D5_ELF: missing dynamic symbols: {library}")
        exports: dict[str, int] = {}
        for symbol in dynamic.iter_symbols():
            if (symbol.name and symbol["st_shndx"] != "SHN_UNDEF" and
                    symbol["st_info"]["type"] == "STT_FUNC" and
                    symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"} and
                    symbol["st_other"]["visibility"] == "STV_DEFAULT"):
                exports[symbol.name] = int(symbol["st_value"])
        result[library] = {"archive_path": name, "exports": exports}
    if not result:
        raise InputError("SR_D5_APK: no armeabi-v7a libraries")
    return result


def build_export_plan(apk: Path, ledger: Mapping[str, Any],
                      marshal_plan: Mapping[str, Any],
                      thunk_plan: Mapping[str, Any], *, activity_jni: bool = False,
                      activity_jni_fields: bool = False,
                      activity_jni_arrays: bool = False,
                      activity_jni_void: bool = False) -> dict[str, Any]:
    if activity_jni_fields and not activity_jni:
        raise InputError("SR_D5_PLAN: field JNI contract requires activity JNI")
    if activity_jni_arrays and not (activity_jni and activity_jni_fields):
        raise InputError("SR_D5_PLAN: array JNI contract requires activity and field JNI")
    if activity_jni_void and not (activity_jni and activity_jni_fields and activity_jni_arrays):
        raise InputError("SR_D5_PLAN: void JNI contract requires activity, field and array JNI")
    census = scan_apk_dex(apk)
    if census["runtime_named_loads"]:
        raise InputError("SR_D5_DEX_LOAD: unresolved System.loadLibrary argument in "
                         + census["runtime_named_loads"][0]["caller"])
    libraries = _apk_libraries(apk)
    loaded_names = sorted({str(item["name"]) for item in census["load_library_calls"]})
    loaded_libraries = sorted(f"lib{name}.so" for name in loaded_names)
    missing_loaded = set(loaded_libraries) - set(libraries)
    if missing_loaded:
        raise InputError("SR_D5_LOAD_LIBRARY: loaded library is absent from APK: " +
                         ", ".join(sorted(missing_loaded)))

    definitions: dict[str, list[tuple[str, int]]] = {}
    for library in loaded_libraries:
        for symbol, value in libraries[library]["exports"].items():
            definitions.setdefault(symbol, []).append((library, value))
    native_bindings: list[dict[str, Any]] = []
    for method in census["native_methods"]:
        # The v1 identity predates the access-flag census field.
        method = {key: value for key, value in method.items() if key != "static"}
        short, long_name = _jni_names(method)
        candidates = definitions.get(short, []) + definitions.get(long_name, [])
        if len(candidates) != 1:
            raise InputError(
                f"SR_D5_NATIVE_DEFINITION: {method['class']}->{method['name']} has "
                f"{len(candidates)} loaded-library definitions"
            )
        owner, _ = candidates[0]
        native_bindings.append({**method, "symbol": short if definitions.get(short) else long_name,
                                "owner": owner})

    relevant: dict[str, tuple[str, int]] = {}
    for symbol, candidates in definitions.items():
        if symbol == "ANativeActivity_onCreate" or symbol.startswith("Java_"):
            if len(candidates) != 1:
                raise InputError(f"SR_D5_EXPORT_OWNER: duplicate definition: {symbol}")
            relevant[symbol] = candidates[0]
    ledger_exports = {str(item["symbol"]): item for item in ledger["entries"]
                      if item["kind"] == "export"}
    if set(relevant) != set(ledger_exports):
        missing = sorted(set(relevant) - set(ledger_exports))
        stale = sorted(set(ledger_exports) - set(relevant))
        raise InputError(
            f"SR_D5_EXPORT_SET: ledger/APK differ; missing={len(missing)} stale={len(stale)}"
        )
    if "ANativeActivity_onCreate" not in relevant:
        raise InputError("SR_D5_NATIVE_ACTIVITY: entry is absent")

    reverse = []
    for symbol in sorted(relevant):
        owner, value = relevant[symbol]
        entry = ledger_exports[symbol]
        reverse.append({
            "symbol": symbol,
            "owner": owner,
            "elf_rva": value & ~1,
            "isa": "thumb" if value & 1 else "arm",
            "prototype": entry["prototype"],
            "parameters": copy.deepcopy(entry["parameters"]),
            "return_class": entry["return_class"],
            "entry_kind": "activity" if symbol == "ANativeActivity_onCreate" else "jni",
        })

    next_slot = (int(thunk_plan["data_backing_end"]) + 7) & ~7
    runtime_owner = load_product_profile()["runtime_owner"]
    jni_trampolines = []
    slots = (_ACTIVITY_VOID_JNI_SLOTS if activity_jni_void else
             _ACTIVITY_ARRAY_JNI_SLOTS if activity_jni_arrays else
             _ACTIVITY_FIELD_JNI_SLOTS if activity_jni_fields else
             _ACTIVITY_JNI_SLOTS if activity_jni else _JNI_SLOTS)
    for slot in slots:
        jni_trampolines.append({
            "slot": slot, "guest_address": next_slot,
            "thunk_symbol": f"sr_d5_jni_thunk_{slot}", "owner": runtime_owner,
        })
        next_slot += 8
    body: dict[str, Any] = {
        "schema": SR_EXPORT_PLAN_SCHEMA,
        "schema_version": SR_EXPORT_PLAN_VERSION,
        "boundary_ledger_id": ledger["boundary_ledger_id"],
        "marshal_plan_id": marshal_plan["marshal_plan_id"],
        "thunk_plan_id": thunk_plan["thunk_plan_id"],
        "apk": apk.name,
        "dex_files": census["dex_files"],
        "load_library_calls": census["load_library_calls"],
        "loaded_libraries": loaded_libraries,
        "native_methods": native_bindings,
        "reverse_entries": reverse,
        "jni_trampolines": jni_trampolines,
        "slot_end": next_slot,
        "summary": {
            "dex_files": len(census["dex_files"]),
            "load_library_calls": len(census["load_library_calls"]),
            "loaded_libraries": len(loaded_libraries),
            "dex_native_methods": len(census["native_methods"]),
            "exported_entries": len(reverse),
            "reverse_thunks": len(reverse),
            "jni_trampolines": len(jni_trampolines),
        },
    }
    if activity_jni:
        body["activity_jni"] = True
    if activity_jni_fields:
        body["activity_jni_fields"] = True
    if activity_jni_arrays:
        body["activity_jni_arrays"] = True
    if activity_jni_void:
        body["activity_jni_void"] = True
    body["export_plan_id"] = stable_digest(body)
    validate_export_plan(body, ledger=ledger, marshal_plan=marshal_plan,
                         thunk_plan=thunk_plan)
    return body


def validate_export_plan(plan: Mapping[str, Any], *,
                         ledger: Mapping[str, Any] | None = None,
                         marshal_plan: Mapping[str, Any] | None = None,
                         thunk_plan: Mapping[str, Any] | None = None) -> None:
    if plan.get("schema") != SR_EXPORT_PLAN_SCHEMA or plan.get("schema_version") != 1:
        raise InputError("SR_D5_PLAN: invalid schema")
    reverse = plan.get("reverse_entries")
    trampolines = plan.get("jni_trampolines")
    if not isinstance(reverse, list) or not isinstance(trampolines, list):
        raise InputError("SR_D5_PLAN: records are missing")
    symbols = [str(item.get("symbol")) for item in reverse]
    if symbols != sorted(set(symbols)) or not symbols:
        raise InputError("SR_D5_PLAN: reverse entries are not sorted and unique")
    owners = set(plan.get("loaded_libraries", []))
    if any(item.get("owner") not in owners or item.get("entry_kind") not in {"activity", "jni"}
           or not isinstance(item.get("elf_rva"), int) or item["elf_rva"] < 0
           for item in reverse):
        raise InputError("SR_D5_PLAN: reverse entry differs")
    slots = [int(item.get("slot", -1)) for item in trampolines]
    addresses = [int(item.get("guest_address", -1)) for item in trampolines]
    if "activity_jni" in plan and plan["activity_jni"] is not True:
        raise InputError("SR_D5_PLAN: invalid activity JNI contract")
    if "activity_jni_fields" in plan and (plan["activity_jni_fields"] is not True or
                                         plan.get("activity_jni") is not True):
        raise InputError("SR_D5_PLAN: invalid field JNI contract")
    if "activity_jni_arrays" in plan and (plan["activity_jni_arrays"] is not True or
                                         plan.get("activity_jni_fields") is not True or
                                         plan.get("activity_jni") is not True):
        raise InputError("SR_D5_PLAN: invalid array JNI contract")
    if "activity_jni_void" in plan and (plan["activity_jni_void"] is not True or
                                       plan.get("activity_jni_arrays") is not True or
                                       plan.get("activity_jni_fields") is not True or
                                       plan.get("activity_jni") is not True):
        raise InputError("SR_D5_PLAN: invalid void JNI contract")
    expected_slots = (_ACTIVITY_VOID_JNI_SLOTS if plan.get("activity_jni_void") is True else
                      _ACTIVITY_ARRAY_JNI_SLOTS if plan.get("activity_jni_arrays") is True else
                      _ACTIVITY_FIELD_JNI_SLOTS if plan.get("activity_jni_fields") is True else
                      _ACTIVITY_JNI_SLOTS if plan.get("activity_jni") is True else _JNI_SLOTS)
    if slots != list(expected_slots) or len(set(addresses)) != len(addresses) or any(
            address < 0 or address % 8 for address in addresses):
        raise InputError("SR_D5_PLAN: JNI trampoline coverage differs")
    expected_summary = {
        "dex_files": len(plan.get("dex_files", [])),
        "load_library_calls": len(plan.get("load_library_calls", [])),
        "loaded_libraries": len(owners),
        "dex_native_methods": len(plan.get("native_methods", [])),
        "exported_entries": len(reverse),
        "reverse_thunks": len(reverse),
        "jni_trampolines": len(trampolines),
    }
    if plan.get("summary") != expected_summary:
        raise InputError("SR_D5_PLAN: summary differs")
    identity = plan.get("export_plan_id")
    body = {key: copy.deepcopy(value) for key, value in plan.items()
            if key != "export_plan_id"}
    if identity != stable_digest(body):
        raise InputError("SR_D5_PLAN: artifact identity differs")
    if ledger is not None:
        expected = {str(item["symbol"]) for item in ledger["entries"]
                    if item["kind"] == "export"}
        if set(symbols) != expected or plan.get("boundary_ledger_id") != ledger.get("boundary_ledger_id"):
            raise InputError("SR_D5_PLAN: D1 export coverage differs")
    if marshal_plan is not None and plan.get("marshal_plan_id") != marshal_plan.get("marshal_plan_id"):
        raise InputError("SR_D5_PLAN: D4 binding differs")
    if thunk_plan is not None:
        if plan.get("thunk_plan_id") != thunk_plan.get("thunk_plan_id"):
            raise InputError("SR_D5_PLAN: D2 binding differs")
        if addresses and min(addresses) < int(thunk_plan["data_backing_end"]):
            raise InputError("SR_D5_PLAN: JNI trampolines overlap D2 boundary data")
        if plan.get("slot_end") != (max(addresses) + 8 if addresses else
                                    int(thunk_plan["data_backing_end"])):
            raise InputError("SR_D5_PLAN: slot end differs")


def load_export_plan(path: Path) -> dict[str, Any]:
    plan = read_json(path)
    validate_export_plan(plan)
    return plan


def _safe_name(value: str) -> str:
    result = re.sub(r"[^A-Za-z0-9_]", "_", value)
    return "_" + result if result and result[0].isdigit() else result


def _reverse_assembly(entries: Sequence[Mapping[str, Any]]) -> str:
    lines = [
        '#include "sr_runtime.h"', "", "    .arch armv8-a", "    .text", "    .p2align 2", "",
        "    .macro SR_D5_REVERSE name, bridge", "    .global \\name",
        "    .type \\name, %function", "\\name:", "    sub sp, sp, #112",
        "    stp x29, x30, [sp, #0]", "    stp x19, x20, [sp, #16]",
        "    stp x21, x22, [sp, #32]", "    stp x23, x24, [sp, #48]",
        "    stp x25, x26, [sp, #64]", "    stp x27, x28, [sp, #80]",
        "    mov x29, sp", "    bl \\bridge", "    ldp x27, x28, [sp, #80]",
        "    ldp x25, x26, [sp, #64]", "    ldp x23, x24, [sp, #48]",
        "    ldp x21, x22, [sp, #32]", "    ldp x19, x20, [sp, #16]",
        "    ldp x29, x30, [sp, #0]", "    add sp, sp, #112", "    ret",
        "    .size \\name, .-\\name", "    .endm", "",
    ]
    for item in entries:
        lines.append(f"    SR_D5_REVERSE {item['symbol']}, sr_d5_bridge_{_safe_name(str(item['symbol']))}")
    lines.extend(("", '    .section .note.GNU-stack,"",%progbits', ""))
    return "\n".join(lines)


def _exports_c(owner: str, entries: Sequence[Mapping[str, Any]],
               trampolines: Sequence[Mapping[str, Any]]) -> str:
    slots = ", ".join(
        f"{{ {item['slot']}u, UINT32_C(0x{item['guest_address']:08x}) }}"
        for item in trampolines
    )
    lines = [
        "/* Generated SR-D5 owner-local reverse bridges. */",
        '#include "sr_export.h"', "#include <stddef.h>", "#include <stdint.h>", "",
        "extern const struct sr_runtime_tables sr_library_tables __attribute__((visibility(\"hidden\")));",
        f"static const struct sr_d5_jni_slot sr_d5_slots[] __attribute__((unused)) = {{ {slots} }};" if slots else
        "static const struct sr_d5_jni_slot sr_d5_slots[] __attribute__((unused)) = {{0, 0}};",
        "",
    ]
    for item in entries:
        symbol = str(item["symbol"])
        bridge = f"sr_d5_bridge_{_safe_name(symbol)}"
        rva = int(item["elf_rva"])
        if item["entry_kind"] == "activity":
            activity_jni = any(record["slot"] >= 256 for record in trampolines)
            api = "sr_rt_export_activity_jni" if activity_jni else "sr_rt_export_activity"
            lines.extend([
                f"__attribute__((visibility(\"hidden\"))) void {bridge}(",
                "    void *activity, void *saved_state, size_t saved_state_size) {",
                f"  {api}(&sr_library_tables, UINT32_C(0x{rva:08x}),",
                ("                        activity, saved_state, saved_state_size," if activity_jni else
                 "                        activity, saved_state, saved_state_size);"),
                *([f"                        sr_d5_slots, {len(trampolines)}u);"] if activity_jni else []),
                "}", "",
            ])
        else:
            kind = "SR_D5_JNI_PROCESS" if symbol.endswith("fmodProcess") else "SR_D5_JNI_INFO"
            third = "void *value" if kind == "SR_D5_JNI_PROCESS" else "int32_t value"
            lines.extend([
                f"__attribute__((visibility(\"hidden\"))) int32_t {bridge}(",
                f"    void *env, void *object, {third}) {{",
                f"  return sr_rt_export_jni(&sr_library_tables, UINT32_C(0x{rva:08x}),",
                f"      {kind}, env, object, (uintptr_t)value, sr_d5_slots,",
                f"      {len(trampolines)}u);",
                "}", "",
            ])
    lines.append(f"static const char sr_d5_export_owner[] __attribute__((unused)) = \"{owner}\";")
    return "\n".join(lines) + "\n"


def _jni_assembly(trampolines: Sequence[Mapping[str, Any]]) -> str:
    lines = [
        '#include "sr_runtime.h"', "", "    .arch armv8-a", "    .text", "    .p2align 2", "",
        "    .macro SR_D5_JNI_THUNK name, helper", "    .global \\name", "    .hidden \\name",
        "    .type \\name, %function", "\\name:", "    sub sp, sp, #160",
        "    stp x29, x30, [sp, #64]", "    stp x15, x10, [sp, #80]",
        "    stp q4, q5, [sp, #96]", "    stp q6, q7, [sp, #128]", "    mov x29, sp",
        "    stp w0, w1, [sp, #0]", "    stp w2, w3, [sp, #8]", "    str w27, [sp, #16]",
        "    str wzr, [sp, #20]", "    str wzr, [sp, #24]", "    str wzr, [sp, #28]",
        "    str x15, [sp, #32]", "    str x28, [sp, #40]", "    str w27, [x15, #SR_CTX_GUEST_SP]",
        "    mov x0, sp", "    bl \\helper", "    ldr w17, [sp, #28]",
        "    ldp w0, w1, [sp, #20]", "    ldp q4, q5, [sp, #96]",
        "    ldp q6, q7, [sp, #128]", "    ldp x15, x10, [sp, #80]",
        "    ldp x29, x30, [sp, #64]", "    add sp, sp, #160", "    cbz w17, 1f",
        "    brk #SR_TRAP_HANDLE_INVALID", "1:", "    ret", "    .size \\name, .-\\name",
        "    .endm", "",
    ]
    for item in trampolines:
        lines.append(f"    SR_D5_JNI_THUNK {item['thunk_symbol']}, sr_d5_jni_hostcall_{item['slot']}")
    lines.extend(("", '    .section .note.GNU-stack,"",%progbits', ""))
    return "\n".join(lines)


def _jni_c(trampolines: Sequence[Mapping[str, Any]]) -> str:
    lines = ["/* Generated SR-D5 JNI table-slot bridges. */", '#include "sr_export.h"', ""]
    for item in trampolines:
        lines.extend([
            f"__attribute__((visibility(\"hidden\"))) void sr_d5_jni_hostcall_{item['slot']}(",
            "    struct sr_marshal_frame *frame) {",
            f"  sr_rt_export_jni_dispatch(frame, {item['slot']}u);", "}", "",
        ])
    return "\n".join(lines)


def _trampoline_c(owner: str, records: Sequence[Mapping[str, Any]]) -> str:
    name = _safe_name(owner)
    lines = [
        "/* Generated SR-D5 virtual JNI trampoline records for SR-C5 merge. */",
        "#include <stdint.h>",
        "struct sr_generated_trampoline { uint32_t guest; uint32_t size; void (*host)(void); };",
    ]
    for item in records:
        lines.append(f"extern void {item['thunk_symbol']}(void) __attribute__((visibility(\"hidden\")));")
    lines.append(f"const struct sr_generated_trampoline sr_d5_trampolines_{name}[] __attribute__((visibility(\"hidden\"))) = {{")
    for item in records:
        lines.append(f"  {{ UINT32_C(0x{item['guest_address']:08x}), 8, {item['thunk_symbol']} }},")
    lines.extend(("};", f"const uint32_t sr_d5_trampoline_count_{name} __attribute__((visibility(\"hidden\"))) = {len(records)};", ""))
    return "\n".join(lines)


def generate_export_kit(apk: Path, ledger_path: Path, d4_kit: Path,
                        output: Path, *, activity_jni: bool = False,
                        activity_jni_fields: bool = False,
                        activity_jni_arrays: bool = False,
                        activity_jni_void: bool = False) -> dict[str, Any]:
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D5_OUTPUT: output namespace is not empty: {output}")
    ledger = load_boundary_ledger(ledger_path)
    marshal_plan = load_marshal_plan(d4_kit / "marshal-plan.json")
    thunk_plan = load_thunk_plan(d4_kit / "thunk-plan.json")
    plan = build_export_plan(apk, ledger, marshal_plan, thunk_plan, activity_jni=activity_jni,
                             activity_jni_fields=activity_jni_fields,
                             activity_jni_arrays=activity_jni_arrays,
                             activity_jni_void=activity_jni_void)
    output.mkdir(parents=True)
    shutil.copyfile(d4_kit / "marshal-plan.json", output / "marshal-plan.json")
    shutil.copyfile(d4_kit / "thunk-plan.json", output / "thunk-plan.json")
    include = output / "include"
    include.mkdir()
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root / "native/sr_runtime/sr_runtime.h", include / "sr_runtime.h")
    shutil.copyfile(root / "native/sr_marshal/sr_marshal.h", include / "sr_marshal.h")
    shutil.copyfile(root / "native/sr_export/sr_export.h", include / "sr_export.h")
    shutil.copyfile(root / "native/sr_export/build-android.sh", output / "build-android.sh")
    (output / "build-android.sh").chmod(0o755)
    for owner in plan["loaded_libraries"]:
        directory = output / _safe_name(owner)
        directory.mkdir()
        entries = [item for item in plan["reverse_entries"] if item["owner"] == owner]
        trampolines = [item for item in plan["jni_trampolines"] if item["owner"] == owner]
        (directory / "sr_exports.c").write_text(
            _exports_c(owner, entries, plan["jni_trampolines"]), encoding="utf-8"
        )
        (directory / "sr_exports.S").write_text(
            _reverse_assembly(entries), encoding="utf-8"
        )
        if trampolines:
            (directory / "sr_jni_calls.c").write_text(_jni_c(trampolines), encoding="utf-8")
            (directory / "sr_jni_thunks.S").write_text(
                _jni_assembly(trampolines), encoding="utf-8"
            )
            (directory / "sr_jni_trampolines.c").write_text(
                _trampoline_c(owner, trampolines), encoding="utf-8"
            )
    write_json(output / "export-plan.json", plan)
    (output / "summary.tsv").write_text(
        "schema\tarmport_sr_d5_gate_v1\n decision\tGENERATED\n".replace("\n ", "\n") +
        "".join(f"{key}\t{value}\n" for key, value in plan["summary"].items()),
        encoding="utf-8",
    )
    return plan


def compile_export_kit(output: Path, *, compiler: Path | None = None,
                       target: str = "linux-aarch64") -> dict[str, Any]:
    plan = load_export_plan(output / "export-plan.json")
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D5_COMPILER_MISSING")
    root = Path(__file__).resolve().parents[2]
    native = root / "native/sr_export"
    objects = output / f"objects-{_safe_name(target)}"
    if objects.exists():
        raise InputError(f"SR_D5_OUTPUT: compile namespace exists: {objects}")
    objects.mkdir()
    sources = sorted(output.glob("*/*.c")) + sorted(output.glob("*/*.S"))
    sources.append(native / "sr_export_bridge.c")
    commands = []
    for index, source in enumerate(sources):
        object_path = objects / f"{index:03d}-{source.parent.name}-{source.stem}.o"
        command = [selected, "-D_GNU_SOURCE", "-march=armv8-a", "-fPIC",
                   "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror", "-pthread",
                   "-I", str(output / "include"), "-c", str(source), "-o", str(object_path)]
        if source.suffix == ".c":
            command[1:1] = ["-std=c11", "-O2", "-fno-builtin"]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        commands.append({"source": source.name, "returncode": completed.returncode})
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "D5 source compile failed")
            raise ToolchainError(f"SR_D5_COMPILE_FAILED: {source.name}: {detail}")
    report = {"schema": "armport_sr_d5_compile_v1", "decision": "PASS",
              "target": target, "sources": len(sources), "objects": len(commands),
              "exports": plan["summary"]["exported_entries"], "commands": commands}
    write_json(output / f"compile-{_safe_name(target)}.json", report)
    return report


def _dynamic_exports(path: Path) -> set[str]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".dynsym")
        if symbols is None:
            return set()
        return {
            symbol.name for symbol in symbols.iter_symbols()
            if symbol.name and symbol["st_shndx"] != "SHN_UNDEF" and
            symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"} and
            symbol["st_other"]["visibility"] == "STV_DEFAULT"
        }


def _plt_symbols(path: Path) -> set[str]:
    result: set[str] = set()
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if section.name not in {".rela.plt", ".rel.plt"}:
                continue
            symbols = elf.get_section(section["sh_link"])
            result.update(symbols.get_symbol(item["r_info_sym"]).name
                          for item in section.iter_relocations())
    return result


def run_export_linux_gate(kit: Path, output: Path, *,
                          compiler: Path | None = None) -> dict[str, Any]:
    """Run the original two-library JNI and activity fixture."""

    plan = load_export_plan(kit / "export-plan.json")
    profile = load_product_profile()
    runtime_owner = profile["runtime_owner"]
    activity_owner, = profile["lookup_owners"]
    if set(plan["loaded_libraries"]) != {runtime_owner, activity_owner}:
        raise InputError("SR_D5_FIXTURE_SCOPE: use the universal JNI surface for other products")
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D5_COMPILER_MISSING")
    if output.exists():
        raise InputError(f"SR_D5_OUTPUT: gate namespace exists: {output}")
    output.mkdir(parents=True)
    root = Path(__file__).resolve().parents[2]
    fixture = root / "native/sr_export/tests"
    marshal_native = root / "native/sr_marshal"
    export_native = root / "native/sr_export"
    include = kit / "include"
    flags = [selected, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
             "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
             "-Werror", "-I", str(include), "-pthread"]
    runtime_dir = kit / _safe_name(runtime_owner)
    activity_dir = kit / _safe_name(activity_owner)
    runtime_sources = [runtime_dir / name for name in (
        "sr_exports.c", "sr_exports.S", "sr_jni_calls.c", "sr_jni_thunks.S", "sr_jni_trampolines.c",
    )] + [fixture / name for name in (
        "export_fixture_table.c", "export_fixture_bridge.c", "export_fixture_guest.S",
    )]
    commands = [
        [*flags, "-shared", *map(str, runtime_sources),
         "-Wl,-z,max-page-size=16384", f"-Wl,-soname,{runtime_owner}",
         "-o", str(output / runtime_owner)],
        [*flags, "-shared", str(activity_dir / "sr_exports.c"), str(activity_dir / "sr_exports.S"),
         str(fixture / "export_fixture_table.c"), "-L", str(output),
         "-Wl,--no-as-needed", "-Wl,-rpath,$ORIGIN", f"-l:{runtime_owner}",
         "-Wl,-z,max-page-size=16384", f"-Wl,-soname,{activity_owner}",
         "-o", str(output / activity_owner)],
        [selected, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
         "-Wall", "-Wextra", "-Werror", str(fixture / "export_fixture_runner.c"),
         "-ldl", "-o", str(output / "sr-d5-linux-gate")],
        [*flags, str(export_native / "sr_export_bridge.c"),
         str(marshal_native / "sr_marshal_handle.c"),
         str(marshal_native / "sr_marshal_activity.c"),
         str(marshal_native / "sr_marshal_jni.c"),
         str(fixture / "export_bridge_linux_tests.c"),
         "-o", str(output / "sr-d5-runtime-bridge-gate")],
    ]
    for command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "D5 Linux gate build failed")
            raise ToolchainError(f"SR_D5_GATE_BUILD_FAILED: {detail}")
    executed = subprocess.run([str(output / "sr-d5-linux-gate"), str(output)],
                              capture_output=True, text=True, check=False)
    if executed.returncode or "SR-D5 export gate PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D5_GATE_FAILED: {detail}")
    executed = subprocess.run([str(output / "sr-d5-runtime-bridge-gate")],
                              capture_output=True, text=True, check=False)
    if executed.returncode or "SR-D5 runtime bridge gate PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D5_RUNTIME_GATE_FAILED: {detail}")

    expected: dict[str, set[str]] = {}
    for item in plan["reverse_entries"]:
        expected.setdefault(str(item["owner"]), set()).add(str(item["symbol"]))
    providers = 0
    importer_edges = 0
    alignment_violations = 0
    for library in plan["loaded_libraries"]:
        path = output / library
        exports = _dynamic_exports(path)
        relevant = {item for item in exports
                    if item == "ANativeActivity_onCreate" or item.startswith("Java_")}
        if relevant != expected.get(library, set()):
            raise InputError(f"SR_D5_GATE_EXPORT_SET: {library}")
        providers += int("sr_rt_export_jni" in exports)
        if library == activity_owner:
            importer_edges = len(_plt_symbols(path) & {
                "sr_rt_export_activity", "sr_rt_export_activity_jni", "sr_rt_export_jni"
            })
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            alignment_violations += sum(
                segment["p_type"] == "PT_LOAD" and int(segment["p_align"]) < 16384
                for segment in elf.iter_segments()
            )
    if providers != 1 or importer_edges != 1 or alignment_violations:
        raise InputError("SR_D5_GATE_LINKAGE: ownership or alignment differs")
    report = {
        "schema": "armport_sr_d5_linux_gate_v1", "decision": "PASS",
        "libraries": 2, "exports_entered": len(plan["reverse_entries"]),
        "jni_entries": sum(item["entry_kind"] == "jni"
                           for item in plan["reverse_entries"]),
        "activity_entries": sum(item["entry_kind"] == "activity"
                                for item in plan["reverse_entries"]),
        "runtime_bridge_cases": 6,
        "jni_trampolines": len(plan["jni_trampolines"]),
        "bridge_providers": providers, "importer_bridge_edges": importer_edges,
        "load_alignment_violations": alignment_violations,
    }
    write_json(output / "linux-gate.json", report)
    return report


# ---- Universal JNI surface (plan v2) ----------------------------------------
#
# The APK's DEX descriptors are the prototype authority for every Java native,
# so no per-product prototype vocabulary is needed. A native is bound either
# by its exported Java_* symbol or, at run time, by the guest RegisterNatives
# call. Every JNIEnv and JavaVM function has a trampoline; the runtime decodes
# each one generically.

SR_JNI_SURFACE_SCHEMA: Final = "armport_sr_jni_surface_v1"
_JNI_SURFACE_SLOTS: Final = (*range(4, 233), *range(259, 264))
_SURFACE_ENTRIES: Final = ("ANativeActivity_onCreate", "JNI_OnLoad")
_C_TYPES: Final = {"Z": "uint8_t", "B": "int8_t", "C": "uint16_t", "S": "int16_t",
                   "I": "int32_t", "J": "int64_t", "F": "float", "D": "double",
                   "L": "void *", "V": "void"}


def _descriptor_types(descriptor: str) -> tuple[list[str], str]:
    """Split a JNI method descriptor into argument and result type letters."""
    if not descriptor.startswith("(") or ")" not in descriptor:
        raise InputError(f"SR_D5_DESCRIPTOR: malformed {descriptor!r}")

    def one(index: int, result: bool) -> tuple[str, int]:
        if index >= len(descriptor):
            raise InputError(f"SR_D5_DESCRIPTOR: truncated {descriptor!r}")
        letter = descriptor[index]
        if letter == "[":
            while index < len(descriptor) and descriptor[index] == "[":
                index += 1
            _, index = one(index, False)
            return "L", index
        if letter == "L":
            end = descriptor.find(";", index)
            if end <= index + 1:
                raise InputError(f"SR_D5_DESCRIPTOR: malformed class in {descriptor!r}")
            return "L", end + 1
        if letter in "ZBCSIJFD" or (result and letter == "V"):
            return letter, index + 1
        raise InputError(f"SR_D5_DESCRIPTOR: invalid type in {descriptor!r}")

    arguments: list[str] = []
    index = 1
    while descriptor[index] != ")":
        letter, index = one(index, False)
        arguments.append(letter)
    result, index = one(index + 1, True)
    if index != len(descriptor):
        raise InputError(f"SR_D5_DESCRIPTOR: trailing bytes in {descriptor!r}")
    return arguments, result


def build_jni_surface_plan(apk: Path, ledger: Mapping[str, Any],
                           marshal_plan: Mapping[str, Any], thunk_plan: Mapping[str, Any], *,
                           libraries: Sequence[str], runtime_owner: str) -> dict[str, Any]:
    product = sorted(set(libraries))
    if runtime_owner not in product:
        raise InputError("SR_D5_SURFACE: runtime owner is not a product library")
    census = scan_apk_dex(apk)
    apk_libraries = _apk_libraries(apk)
    loaded = sorted({f"lib{item['name']}.so" for item in census["load_library_calls"]})
    if set(loaded) - set(apk_libraries):
        raise InputError("SR_D5_LOAD_LIBRARY: loaded library is absent from APK: " +
                         ", ".join(sorted(set(loaded) - set(apk_libraries))))
    if set(loaded) - set(product):
        raise InputError("SR_D5_LOAD_LIBRARY: loaded library is not translated: " +
                         ", ".join(sorted(set(loaded) - set(product))))
    if census["runtime_named_loads"]:
        # The name is unknown here, so any translated library may be the one loaded.
        loaded = sorted(set(loaded) | (set(product) & set(apk_libraries)))
    definitions: dict[str, list[tuple[str, int]]] = {}
    for library in loaded:
        for symbol, value in apk_libraries[library]["exports"].items():
            definitions.setdefault(symbol, []).append((library, value))

    natives: list[dict[str, Any]] = []
    for method in sorted(census["native_methods"],
                         key=lambda item: (item["class"], item["name"], item["descriptor"])):
        _descriptor_types(str(method["descriptor"]))
        short, long_name = _jni_names(method)
        candidates = definitions.get(short, []) + definitions.get(long_name, [])
        if len(candidates) > 1:
            raise InputError(f"SR_D5_NATIVE_DEFINITION: {method['class']}->{method['name']} "
                             f"has {len(candidates)} loaded-library definitions")
        record = {"class": method["class"], "name": method["name"],
                  "descriptor": method["descriptor"], "static": bool(method["static"]),
                  "dex": method["dex"]}
        if candidates:
            owner, value = candidates[0]
            record.update(binding="export", owner=owner, value=value,
                          symbol=short if definitions.get(short) else long_name)
        else:
            record.update(binding="register", owner=runtime_owner, value=0, symbol=None)
        natives.append(record)

    entries = []
    for symbol in _SURFACE_ENTRIES:
        candidates = definitions.get(symbol, [])
        if symbol == "JNI_OnLoad":
            # Only a Java-loaded library receives JNI_OnLoad.
            candidates = [item for item in candidates if item[0] in loaded]
        if len(candidates) > 1:
            raise InputError(f"SR_D5_EXPORT_OWNER: duplicate definition: {symbol}")
        for owner, value in candidates:
            entries.append({"symbol": symbol, "owner": owner, "value": value,
                            "elf_rva": value & ~1, "isa": "thumb" if value & 1 else "arm",
                            "entry_kind": "activity" if symbol == _SURFACE_ENTRIES[0] else "jni_onload"})

    next_slot = (int(thunk_plan["data_backing_end"]) + 7) & ~7
    trampolines = []
    for slot in _JNI_SURFACE_SLOTS:
        trampolines.append({"slot": slot, "guest_address": next_slot,
                            "thunk_symbol": f"sr_d5_jni_thunk_{slot}", "owner": runtime_owner})
        next_slot += 8
    exports: dict[str, list[str]] = {}
    for item in entries:
        exports.setdefault(item["owner"], []).append(item["symbol"])
    for item in natives:
        if item["binding"] == "export":
            exports.setdefault(item["owner"], []).append(item["symbol"])
    body: dict[str, Any] = {
        "schema": SR_JNI_SURFACE_SCHEMA,
        "schema_version": 1,
        "boundary_ledger_id": ledger["boundary_ledger_id"],
        "marshal_plan_id": marshal_plan["marshal_plan_id"],
        "thunk_plan_id": thunk_plan["thunk_plan_id"],
        "apk": apk.name,
        "dex_files": census["dex_files"],
        "load_library_calls": census["load_library_calls"],
        "loaded_libraries": loaded,
        "product_libraries": product,
        "runtime_owner": runtime_owner,
        "natives": natives,
        "reverse_entries": entries,
        "jni_trampolines": trampolines,
        "exports": {owner: sorted(names) for owner, names in sorted(exports.items())},
        "slot_end": next_slot,
        "summary": {
            "dex_files": len(census["dex_files"]),
            "loaded_libraries": len(loaded),
            "dex_native_methods": len(natives),
            "exported_natives": sum(item["binding"] == "export" for item in natives),
            "registered_natives": sum(item["binding"] == "register" for item in natives),
            "entries": len(entries),
            "jni_trampolines": len(trampolines),
        },
    }
    body["export_plan_id"] = stable_digest(body)
    validate_jni_surface_plan(body, marshal_plan=marshal_plan, thunk_plan=thunk_plan)
    return body


def validate_jni_surface_plan(plan: Mapping[str, Any], *,
                              marshal_plan: Mapping[str, Any] | None = None,
                              thunk_plan: Mapping[str, Any] | None = None) -> None:
    if plan.get("schema") != SR_JNI_SURFACE_SCHEMA or plan.get("schema_version") != 1:
        raise InputError("SR_D5_SURFACE: invalid schema")
    product = set(plan.get("product_libraries", []))
    owner = plan.get("runtime_owner")
    natives, entries = plan.get("natives"), plan.get("reverse_entries")
    trampolines = plan.get("jni_trampolines")
    if (owner not in product or not isinstance(natives, list) or not isinstance(entries, list)
            or not isinstance(trampolines, list)):
        raise InputError("SR_D5_SURFACE: records are missing")
    for item in natives:
        _descriptor_types(str(item.get("descriptor")))
        if (item.get("owner") not in product or item.get("binding") not in {"export", "register"}
                or (item["binding"] == "export") != isinstance(item.get("symbol"), str)
                or type(item.get("value")) is not int or not 0 <= item["value"] <= 0xffffffff):
            raise InputError("SR_D5_SURFACE: native binding differs")
    if any(item.get("owner") not in product or
           item.get("entry_kind") not in {"activity", "jni_onload"} for item in entries):
        raise InputError("SR_D5_SURFACE: entry differs")
    addresses = [int(item.get("guest_address", -1)) for item in trampolines]
    if ([item.get("slot") for item in trampolines] != list(_JNI_SURFACE_SLOTS) or
            any(item.get("owner") != owner for item in trampolines) or
            len(set(addresses)) != len(addresses) or any(a < 0 or a % 8 for a in addresses)):
        raise InputError("SR_D5_SURFACE: JNI trampoline coverage differs")
    identity = plan.get("export_plan_id")
    body = {key: copy.deepcopy(value) for key, value in plan.items() if key != "export_plan_id"}
    if identity != stable_digest(body):
        raise InputError("SR_D5_SURFACE: artifact identity differs")
    if marshal_plan is not None and plan.get("marshal_plan_id") != marshal_plan.get("marshal_plan_id"):
        raise InputError("SR_D5_SURFACE: D4 binding differs")
    if thunk_plan is not None:
        if plan.get("thunk_plan_id") != thunk_plan.get("thunk_plan_id"):
            raise InputError("SR_D5_SURFACE: D2 binding differs")
        if min(addresses) < int(thunk_plan["data_backing_end"]) or plan.get("slot_end") != max(addresses) + 8:
            raise InputError("SR_D5_SURFACE: JNI trampolines overlap D2 boundary data")


def _c_string(value: str) -> str:
    escaped = []
    for byte in value.encode("utf-8"):
        character = chr(byte)
        escaped.append(character if 0x20 <= byte < 0x7f and character not in '"\\?' else f"\\{byte:03o}")
    return '"' + "".join(escaped) + '"'


def _natives_c(owner: str, plan: Mapping[str, Any]) -> str:
    natives = [item for item in plan["natives"] if item["owner"] == owner]
    onload = [item for item in plan["reverse_entries"]
              if item["owner"] == owner and item["entry_kind"] == "jni_onload"]
    slots = plan["jni_trampolines"] if owner == plan["runtime_owner"] else []
    lines = [
        "/* Generated SR-D5 universal JNI surface. */",
        '#include "sr_export.h"', "#include <stdint.h>", "#include <string.h>", "",
        "extern const struct sr_runtime_tables sr_library_tables __attribute__((visibility(\"hidden\")));",
        "",
        "static inline __attribute__((unused)) uint64_t sr_d5_f32(float value) { uint32_t bits; memcpy(&bits, &value, 4); return bits; }",
        "static inline __attribute__((unused)) uint64_t sr_d5_f64(double value) { uint64_t bits; memcpy(&bits, &value, 8); return bits; }",
        "static inline __attribute__((unused)) float sr_d5_as_f32(uint64_t bits) { uint32_t low = (uint32_t)bits; float value; memcpy(&value, &low, 4); return value; }",
        "static inline __attribute__((unused)) double sr_d5_as_f64(uint64_t bits) { double value; memcpy(&value, &bits, 8); return value; }",
        "",
    ]
    if slots:
        rows = ",\n".join(f"    {{ {item['slot']}u, UINT32_C(0x{item['guest_address']:08x}) }}"
                          for item in slots)
        lines += [f"static const struct sr_d5_jni_slot sr_d5_surface_slots[{len(slots)}] = {{",
                  rows, "};", ""]
    names = []
    for index, item in enumerate(natives):
        arguments, result = _descriptor_types(item["descriptor"])
        exported = item["binding"] == "export"
        name = item["symbol"] if exported else f"sr_d5_native_{index}"
        names.append(name)
        parameters = ", ".join(["void *env", "void *self"] +
                               [f"{_C_TYPES[letter]} a{position}" for position, letter in enumerate(arguments)])
        visibility = "__attribute__((visibility(\"default\"))) " if exported else "static "
        lines.append(f"{visibility}{_C_TYPES[result]} {name}({parameters});")
    if natives:
        lines.append(f"static struct sr_d5_native sr_d5_natives[{len(natives)}] = {{")
        for item, name in zip(natives, names, strict=True):
            flags = " | ".join(flag for flag, enabled in (
                ("SR_D5_NATIVE_EXPORTED", item["binding"] == "export"),
                ("SR_D5_NATIVE_STATIC", item["static"])) if enabled) or "0"
            lines.append(f"    {{ {_c_string(item['class'])}, {_c_string(item['name'])}, "
                         f"{_c_string(item['descriptor'])}, (void (*)(void)){name}, "
                         f"UINT32_C(0x{item['value']:08x}), {flags}, 0, 0 }},")
        lines.append("};")
    lines += [
        "static struct sr_d5_surface sr_d5_surface = {",
        "    &sr_library_tables,",
        f"    {'sr_d5_surface_slots' if slots else 'NULL'}, {len(slots)}u,",
        f"    {len(natives)}u, {'sr_d5_natives' if natives else 'NULL'},",
        "};", "",
        "__attribute__((constructor)) static void sr_d5_surface_register(void) {",
        "    sr_rt_export_surface_register(&sr_d5_surface);", "}", "",
    ]
    encode = {"Z": "(uint64_t){}", "B": "(uint64_t)(uint32_t)(int32_t){}", "C": "(uint64_t){}",
              "S": "(uint64_t)(uint32_t)(int32_t){}", "I": "(uint64_t)(uint32_t){}",
              "J": "(uint64_t){}", "F": "sr_d5_f32({})", "D": "sr_d5_f64({})",
              "L": "(uint64_t)(uintptr_t){}"}
    decode = {"Z": "(uint8_t)result", "B": "(int8_t)result", "C": "(uint16_t)result",
              "S": "(int16_t)result", "I": "(int32_t)result", "J": "(int64_t)result",
              "F": "sr_d5_as_f32(result)", "D": "sr_d5_as_f64(result)",
              "L": "(void *)(uintptr_t)result"}
    for index, (item, name) in enumerate(zip(natives, names, strict=True)):
        arguments, result = _descriptor_types(item["descriptor"])
        parameters = ", ".join(["void *env", "void *self"] +
                               [f"{_C_TYPES[letter]} a{position}" for position, letter in enumerate(arguments)])
        values = ", ".join(encode[letter].format(f"a{position}")
                           for position, letter in enumerate(arguments)) or "0"
        visibility = "__attribute__((visibility(\"default\"))) " if item["binding"] == "export" else "static "
        lines += [f"/* {item['class']}->{item['name']}{item['descriptor']} */",
                  f"{visibility}{_C_TYPES[result]} {name}({parameters}) {{",
                  f"    const uint64_t arguments[] = {{ {values} }};",
                  f"    uint64_t result = sr_rt_export_native(&sr_d5_surface, {index}u, env, self, arguments);",
                  "    (void)result;" if result == "V" else f"    return {decode[result]};",
                  "}", ""]
    for item in onload:
        lines += ["__attribute__((visibility(\"default\"))) int32_t JNI_OnLoad(void *vm, void *reserved) {",
                  f"    return sr_rt_export_jni_onload(&sr_d5_surface, UINT32_C(0x{item['value']:08x}), vm, reserved);",
                  "}", ""]
    lines.append(f"static const char sr_d5_surface_owner[] __attribute__((unused)) = {_c_string(owner)};")
    return "\n".join(lines) + "\n"


def generate_jni_surface_kit(apk: Path, ledger_path: Path, d4_kit: Path, output: Path, *,
                             libraries: Sequence[str], runtime_owner: str) -> dict[str, Any]:
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D5_OUTPUT: output namespace is not empty: {output}")
    ledger = load_boundary_ledger(ledger_path)
    marshal_plan = load_marshal_plan(d4_kit / "marshal-plan.json")
    thunk_plan = load_thunk_plan(d4_kit / "thunk-plan.json")
    plan = build_jni_surface_plan(apk, ledger, marshal_plan, thunk_plan,
                                  libraries=libraries, runtime_owner=runtime_owner)
    output.mkdir(parents=True)
    owners = sorted({item["owner"] for item in plan["natives"]} |
                    {item["owner"] for item in plan["reverse_entries"]} | {runtime_owner})
    for owner in owners:
        directory = output / _safe_name(owner)
        directory.mkdir()
        (directory / "sr_jni_natives.c").write_text(_natives_c(owner, plan), encoding="utf-8")
        activity = [item for item in plan["reverse_entries"]
                    if item["owner"] == owner and item["entry_kind"] == "activity"]
        if activity:
            (directory / "sr_exports.c").write_text(
                _exports_c(owner, activity, plan["jni_trampolines"]), encoding="utf-8")
            (directory / "sr_exports.S").write_text(_reverse_assembly(activity), encoding="utf-8")
        if owner == runtime_owner:
            (directory / "sr_jni_calls.c").write_text(_jni_c(plan["jni_trampolines"]), encoding="utf-8")
            (directory / "sr_jni_thunks.S").write_text(_jni_assembly(plan["jni_trampolines"]),
                                                       encoding="utf-8")
    write_json(output / "export-plan.json", plan)
    (output / "summary.tsv").write_text(
        "schema\tarmport_sr_d5_surface_v1\ndecision\tGENERATED\n" +
        "".join(f"{key}\t{value}\n" for key, value in plan["summary"].items()), encoding="utf-8")
    return plan
