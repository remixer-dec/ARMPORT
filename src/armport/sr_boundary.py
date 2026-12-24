"""SR-D1 boundary ledger construction and compile-time prototype proofs.

The ledger is deliberately one content-addressed artifact.  Individual
symbols do not acquire identities: consumers bind the complete ledger and
then address entries by their stable ``kind:name`` key.
"""

from __future__ import annotations

import copy
import hashlib
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError
from .io import read_json, stable_digest, write_json
from .sr_contract import SR_CONTRACT_ID, get_sr_contract, validate_sr_contract
from .sr_data_abi import DATA_SIZES, LEGACY_DATA_SIZES, NEW_DATA_SIZES
from .sr_gl_abi import GL_SCALAR_CLASSES
from .sr_import_contracts import IMPORT_CONTRACTS, PROTOTYPES, Prototype


SR_BOUNDARY_SCHEMA: Final = "armport_sr_boundary_ledger_v1"
SR_BOUNDARY_SCHEMA_VERSION: Final = 1
BOUNDARY_CLASSES: Final = frozenset(
    {"G2G", "DATA", "WEAK_ABSENT", "HLE_DIRECT", "HLE_MARSHAL",
     "HLE_NATIVE", "INLINE", "EXPORT", "CALLBACK"}
)
PARAMETER_CLASSES: Final = (
    "int32", "int64_pair", "f32_softfp", "f64_softfp", "gptr(",
    "handle(", "gfnptr(", "varargs(", "struct(",
)
_DATA_SYMBOLS = frozenset(DATA_SIZES)
_SUPPORT_PREFIXES = ("_Unwind_", "__aeabi_", "__gnu_", "__cxa_")
_SUPPORT_EXACT = frozenset({"__stack_chk_fail"})
# data_start comes from the start files of desktop Linux programs; Mono's
# garbage collector asks for it.
_WEAK_ABSENT = frozenset({"nv_android_init", "__cxa_type_match", "data_start"})
# Optional GCC EHABI callbacks are absent from Bionic's system C++ ABI.
# A guest C++ runtime (for example fmodex's statically linked runtime) may
# provide them. Prefer that real exporter; only an unresolved weak reference
# gets the Android loader's null binding. Strong references still require a
# provider, and arbitrary unknown weak imports remain undeclared.
_OPTIONAL_CXX_HOOKS = frozenset({"__cxa_begin_cleanup", "__cxa_call_unexpected"})
_WIDTH_TOKENS = re.compile(
    r"\b(?:unsigned\s+long|long|size_t|ssize_t|off_t|time_t|clock_t|"
    r"intptr_t|uintptr_t|ptrdiff_t)\b"
)


@dataclass(frozen=True, slots=True)
class BoundaryImage:
    name: str
    path: Path

    def __post_init__(self) -> None:
        if not self.name or not self.path.is_file():
            raise InputError("SR_BOUNDARY_IMAGE: invalid image specification")





def _dynamic_symbols(path: Path) -> tuple[set[str], set[str], set[str]]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM":
            raise InputError(f"SR_BOUNDARY_ELF: expected little-endian ELF32 ARM: {path}")
        dynamic = elf.get_section_by_name(".dynsym")
        if dynamic is None:
            raise InputError(f"SR_BOUNDARY_ELF: missing .dynsym: {path}")
        imports: set[str] = set()
        weak: set[str] = set()
        exports: set[str] = set()
        for symbol in dynamic.iter_symbols():
            name = symbol.name
            if not name:
                continue
            if symbol["st_shndx"] == "SHN_UNDEF":
                if name in NEW_DATA_SIZES and (
                    symbol["st_info"]["type"] not in {"STT_OBJECT", "STT_NOTYPE"}
                    or symbol["st_size"] not in (0, NEW_DATA_SIZES[name])
                ):
                    raise InputError("SR_BOUNDARY_DATA: incompatible LP32 object: " + name)
                imports.add(name)
                if symbol["st_info"]["bind"] == "STB_WEAK":
                    weak.add(name)
            elif symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"}:
                exports.add(name)
        return imports, weak, exports


def _referenced_symbols(elf: ELFFile) -> set[str]:
    """Names some relocation uses. The loader never looks up any other undefined symbol."""
    found: set[str] = set()
    for section in elf.iter_sections():
        if isinstance(section, RelocationSection):
            symbols = elf.get_section(section["sh_link"])
            indexes = {relocation["r_info_sym"] for relocation in section.iter_relocations()}
            found.update(symbols.get_symbol(index).name for index in indexes)
    return found


def undeclared_imports(elf: ELFFile) -> set[str]:
    """Functions a library uses that no import contract covers."""
    dynamic = elf.get_section_by_name(".dynsym")
    names = {symbol.name for symbol in dynamic.iter_symbols()
             if symbol.name and symbol["st_shndx"] == "SHN_UNDEF"
             and symbol.name not in PROTOTYPES
             and symbol.name not in _DATA_SYMBOLS | _SUPPORT_EXACT | _OPTIONAL_CXX_HOOKS | _WEAK_ABSENT
             and not symbol.name.startswith(_SUPPORT_PREFIXES)} if dynamic else set()
    return names & _referenced_symbols(elf)


def _parameter_class(symbol: str, index: int, c_type: str, name: str) -> str:
    if c_type == 'z_streamp':
        return 'struct(z_stream32)'
    if c_type == 'gzFile':
        return 'handle(gzFile)'
    if symbol in {'compress', 'uncompress'}:
        if index == 0: return 'gptr(inout,bytes_length_slot1)'
        if index == 1: return 'gptr(inout,ulong32)'
        if index == 2: return 'gptr(in,bytes_arg3)'
    if symbol == 'crc32' and index == 1:
        return 'gptr(in,bytes_arg2_optional)'
    if symbol == 'gzgets' and index == 1:
        return 'gptr(inout,bytes_arg2)'
    if symbol in ('_ZdlPv', '_ZdaPv') and index == 0:
        return 'gptr(opaque,guest_heap_object)'
    if symbol == 'sigprocmask' and index > 0:
        return 'gptr(in,sigset32)' if index == 1 else 'gptr(out,sigset32)'
    if symbol == 'sigsuspend':
        return 'gptr(in,sigset32)'
    if symbol == 'pthread_attr_getstack' and index > 0:
        return 'gptr(out,pointer32)' if index == 1 else 'gptr(out,size32)'
    if symbol == 'bsd_signal' and index == 1:
        return 'gfnptr(signal_handler32)'
    normalized = " ".join(c_type.replace("*", " * ").split())
    if symbol == '_fgetwln' and index == 1:
        return 'gptr(out,size32)'
    if symbol == '_fparseln':
        if index == 1: return 'gptr(out,size32_optional)'
        if index == 2: return 'gptr(inout,size32_optional)'
        if index == 3: return 'gptr(in,delimiter3_optional)'
    if symbol == 'pthread_exit' and index == 0:
        return 'gptr(opaque,thread_result32)'
    if symbol in {'gmtime', 'localtime', 'localtime_r'}:
        return 'gptr(in,time32)' if index == 0 else 'gptr(out,tm32)'
    if symbol == 'mktime':
        return 'gptr(inout,tm32)'
    if symbol == 'utimes' and index == 1:
        return 'gptr(in,timeval32_pair)'
    if symbol == '__system_property_get' and index == 1:
        return 'gptr(out,property_value92)'
    if symbol in {'sysinfo', 'uname'} and index == 0:
        return 'gptr(out,sysinfo32)' if symbol == 'sysinfo' else 'gptr(out,utsname32)'
    if symbol in {'recvfrom', 'sendto'}:
        if index == 1:
            return 'gptr(out,bytes_arg2)' if symbol == 'recvfrom' else 'gptr(in,bytes_arg2)'
        if index == 4:
            return 'gptr(out,sockaddr_bytes_arg5)' if symbol == 'recvfrom' else 'gptr(in,sockaddr_bytes_arg5)'
        if index == 5 and symbol == 'recvfrom':
            return 'gptr(inout,socklen32)'
    if symbol in {'gethostname', 'getdomainname'} and index == 0:
        return 'gptr(out,bytes_arg1)'
    if symbol in {'getifaddrs', 'freeifaddrs'}:
        return 'gptr(out,ifaddrs32)' if symbol == 'getifaddrs' else 'gptr(in,ifaddrs32)'
    if symbol == 'capget':
        return 'gptr(inout,cap_header8)' if index == 0 else 'gptr(out,cap_data24_optional)'
    if normalized == 'DIR *':
        return 'handle(DIR)'
    if normalized in GL_SCALAR_CLASSES:
        return GL_SCALAR_CLASSES[normalized]
    if "(*" in c_type or normalized.endswith("Func") or "callback" in normalized.lower():
        return f"gfnptr({normalized})"
    if normalized in {"float", "GLfloat"}:
        return "f32_softfp"
    if normalized == "double":
        return "f64_softfp"
    if "long long" in normalized or normalized in {"int64_t", "uint64_t", "intmax_t", "uintmax_t"}:
        return "int64_pair"
    opaque = (
        "AConfiguration", "AAssetManager", "AInputQueue", "AInputEvent", "ALooper",
        "ANativeActivity", "ANativeWindow", "AStorageManager", "EGLDisplay", "EGLConfig",
        "EGLSurface", "EGLContext", "EGLNativeDisplayType", "EGLNativeWindowType", "FILE",
    )
    if any(token in normalized for token in opaque):
        return f"handle({normalized.replace('const ', '').replace(' *', '')})"
    struct_families = {
        "struct stat": "stat32", "struct tm": "tm32", "struct addrinfo": "addrinfo32",
        "struct hostent": "hostent32", "struct sockaddr": "sockaddr32",
        "struct msghdr": "msghdr32", "struct timeval": "timeval32",
        "struct timespec": "timespec32", "struct timezone": "timezone32",
        "struct pollfd": "pollfd32", "struct iovec": "iovec32",
        "struct sigaction": "sigaction32", "struct passwd": "passwd32",
        "struct utimbuf": "utimbuf32", "fd_set": "fd_set32",
        "pthread_": "pthread32", "sem_t": "sem32", "mbstate_t": "mbstate32",
        "va_list": "va_list32", "jmp_buf": "sigjmp_buf32",
    }
    for token, family in struct_families.items():
        if token in normalized:
            return f"struct({family})"
    if "*" in normalized:
        direction = "in" if "const" in normalized else "inout"
        size_rule = "nul_terminated" if "char" in normalized and normalized.count("*") == 1 else "prototype_object"
        if symbol in {"malloc", "calloc", "realloc", "free"}:
            size_rule = "guest_heap_object"
        return f"gptr({direction},{size_rule})"
    return "int32"


def _return_class(c_type: str) -> str:
    if c_type == 'gzFile':
        return 'handle(gzFile)'
    if c_type == 'sighandler_t':
        return 'gfnptr(signal_handler32)'
    normalized = " ".join(c_type.replace("*", " * ").split())
    if normalized == 'DIR *':
        return 'handle(DIR)'
    if normalized in GL_SCALAR_CLASSES:
        return GL_SCALAR_CLASSES[normalized]
    if normalized == "void":
        return "void"
    if normalized in {"float", "GLfloat"}:
        return "f32_softfp"
    if normalized == "double":
        return "f64_softfp"
    if "long long" in normalized or normalized in {"int64_t", "uint64_t", "intmax_t", "uintmax_t"}:
        return "int64_pair"
    if any(token in normalized for token in (
        "AConfiguration", "ALooper", "AStorageManager", "EGLDisplay", "EGLConfig",
        "EGLSurface", "EGLContext", "FILE", "hostent", "passwd",
    )):
        return f"handle({normalized.replace('const ', '').replace(' *', '')})"
    if "*" in normalized:
        return "gptr(out,returned_object)"
    return "int32"


def _boundary_class(symbol: str, prototype: Prototype) -> str:
    row = IMPORT_CONTRACTS.get(symbol)
    if row is not None and row.boundary_override is not None:
        return row.boundary_override
    if prototype.variadic:
        return "HLE_NATIVE"
    classes = [_parameter_class(symbol, index, kind, name)
               for index, (kind, name) in enumerate(prototype.parameters)]
    if any(item.startswith(("handle(", "struct(", "gfnptr(")) for item in classes):
        return "HLE_MARSHAL"
    return "HLE_DIRECT"


def _import_entry(symbol: str, importers: Sequence[str], boundary_class: str,
                  prototype: Prototype | None, *, target_image: str | None = None,
                  deferred_trap: str | None = None) -> dict[str, Any]:
    if prototype is None:
        declaration = f"guest ABI declaration for {symbol}"
        parameters: list[dict[str, str]] = []
        return_class = "guest_abi"
        header = None
        width_sensitive = False
        width_rule = None
        proof = "guest_only"
    else:
        declaration = prototype.declaration(symbol)
        parameters = [
            {"name": name, "class": _parameter_class(symbol, index, kind, name)}
            for index, (kind, name) in enumerate(prototype.parameters)
        ]
        if prototype.variadic:
            format_index = next((index for index, (_, name) in enumerate(prototype.parameters)
                                 if "format" in name or index == len(prototype.parameters) - 1), 0)
            parameters.append({"name": "varargs", "class": f"varargs(c_format_arg_{format_index})"})
        return_class = _return_class(prototype.return_type)
        header = prototype.header
        width_sensitive = bool(_WIDTH_TOKENS.search(declaration))
        width_rule = (
            "interpret guest values with Android armeabi-v7a LP32 widths; range-check and "
            "convert explicitly at the AArch64 host boundary"
            if width_sensitive else None
        )
        proof = prototype.proof
    contract = IMPORT_CONTRACTS.get(symbol)
    return {
        "key": f"import:{symbol}",
        "kind": "import",
        "symbol": symbol,
        "images": sorted(importers),
        "prototype": declaration,
        "prototype_header": header,
        "prototype_proof": proof,
        "parameters": parameters,
        "return_class": return_class,
        "boundary_class": boundary_class,
        "target_image": target_image,
        "width_sensitive": width_sensitive,
        "width_rule": width_rule,
        "errno": contract.errno if contract else "preserve",
        "thread_affinity": (
            "calling_GL_context_thread" if symbol.startswith(("gl", "egl")) else
            "calling_looper_thread" if symbol.startswith(("ALooper", "AInput")) else
            "any_guest_thread"
        ),
        "deferred_trap": deferred_trap,
    }


def _reverse_entries() -> list[dict[str, Any]]:
    def entry(kind: str, symbol: str, prototype: str, parameters: Sequence[str],
              result: str = "void", affinity: str = "host_callback_thread") -> dict[str, Any]:
        return {
            "key": f"{kind}:{symbol}", "kind": kind, "symbol": symbol,
            "images": [], "prototype": prototype, "prototype_header": None,
            "prototype_proof": "generated_reverse_thunk", "parameters": [
                {"name": f"p{index}", "class": item} for index, item in enumerate(parameters)
            ], "return_class": result, "boundary_class": kind.upper(),
            "target_image": None, "width_sensitive": "size_t" in prototype,
            "width_rule": (
                "marshal size_t from the LP64 host to a checked 32-bit guest value"
                if "size_t" in prototype else None
            ), "errno": "preserve", "thread_affinity": affinity,
            "deferred_trap": None,
        }
    records = [
        entry("export", "ANativeActivity_onCreate",
              "void ANativeActivity_onCreate(ANativeActivity *, void *, size_t)",
              ("handle(ANativeActivity)", "gptr(in,saved_state_size)", "int32"),
              affinity="Android_activity_thread"),
        entry("export", "Java_org_fmod_FMODAudioDevice_fmodGetInfo",
              "jint Java_org_fmod_FMODAudioDevice_fmodGetInfo(JNIEnv *, jobject, jint)",
              ("handle(JNIEnv)", "handle(jobject)", "int32"), "int32", "JNI_calling_thread"),
        entry("export", "Java_org_fmod_FMODAudioDevice_fmodProcess",
              "jint Java_org_fmod_FMODAudioDevice_fmodProcess(JNIEnv *, jobject, jobject)",
              ("handle(JNIEnv)", "handle(jobject)", "handle(jobject)"), "int32", "JNI_calling_thread"),
        entry("callback", "ALooper_callbackFunc", "int callback(int, int, void *)",
              ("int32", "int32", "gptr(inout,callback_data)"), "int32", "looper_thread"),
        entry("callback", "AStorageManager_obbCallbackFunc", "void callback(const char *, int, void *)",
              ("gptr(in,nul_terminated)", "int32", "gptr(inout,callback_data)")),
        entry("callback", "pthread_start", "void *callback(void *)",
              ("gptr(inout,callback_data)",), "gptr(out,thread_result)"),
        entry("callback", "pthread_key_destructor", "void callback(void *)",
              ("gptr(inout,thread_specific_value)",)),
        entry("callback", "qsort_comparator", "int callback(const void *, const void *)",
              ("gptr(in,array_element)", "gptr(in,array_element)"), "int32"),
        entry("callback", "signal_handler", "void callback(int)", ("int32",)),
        entry("callback", "pthread_once_init", "void callback(void)", ()),
        entry("callback", "FMOD_CHANNEL_CALLBACK", "int callback(void *, int, void *, void *)",
              ("gptr(inout,fmod_channel)", "int32", "gptr(inout,fmod_arg1)",
               "gptr(inout,fmod_arg2)"), "int32"),
    ]
    activity = (
        "onStart onResume onSaveInstanceState onPause onStop onDestroy onWindowFocusChanged "
        "onNativeWindowCreated onNativeWindowResized onNativeWindowRedrawNeeded "
        "onNativeWindowDestroyed onInputQueueCreated onInputQueueDestroyed "
        "onContentRectChanged onConfigurationChanged onLowMemory"
    ).split()
    for name in activity:
        records.append(entry("callback", f"ANativeActivityCallbacks.{name}",
                             f"void {name}(ANativeActivity *, ...)",
                             ("handle(ANativeActivity)", "varargs(activity_callback_contract)"),
                             affinity="Android_activity_thread"))
    return records


def _classify_boundary_imports(images: Sequence[BoundaryImage]):
    """Shared survey/construction policy; surveys retain undeclared imports."""
    if not images:
        raise InputError("SR_BOUNDARY_LEDGER: at least one image is required")
    if len({item.name for item in images}) != len(images):
        raise InputError("SR_BOUNDARY_LEDGER: duplicate image name")
    inventories = {item.name: _dynamic_symbols(item.path) for item in images}
    exporters: dict[str, list[str]] = defaultdict(list)
    for image, (_, _, exports) in inventories.items():
        for symbol in exports:
            exporters[symbol].append(image)
    importers: dict[str, list[str]] = defaultdict(list)
    weak: set[str] = set()
    for image, (imports, weak_imports, _) in inventories.items():
        for symbol in imports:
            importers[symbol].append(image)
        weak.update(weak_imports)
    entries: list[dict[str, Any]] = []
    missing_prototypes: list[str] = []
    paths = {item.name: item.path for item in images}

    @cache
    def referenced(image: str) -> set[str]:
        with paths[image].open("rb") as handle:
            return _referenced_symbols(ELFFile(handle))

    for symbol in sorted(importers):
        other_exporters = sorted(set(exporters.get(symbol, ())) - set(importers[symbol]))
        # These weak imports are absent in the original Android runtime
        # contract.  A definition in a later-loaded product DSO must not turn
        # them into an eager G2G binding: that DSO is not in the importer's
        # lookup scope when its relocations are applied.  C2 independently
        # verifies that the device loader also leaves each one unresolved.
        if symbol in _WEAK_ABSENT and symbol in weak:
            entries.append(_import_entry(symbol, importers[symbol], "WEAK_ABSENT", None))
        elif len(other_exporters) == 1:
            entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                         target_image=other_exporters[0]))
        elif symbol in _OPTIONAL_CXX_HOOKS and symbol in weak and not other_exporters:
            # Every importer must be weak. A weak use in one image must never
            # erase a different image's required, strong import.
            if all(symbol in inventories[image][1] for image in importers[symbol]):
                entries.append(_import_entry(symbol, importers[symbol], "WEAK_ABSENT", None))
            else:
                entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                             target_image="sr_guest_support"))
        elif symbol in _DATA_SYMBOLS:
            entries.append(_import_entry(symbol, importers[symbol], "DATA", None))
        elif symbol.startswith(_SUPPORT_PREFIXES) or symbol in _SUPPORT_EXACT:
            entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                         target_image="sr_guest_support"))
        else:
            prototype = PROTOTYPES.get(symbol)
            if prototype is None:
                if symbol in weak or any(symbol in referenced(image) for image in importers[symbol]):
                    missing_prototypes.append(symbol)
                continue
            entries.append(_import_entry(symbol, importers[symbol],
                                         _boundary_class(symbol, prototype), prototype))
    return inventories, entries, missing_prototypes, importers


def survey_boundary_imports(images: Sequence[BoundaryImage]) -> dict[str, Any]:
    """Account for every import without constructing or qualifying a link kit.

    An unknown symbol is survey data. It is never supplied to the linker as a
    guessed callable or silently converted to a success or trap declaration.
    """
    inventories, entries, missing, importers = _classify_boundary_imports(images)
    records = [dict(symbol=row['symbol'], images=row['images'],
                    category=row['boundary_class'], status='DECLARED') for row in entries]
    records.extend(dict(symbol=name, images=sorted(importers[name]),
                        category='UNDECLARED', status='PROTOTYPE_REQUIRED') for name in missing)
    records.sort(key=lambda row: row['symbol'])
    counts = Counter(row['category'] for row in records)
    return dict(schema='armport_sr_boundary_survey_v1', decision='ACCOUNTED',
                total_imports=len(records), accounted_imports=len(records),
                undeclared_imports=len(missing), category_counts=dict(sorted(counts.items())),
                per_image={name: len(imports) for name, (imports, _, _) in sorted(inventories.items())},
                records=records, qualification='NOT_RUN')


def build_boundary_ledger(images: Sequence[BoundaryImage], *, guest_api: int = 15,
                          host_api: int = 24) -> dict[str, Any]:
    """Classify every dynamic import and add the product reverse boundaries."""

    if guest_api <= 0 or host_api < 21:
        raise InputError("SR_BOUNDARY_LEDGER: Android API levels are invalid")
    inventories, entries, missing_prototypes, _ = _classify_boundary_imports(images)
    if missing_prototypes:
        sample = ", ".join(missing_prototypes[:8])
        raise InputError(
            f"SR_BOUNDARY_PROTOTYPE_MISSING: {len(missing_prototypes)} symbols; {sample}"
        )
    entries.extend(_reverse_entries())
    entries.sort(key=lambda item: item["key"])
    source_records = [
        {"name": item.name, "imports": len(inventories[item.name][0]),
         "dynamic_exports": len(inventories[item.name][2]),
         "source_sha256": _file_sha256(item.path)}
        for item in sorted(images, key=lambda value: value.name)
    ]
    body: dict[str, Any] = {
        "schema": SR_BOUNDARY_SCHEMA,
        "schema_version": SR_BOUNDARY_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "android_api": {"guest": guest_api, "host": host_api, "ndk": "r23"},
        "sources": source_records,
        "entries": entries,
        # SR-C2 consumes this compatibility projection.  Detailed thunk
        # semantics remain authoritative in entries; this section only binds
        # prelink classes and stable guest boundary addresses.
        "bindings": _image_bindings(entries),
    }
    body["summary"] = _summary(body)
    body["boundary_ledger_id"] = stable_digest(body)
    validate_boundary_ledger(body, expected_images=images)
    return body


def _summary(ledger: Mapping[str, Any]) -> dict[str, Any]:
    entries = ledger.get("entries", ())
    classes = Counter(item["boundary_class"] for item in entries)
    kinds = Counter(item["kind"] for item in entries)
    proof = Counter(item["prototype_proof"] for item in entries)
    return {
        "entries": len(entries), "kind_counts": dict(sorted(kinds.items())),
        "class_counts": dict(sorted(classes.items())),
        "prototype_proof_counts": dict(sorted(proof.items())),
        "width_sensitive": sum(bool(item["width_sensitive"]) for item in entries),
        "struct_or_handle": sum(
            any(param["class"].startswith(("struct(", "handle("))
                for param in item["parameters"]) for item in entries
        ),
        "import_unimplemented": classes.get("IMPORT_UNIMPLEMENTED", 0),
    }


def _image_bindings(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    imports = [item for item in entries if item["kind"] == "import"]
    callable_symbols = sorted(
        item["symbol"] for item in imports
        if item["boundary_class"] not in {"G2G", "DATA", "WEAK_ABSENT"}
    )
    address = 0x0001_0000
    addresses = {symbol: address + index * 8 for index, symbol in enumerate(callable_symbols)}
    address += len(callable_symbols) * 8
    address = (address + 15) & ~15
    # Keep all historical reservations, even for unimported legacy objects.
    # New objects are appended only when imported; old ledger bytes stay exact.
    data_sizes = dict(LEGACY_DATA_SIZES)
    data_sizes.update({name: size for name, size in NEW_DATA_SIZES.items()
                       if any(e['symbol'] == name and e['boundary_class'] == 'DATA' for e in imports)})
    for symbol in [*sorted(LEGACY_DATA_SIZES), *sorted(set(data_sizes)-set(LEGACY_DATA_SIZES))]:
        addresses[symbol] = address
        address += data_sizes[symbol]
        address = (address + 15) & ~15
    bindings = []
    for item in sorted(imports, key=lambda value: value["symbol"]):
        boundary_class = item["boundary_class"]
        if boundary_class == "G2G":
            record = {
                "symbol": item["symbol"], "class": "G2G", "guest_address": 0,
                "target_image": item["target_image"], "target_symbol": item["symbol"],
            }
        elif boundary_class == "DATA":
            record = {
                "symbol": item["symbol"], "class": "DATA",
                "guest_address": addresses[item["symbol"]],
                "size": data_sizes[item["symbol"]], "contents": "",
            }
        elif boundary_class == "WEAK_ABSENT":
            record = {"symbol": item["symbol"], "class": "WEAK_ABSENT", "guest_address": 0}
        else:
            record = {
                "symbol": item["symbol"], "class": "IMPORT",
                "guest_address": addresses[item["symbol"]], "size": 8,
            }
        bindings.append(record)
    return bindings


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def _legacy_boundary_contract_id() -> str | None:
    """Accept the archived declarative ledger only while its ABI still matches."""
    previous = validate_sr_contract(get_sr_contract(version=1), version=1)
    identity = previous.pop("sr_contract_id")
    previous.pop("output_layout")
    previous["window"].pop("guest_images")
    current = get_sr_contract()
    for document in (previous, current):
        document.pop("schema")
        document.pop("contract_version")
    current.pop("sr_contract_id")
    return identity if current == previous else None


def validate_boundary_ledger(ledger: Mapping[str, Any], *,
                             expected_images: Sequence[BoundaryImage] | None = None) -> None:
    if ledger.get("schema") != SR_BOUNDARY_SCHEMA or ledger.get("schema_version") != 1:
        raise InputError("SR_BOUNDARY_LEDGER: invalid schema")
    contract_id = ledger.get("sr_contract_id")
    if (not isinstance(contract_id, str)
            or (contract_id != SR_CONTRACT_ID and contract_id != _legacy_boundary_contract_id())):
        raise InputError("SR_BOUNDARY_LEDGER: SR contract identity differs")
    entries = ledger.get("entries")
    if not isinstance(entries, list) or not entries:
        raise InputError("SR_BOUNDARY_LEDGER: entries must be a non-empty list")
    keys: set[str] = set()
    for item in entries:
        if not isinstance(item, Mapping) or not isinstance(item.get("key"), str):
            raise InputError("SR_BOUNDARY_LEDGER: malformed entry")
        if item["key"] in keys:
            raise InputError(f"SR_BOUNDARY_LEDGER: duplicate entry {item['key']}")
        keys.add(item["key"])
        if item.get("boundary_class") not in BOUNDARY_CLASSES:
            raise InputError(f"SR_BOUNDARY_LEDGER: invalid class for {item['key']}")
        if item.get("width_sensitive") and not item.get("width_rule"):
            raise InputError(f"SR_BOUNDARY_LEDGER: missing width rule for {item['key']}")
        parameters = item.get("parameters")
        if not isinstance(parameters, list):
            raise InputError(f"SR_BOUNDARY_LEDGER: parameters missing for {item['key']}")
        for parameter in parameters:
            value = parameter.get("class") if isinstance(parameter, Mapping) else None
            if not isinstance(value, str) or not value.startswith(PARAMETER_CLASSES):
                raise InputError(f"SR_BOUNDARY_LEDGER: invalid parameter class for {item['key']}")
        if item.get('symbol') in NEW_DATA_SIZES and item.get('kind') == 'import':
            if (item.get('boundary_class') not in {'DATA', 'G2G'} or parameters
                    or item.get('prototype_proof') != 'guest_only'
                    or item.get('return_class') != 'guest_abi'):
                raise InputError('SR_BOUNDARY_DATA: data declaration differs')
        if item.get("boundary_class") == "WEAK_ABSENT" and item.get("deferred_trap"):
            raise InputError("SR_BOUNDARY_LEDGER: weak-absent entry may not trap")
    identity = ledger.get("boundary_ledger_id")
    body = {key: copy.deepcopy(value) for key, value in ledger.items()
            if key != "boundary_ledger_id"}
    if identity != stable_digest(body):
        raise InputError("SR_BOUNDARY_LEDGER: artifact identity differs")
    if ledger.get("summary") != _summary(ledger):
        raise InputError("SR_BOUNDARY_LEDGER: summary differs")
    bindings = ledger.get("bindings")
    if not isinstance(bindings, list):
        raise InputError("SR_BOUNDARY_LEDGER: image binding projection is missing")
    import_symbols = {item["symbol"] for item in entries if item["kind"] == "import"}
    if {item.get("symbol") for item in bindings if isinstance(item, Mapping)} != import_symbols:
        raise InputError("SR_BOUNDARY_LEDGER: image binding coverage differs")
    if any(e.get('symbol') in NEW_DATA_SIZES and e.get('boundary_class') == 'DATA' for e in entries):
        expected_data = {b['symbol']: b for b in _image_bindings(entries) if b['class'] == 'DATA'}
        for binding in bindings:
            if (binding.get('symbol') in NEW_DATA_SIZES and binding.get('symbol') in expected_data
                    and binding != expected_data.get(binding['symbol'])):
                raise InputError('SR_BOUNDARY_DATA: LP32 binding differs')
    if expected_images is not None:
        expected = {}
        for image in expected_images:
            imports, _, _ = _dynamic_symbols(image.path)
            listed = {item['symbol'] for item in entries if item['kind'] == 'import'}
            skipped = {name for name in imports - listed if name not in PROTOTYPES}
            if skipped:
                with image.path.open('rb') as handle:
                    imports -= skipped - _referenced_symbols(ELFFile(handle))
            expected[image.name] = imports
        observed = {name: set() for name in expected}
        for item in entries:
            if item["kind"] == "import":
                for image in item["images"]:
                    if image in observed:
                        observed[image].add(item["symbol"])
        for image in sorted(expected):
            if expected[image] != observed[image]:
                raise InputError(f"SR_BOUNDARY_LEDGER: import coverage differs for {image}")


def load_boundary_ledger(path: Path) -> dict[str, Any]:
    ledger = read_json(path)
    validate_boundary_ledger(ledger)
    return ledger


def generate_prototype_proof(ledger: Mapping[str, Any]) -> str:
    """Generate the warning-clean C TU compiled for both Android ABI views."""

    validate_boundary_ledger(ledger)
    proof_entries = [item for item in ledger["entries"]
                     if item["kind"] == "import" and item["prototype_proof"] == "assignment"]
    guest_entries = [item for item in ledger["entries"]
                     if item["kind"] == "import" and item["prototype_proof"] == "guest_assignment"]
    headers = sorted({str(item["prototype_header"]) for item in proof_entries})
    extension_headers = "GLES2/gl2ext.h" in headers
    if extension_headers and "GLES2/gl2.h" not in headers:
        headers = sorted([*headers, "GLES2/gl2.h"])
    lines = [
        "/* Generated by armport SR-D1.  Compile as C11 with -Wall -Wextra -Werror. */",
        "#include <stdarg.h>", "#include <stddef.h>", "#include <stdint.h>",
        *(["#define GL_GLEXT_PROTOTYPES 1"] if extension_headers else []),
        *(f"#include <{header}>" for header in headers), "",
    ]
    for index, item in enumerate(proof_entries):
        prototype = PROTOTYPES[item["symbol"]]
        arguments = [kind for kind, _ in prototype.parameters]
        if prototype.variadic:
            arguments.append("...")
        signature = ", ".join(arguments) or "void"
        lines.append(f"typedef {prototype.return_type} (*sr_boundary_type_{index})({signature});")
        lines.append(
            f"static sr_boundary_type_{index} const sr_boundary_proof_{index} "
            f"__attribute__((used)) = &{item['symbol']};"
        )
    lines.extend(("", f"enum {{ sr_boundary_proof_count = {len(proof_entries)} }};", ""))
    if guest_entries:
        # ARM-only compatibility exports have a real source declaration but
        # no host libc equivalent. Prove that declaration in the guest header
        # view; host execution is checked against the independent source body.
        lines += ['#if defined(__arm__)',
                  *(f'#include <{header}>' for header in sorted({str(e['prototype_header']) for e in guest_entries}))]
        for index, item in enumerate(guest_entries):
            prototype = PROTOTYPES[item['symbol']]
            signature = ', '.join(kind for kind, _ in prototype.parameters) or 'void'
            lines += [f'typedef {prototype.return_type} (*sr_boundary_guest_type_{index})({signature});',
                      f'static sr_boundary_guest_type_{index} const sr_boundary_guest_proof_{index} '
                      f'__attribute__((used)) = &{item["symbol"]};']
        lines += [f'enum {{ sr_boundary_guest_proof_count = {len(guest_entries)} }};', '#endif', '']
    return "\n".join(lines)


def compile_prototype_proof(source: Path, *, guest_compiler: Path,
                            host_compiler: Path, guest_target: str | None = None,
                            host_target: str | None = None,
                            sysroot: Path | None = None) -> dict[str, Any]:
    """Compile the generated TU with the pinned NDK target wrappers.

    The wrapper names carry their Android API levels (for example,
    ``armv7a-linux-androideabi15-clang``).  We compile rather than merely
    preprocess so incompatible function-pointer assignments are diagnostics.
    """

    if not source.is_file():
        raise InputError("SR_BOUNDARY_PROOF: generated source is missing")
    compilers = {
        "guest_armv7a": (guest_compiler, guest_target),
        "host_aarch64": (host_compiler, host_target),
    }
    for label, (compiler, _) in compilers.items():
        if not compiler.is_file() or not os.access(compiler, os.X_OK):
            raise InputError(f"SR_BOUNDARY_PROOF: {label} compiler is unavailable")
    if sysroot is not None and not sysroot.is_dir():
        raise InputError("SR_BOUNDARY_PROOF: NDK sysroot is unavailable")
    commands: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="armport-sr-boundary-") as temporary:
        root = Path(temporary)
        for label, (compiler, target) in compilers.items():
            output = root / f"{label}.o"
            command = [str(compiler)]
            if target is not None:
                command.append(f"--target={target}")
            if sysroot is not None:
                command.append(f"--sysroot={sysroot}")
            command.extend([
                "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-fno-lax-vector-conversions", "-c", str(source.resolve()),
                "-o", str(output),
            ])
            completed = subprocess.run(command, check=False, capture_output=True, text=True)
            commands.append({
                "target": label,
                "compiler": compiler.name,
                "returncode": completed.returncode,
                "diagnostic": (completed.stderr or completed.stdout).strip()[:2000],
            })
            if completed.returncode != 0:
                raise InputError(
                    f"SR_BOUNDARY_PROOF: {label} compile failed: "
                    f"{commands[-1]['diagnostic']}"
                )
            if not output.is_file() or output.stat().st_size == 0:
                raise InputError(f"SR_BOUNDARY_PROOF: {label} compiler produced no object")
    return {"decision": "PASS", "targets": commands}


def write_boundary_artifacts(images: Sequence[BoundaryImage], ledger_path: Path,
                             proof_path: Path, *, guest_api: int = 15,
                             host_api: int = 24) -> dict[str, Any]:
    ledger = build_boundary_ledger(images, guest_api=guest_api, host_api=host_api)
    write_json(ledger_path, ledger)
    proof_path.parent.mkdir(parents=True, exist_ok=True)
    proof_path.write_text(generate_prototype_proof(ledger), encoding="utf-8")
    return ledger
