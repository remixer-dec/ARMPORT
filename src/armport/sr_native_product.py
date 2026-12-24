"""Compose existing native boundary modules around immutable translated code.

The old D2 input must match the accepted product byte-for-byte. New D3/D4/D5
sources are generated from that validated plan, not substituted into a trace
overlay whose original-boundary check they cannot satisfy. One fresh product
artifact identity protects the complete composition; old caches stay intact.
"""
from __future__ import annotations

import copy
import gzip
import json
import re
import shutil
import subprocess
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Any
from elftools.elf.elffile import ELFFile

from .apk_libraries import armv7_library
from .errors import InputError, ToolchainError
from .locks import acquire_lock
from .io import read_json, write_json
from .cil_imports import game_imports, system_functions
from .sr_boundary import load_boundary_ledger
from .sr_exports import generate_export_kit, generate_jni_surface_kit
from .sr_import_contracts import PROTOTYPES
from .sr_host_lookups import (MANAGED_ERRORS, ManagedImports, game_lookups, imported_by,
                              render_game_text, render_lookup_sources, render_touch_drag, STRING_MAKERS)
from .sr_guest_objects import guest_definitions, resolve_guest_objects, unsupported_syscalls
from .sr_marshal import generate_marshal_kit
from .io import tree_identity
from .sr_module import (SR_DISPATCH_TRAMPOLINE, SR_ISA_ARM, SR_ISA_THUMB,
                        _partial_link, _require_tool, _validate_emit_dir, load_product_module_inputs)
from .sr_product import (profile_from_manifest, render_android_product_config,
                         render_product_version_script, safe_library_name, with_device_settings)
from .sr_thunkgen import load_thunk_plan, validate_thunk_plan
from .unity_engine import ENGINE_ASSEMBLY, frame_limit_slot, text_functions, touch_drag


NATIVE_SOURCES = (
    "sr_hle/sr_opensl.c", "sr_hle/sr_opensl.S",
    "sr_hle/sr_hle_core.c", "sr_hle/sr_hle_format.c", "sr_hle/sr_hle_syscall.c",
    "sr_hle/sr_hle_thread.c", "sr_hle/sr_hle_width.c", "sr_hle/sr_unity_drag.c", "sr_hle/sr_unity_text.c", "sr_hle/sr_unity_words.c",
    "sr_marshal/sr_marshal_activity.c", "sr_marshal/sr_marshal_bridge.c",
    "sr_marshal/sr_marshal_handle.c", "sr_marshal/sr_marshal_jni.c",
    "sr_marshal/sr_marshal_wide.c", "sr_marshal/sr_marshal_file.c", "sr_marshal/sr_marshal_gl.c",
    "sr_marshal/sr_gl_depth_offset.c",
    "sr_export/sr_export_bridge.c",
)
NATIVE_HEADERS = ("sr_hle/sr_hle.h", "sr_hle/sr_hle_internal.h", "sr_hle/sr_guest_abi32.h", "sr_hle/sr_unity_words.h",
                  "sr_hle/sr_opensl.h", "sr_hle/sr_opensl_abi.h",
                  "sr_marshal/sr_marshal.h", "sr_marshal/sr_marshal_sysconf.inc",
                  "sr_marshal/sr_marshal_varargs.h", "sr_marshal/sr_marshal_printf.inc",
                  "sr_marshal/sr_marshal_scanf.inc", "sr_marshal/sr_marshal_zlib.inc",
                  "sr_export/sr_export.h")
RUNTIME_SOURCES = (
    "sr_log.c", "sr_live.c", "sr_window.c", "sr_heap.c", "sr_thread.c", "sr_dispatch.c",
    "sr_ehabi.c", "sr_trap.c", "sr_init.c", "sr_runtime_layout.c", "sr_variants.c", "sr_entry.S",
    "sr_stubs.S", "sr_library_ctor.c", "sr_lookup_forwarders.S", "sr_runtime.h",
    "sr_runtime_internal.h", "sr_fp_status.h", "sr_fp_status_asm.h", "sr_tls29.h", "sr_pc_map.h",
    "sr_variants.h", "sr_vfp_layout.h",
)


def native_source_inventory(root: Path) -> dict[str, Path]:
    paths = {'runtime/'+Path(name).name: root/'native'/name for name in NATIVE_SOURCES}
    paths.update({'include/'+Path(name).name: root/'native'/name for name in NATIVE_HEADERS})
    paths.update({'runtime/'+name: root/'native/sr_runtime'/name for name in RUNTIME_SOURCES})
    paths.update({'include/'+name: root/'native/sr_runtime'/name
                  for name in ('sr_runtime.h', 'sr_runtime_internal.h', 'sr_fp_status.h',
                               'sr_fp_status_asm.h', 'sr_pc_map.h', 'sr_tls29.h', 'sr_vfp_layout.h')})
    paths['frontend/org/armport/runtime/SrEgl.java'] = root/'native/sr_marshal/frontend/org/armport/runtime/SrEgl.java'
    paths['frontend/sr_gl_frontend_jni.c'] = root/'native/sr_marshal/frontend/sr_gl_frontend_jni.c'
    return paths


def _jni_tables(source: str, records: list[dict[str, Any]]) -> tuple[str, int]:
    """Extend declared sorted dispatch/ranges, without changing existing rows."""
    if not records:
        return source, 0
    prefix = "sr_library_tables"
    begin, end = f"{prefix}_dispatch:\n", f".p2align 3\n{prefix}_functions:\n"
    if source.count(begin) != 1 or source.count(end) != 1:
        raise InputError("SR_NATIVE_TABLES: unknown dispatch shape")
    before, body = source.split(begin)
    dispatch, after = body.split(end)
    pattern = r"\.word 0x([0-9a-f]{8})\n\.hword ([0-9]+), ([0-9]+)\n\.word ([^\n]+)\n"
    rows = list(re.finditer(pattern, dispatch))
    if "".join(row[0] for row in rows) != dispatch:
        raise InputError("SR_NATIVE_TABLES: malformed dispatch row")
    indexed = {int(row[1], 16): row[0] for row in rows}
    if len(indexed) != len(rows) or list(indexed) != sorted(indexed):
        raise InputError("SR_NATIVE_TABLES: duplicate/unsorted dispatch")
    for record in records:
        guest, symbol = record["guest_address"], record["thunk_symbol"]
        if (type(guest) is not int or not 0 <= guest <= 0xfffffff7 or guest % 8 or
                not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol) or guest in indexed):
            raise InputError("SR_NATIVE_TABLES: invalid/colliding JNI slot")
        indexed[guest] = (f".word 0x{guest:08x}\n.hword {SR_ISA_ARM | SR_ISA_THUMB}, {SR_DISPATCH_TRAMPOLINE}\n"
                          f".word {symbol} - {prefix}_anchor\n")
    source = before + begin + "".join(indexed[k] for k in sorted(indexed)) + end + after
    range_begin, range_end = f"{prefix}_ranges:\n", f"{prefix}_images:\n"
    if source.count(range_begin) != 1 or source.count(range_end) != 1:
        raise InputError("SR_NATIVE_TABLES: unknown range shape")
    before, body = source.split(range_begin)
    ranges, after = body.split(range_end)
    pattern = r"\.word 0x([0-9a-f]{8}), 0x([0-9a-f]{8})\n"
    old = list(re.finditer(pattern, ranges))
    if "".join(row[0] for row in old) != ranges:
        raise InputError("SR_NATIVE_TABLES: malformed range row")
    values = [(int(row[1], 16), int(row[2], 16)) for row in old]
    values += [(r["guest_address"], r["guest_address"] + 8) for r in records]
    values.sort()
    if any(low >= high or (i and low < values[i - 1][1])
           for i, (low, high) in enumerate(values)):
        raise InputError("SR_NATIVE_TABLES: overlapping JNI ownership")
    source = before + range_begin + "".join(
        f".word 0x{low:08x}, 0x{high:08x}\n" for low, high in values) + range_end + after
    for label, count in (("dispatch", len(rows)), ("ranges", len(old))):
        original = f".word {count}, 0\n.xword {prefix}_{label}\n"
        if source.count(original) != 1:
            raise InputError("SR_NATIVE_TABLES: count binding differs")
        source = source.replace(original,
            f".word {count + len(records)}, 0\n.xword {prefix}_{label}\n", 1)
    return source, len(records)


def _diagnostic_map(source: str, translated: Path, emit_dirs: list[Path], work: Path) -> tuple[str, int]:
    """Attach exact instruction maps only to the opt-in diagnostic boundary.

    Re-link supplied emission objects and require the accepted object bytes.
    Placement comes from the actual object symbol table, not fixture ordering.
    C7's compact production tables and accepted artifacts are never modified.
    """
    objects = [p for directory in emit_dirs for p in _validate_emit_dir(directory)]
    with translated.open("rb") as handle:
        elf = ELFFile(handle)
        table = elf.get_section_by_name(".symtab")
        if table is None:
            raise InputError("SR_NATIVE_CONTEXT: accepted code has no symbol table")
        symbols = {s.name: (int(s["st_value"]), int(s["st_size"])) for s in table.iter_symbols()
                   if s.name.startswith("sr_f_") and s["st_info"]["type"] == "STT_FUNC" and
                   isinstance(s["st_shndx"], int) and elf.get_section(s["st_shndx"]).name == ".text"}
    if any(p.stem not in symbols for p in objects):
        raise InputError("SR_NATIVE_CONTEXT: emission owner missing from accepted code")
    # Legacy accepted kits can predate the current profile image ordering.
    # Recover their real object order from placement, then still require every
    # re-linked byte. No library-name exception or relaxed identity comparison.
    objects.sort(key=lambda p: symbols[p.stem][0])
    _partial_link(_require_tool("aarch64-linux-gnu-ld", "ld"), objects, work)
    if work.read_bytes() != translated.read_bytes():
        raise InputError("SR_NATIVE_CONTEXT: emission objects differ from accepted code")
    rows = []
    for directory in emit_dirs:
        with gzip.open(directory / "sr-map.jsonl.gz", "rt") as stream:
            for line in stream:
                r = json.loads(line)
                name, low, high = r["symbol"], r["host_start"], r["host_end"]
                symbol = symbols.get(name)
                if (not symbol or not re.fullmatch(r"sr_f_[0-9a-f]{8}", name) or
                        type(low) is not int or type(high) is not int or not 0 <= low < high <= symbol[1] or
                        type(r["guest_pc"]) is not int or not 0 < r["guest_pc"] <= 0xfffffffc or
                        r["guest_pc"] % 2 or low % 4 or high % 4 or
                        (r["isa"], r["size"]) not in (("A32", 4), ("T16", 2), ("T32", 4)) or
                        (r["isa"] == "A32" and r["guest_pc"] % 4)):
                    raise InputError("SR_NATIVE_CONTEXT: invalid instruction extent")
                rows.append((symbol[0] + low, symbol[0] + high, name, low,
                             r["guest_pc"], {"A32": 1, "T16": 2, "T32": 3}[r["isa"]], r["size"]))
    rows.sort()
    if not rows or any(i and r[0] < rows[i - 1][1] for i, r in enumerate(rows)):
        raise InputError("SR_NATIVE_CONTEXT: empty/overlapping exact instruction map")
    marker = ".p2align 3\nsr_library_tables_ranges:\n"
    pointer = ".xword 0\n.word 0, 0\n.xword sr_library_tables_functions\n"
    if source.count(marker) != 1 or source.count(pointer) != 1:
        raise InputError("SR_NATIVE_CONTEXT: expected unmapped diagnostic table")
    lines = [".p2align 3\nsr_library_tables_host_map:\n"]
    for start, end, name, low, guest, isa, size in rows:
        lines.append(f".word {name} + {low} - sr_library_tables_anchor\n.word {end - start}\n"
                     f".word 0x{guest:08x}\n.byte {isa}, {size}\n.hword 0\n")
    source = source.replace(marker, "".join(lines) + marker, 1).replace(pointer,
        f".xword sr_library_tables_host_map\n.word {len(rows)}, 0\n.xword sr_library_tables_functions\n", 1)
    return source, len(rows)


def integrate_native_product(link_kit: Path, thunk_kit: Path, ledger_path: Path,
                             apk: Path, output: Path, *, module_config: Path | None = None,
                             framebuffer_trace: bool = False,
                             math_intrinsics: bool = True,
                             fast_validation: bool = True,
                             configuration: str | None = None,
                             jni_surface: str = "universal",
                             product_profile: Path | None = None) -> dict[str, Any]:
    """Generate a fresh D3/D4/D5 product boundary, never an execution admission.

    The universal JNI surface binds every DEX-declared native and every JNI
    function; ``legacy`` keeps the fixed Warband export contract.
    ``product_profile`` replaces the linked product's device settings.
    """
    if jni_surface not in ("universal", "legacy"):
        raise InputError("SR_NATIVE_JNI_SURFACE: expected universal or legacy")
    if configuration not in (None, "product", "diagnostic"):
        raise InputError("SR_NATIVE_CONFIGURATION: expected product or diagnostic")
    if configuration == "diagnostic" and module_config is None:
        raise InputError("SR_NATIVE_CONFIGURATION: diagnostic requires bound emission inputs")
    if configuration == "product" and framebuffer_trace:
        raise InputError("SR_NATIVE_CONFIGURATION: framebuffer tracing requires diagnostic configuration")
    base = read_json(link_kit / "manifest.json")
    if (base.get("schema") != "armport_sr_c5_link_kit_v1" or base.get("thunk_mode") != "full" or
            base.get("artifact_identity") != tree_identity(link_kit, exclude=("manifest.json",))):
        raise InputError("SR_NATIVE_BINDING: accepted product bytes differ")
    if output.exists():
        raise InputError("SR_NATIVE_OUTPUT: fresh namespace required")
    profile = profile_from_manifest(base)
    if product_profile:
        profile = with_device_settings(profile, read_json(product_profile))
    # Native modules add host dependencies to their declared owner. Never
    # rely on a consumer's dependencies to satisfy owner-local runtime code.
    profile = copy.deepcopy(profile)
    owner = next(r for r in profile["libraries"] if r["name"] == profile["runtime_owner"])
    owner["android_libraries"] = sorted(set(owner["android_libraries"]) | {"EGL", "GLESv2", "log", "dl", "m"})
    ledger = load_boundary_ledger(ledger_path)
    plan = load_thunk_plan(thunk_kit / "thunk-plan.json")
    validate_thunk_plan(plan, ledger=ledger)
    if (plan["stub_mode"] or (thunk_kit / "thunk-plan.json").read_bytes() !=
            (link_kit / "thunk-plan.json").read_bytes()):
        raise InputError("SR_NATIVE_BINDING: accepted D2 plan differs")
    for image in plan["libraries"]:
        for name in ("sr_thunks.c", "sr_thunks.S", "sr_trampolines.c"):
            if ((thunk_kit / safe_library_name(image) / name).read_bytes() !=
                    (link_kit / "libraries" / safe_library_name(image) / name).read_bytes()):
                raise InputError(f"SR_NATIVE_BINDING: accepted importer differs: {name}")
    for name in ("sr_thunk_support.c", "sr_boundary_data.c", "sr_reverse_templates.S"):
        if (thunk_kit / name).read_bytes() != (link_kit / "shared" / name).read_bytes():
            raise InputError(f"SR_NATIVE_BINDING: accepted shared helper differs: {name}")
    root = Path(__file__).resolve().parents[2]
    inputs = load_product_module_inputs(module_config) if module_config else None
    if inputs and (inputs.build_id != base["build_id"] or
                   {r["name"] for r in inputs.product["libraries"]} != set(base["libraries"])):
        raise InputError("SR_NATIVE_CONTEXT: module input ownership/build binding differs")
    images = {record["name"]: record["guest_base"] for record in profile["images"]}
    definitions = guest_definitions(apk, images)
    guest_stdio = resolve_guest_objects(ledger, definitions)
    start_text = None
    if buffer := profile.get("start_screen", {}).get("text"):
        address, size = definitions.get(buffer["image"], {}).get(buffer["symbol"], (0, 0))
        if not size:
            raise InputError(f"SR_NATIVE_START_TEXT: {buffer['image']} has no buffer {buffer['symbol']}")
        start_text = address, size, buffer["char_bytes"]
    frame_limit = None
    if "libunity.so" in images and (found := frame_limit_slot(armv7_library(apk, "libunity.so") or b"")):
        slot, setter, getter = (images["libunity.so"] + value for value in found)
        frame_limit = slot, setter, getter
    drag = None
    if speed := profile.get("unity_touch_drag"):
        with zipfile.ZipFile(apk) as archive:
            found = touch_drag(armv7_library(apk, "libunity.so") or b"", archive.read(ENGINE_ASSEMBLY))
        if found is None or "libunity.so" not in images:
            raise InputError("SR_NATIVE_TOUCH_DRAG: this game's engine does not report touches in a known way")
        drag = render_touch_drag(found, images["libunity.so"], speed)
    text = None
    makers = [definitions.get("libmono.so", {}).get(name, (0, 0))[0] for name in STRING_MAKERS]
    if "libunity.so" in images and all(makers):
        with zipfile.ZipFile(apk) as archive:
            if functions := text_functions(armv7_library(apk, "libunity.so") or b"", archive.read(ENGINE_ASSEMBLY)):
                text = render_game_text(functions, images["libunity.so"], makers)
    syscalls = unsupported_syscalls(apk, images)
    imports = game_imports(apk) if "libmono.so" in images else set()
    declared = system_functions(imports)
    errors = tuple(definitions.get("libmono.so", {}).get(name, (0, 0))[0] for name in MANAGED_ERRORS)
    managed = ManagedImports(frozenset(imports), errors) if imports and all(errors) else None
    lookups = render_lookup_sources(game_lookups(apk, images) | (declared & PROTOTYPES.keys()), profile["runtime_owner"],
                                    imported_by(plan, profile["runtime_owner"]), managed, drag, text,
                                    error_strings=True, file_views=True)
    if lookups:
        owner["android_libraries"] = sorted({*owner["android_libraries"], "android"})
    compiler = shutil.which("gcc")
    if not compiler:
        raise ToolchainError("SR_NATIVE_COMPILER: AArch64 compiler required")
    destination = output
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".sr-native-product-", dir=destination.parent) as temporary:
        work = Path(temporary)
        output = work / "kit"
        marshal = generate_marshal_kit(ledger_path, thunk_kit, work / "d4", pointer_slots=True,
                                       error_strings=True, live_observations=True, file_views=True,
                                       shader_sources=True, gl_buffer_offsets=True,
                                       framebuffer_trace=framebuffer_trace, host_results=True,
                                       refresh_direct_calls=True,
                                       math_intrinsics=math_intrinsics, fast_validation=fast_validation,
                                       guest_stdio=guest_stdio)
        if jni_surface == "universal":
            exports = generate_jni_surface_kit(apk, ledger_path, work / "d4", work / "d5",
                                               libraries=base["libraries"],
                                               runtime_owner=profile["runtime_owner"])
            exported = exports["exports"]
        else:
            exports = generate_export_kit(apk, ledger_path, work / "d4", work / "d5",
                                          activity_jni=True, activity_jni_fields=True,
                                          activity_jni_arrays=True, activity_jni_void=True)
            if set(exports["loaded_libraries"]) != set(base["libraries"]):
                raise InputError("SR_NATIVE_BINDING: export owner set differs")
            exported = {}
            for record in exports["reverse_entries"]:
                exported.setdefault(record["owner"], []).append(record["symbol"])
        tables = {}
        # Preflight all table edits before publishing any new product files.
        for image in base["libraries"]:
            records = [r for r in exports["jni_trampolines"] if r["owner"] == image]
            directory = link_kit / "libraries" / safe_library_name(image)
            text, added = _jni_tables((directory / "tables.S").read_text(), records)
            mapped = 0
            if inputs and configuration != "product":
                emit_dirs = [inputs.images[r["name"]]["emit_dir"] for r in inputs.product["images"]
                             if r["owner"] == image]
                text, mapped = _diagnostic_map(text, directory / "translated.o", emit_dirs,
                                              work / (safe_library_name(image) + "-check.o"))
            tables[image] = text, added, mapped
        shutil.copytree(link_kit, output)
        # Only remove the newly copied manifest. The accepted product is untouched.
        (output / "manifest.json").unlink()
        manifest = copy.deepcopy(base)
        for image in base["libraries"]:
            directory = output / "libraries" / safe_library_name(image)
            for name in ("sr_thunks.S", "sr_thunks.c", "sr_marshal_calls.c"):
                shutil.copyfile(work / "d4" / safe_library_name(image) / name, directory / name)
            d5 = work / "d5" / safe_library_name(image)
            for source in sorted(d5.iterdir()) if d5.is_dir() else ():
                shutil.copyfile(source, directory / source.name)
            text, added, mapped = tables[image]
            if added or mapped:
                (directory / "tables.S").write_text(text)
                result = subprocess.run([compiler, "-march=armv8-a", "-fPIC", "-c",
                    str(directory / "tables.S"), "-o", str(directory / "tables.o")],
                    capture_output=True, text=True)
                if result.returncode:
                    raise ToolchainError("SR_NATIVE_TABLES: assembly failed: " + result.stderr[:400])
                manifest["tables"][image]["host_map"] = mapped
                manifest["tables"][image]["dispatch"] += added
                manifest["tables"][image]["dispatch_trampolines"] += added
                manifest["tables"][image]["guest_ranges"] += [
                    [r["guest_address"], r["guest_address"] + 8]
                    for r in exports["jni_trampolines"] if r["owner"] == image]
                manifest["tables"][image]["guest_ranges"].sort()
                manifest["trampoline_slots"][image] += added
            for name, source in lookups.items() if image == profile["runtime_owner"] else ():
                (directory / name).write_text(source)
            names = list(exported.get(image, ()))
            if image == profile['runtime_owner'] and 'gl_buffer_shadows' in marshal:
                names.append('Java_org_armport_runtime_SrEgl_nativeEvent')
                (directory/'sr_gl_frontend_jni.c').write_text('#include "../../frontend/sr_gl_frontend_jni.c"\n')
            (directory / "exports.map").write_text(render_product_version_script(profile, image,
                                                                                  native_exports=names))
        for relative in NATIVE_SOURCES:
            shutil.copyfile(root / "native" / relative, output / "runtime" / Path(relative).name)
        for relative in NATIVE_HEADERS:
            shutil.copyfile(root / "native" / relative, output / "include" / Path(relative).name)
        shutil.copytree(root / 'native/sr_marshal/frontend', output / 'frontend', dirs_exist_ok=True)
        if framebuffer_trace:
            shutil.copyfile(root / "native/sr_marshal/sr_gl_capture.h", output / "include/sr_gl_capture.h")
        shutil.copytree(root / "native/sr_hle/opensl", output / "include/opensl")
        # The accepted kit binds translated objects; a new native product must
        # compile current runtime sources alongside its current boundary code.
        for name in RUNTIME_SOURCES:
            shutil.copyfile(root / "native/sr_runtime" / name, output / "runtime" / name)
        for name in ("sr_runtime.h", "sr_runtime_internal.h", "sr_fp_status.h", "sr_fp_status_asm.h", "sr_tls29.h",
                     "sr_vfp_layout.h"):
            shutil.copyfile(root / "native/sr_runtime" / name, output / "include" / name)
        for name in ("marshal-plan.json",):
            shutil.copyfile(work / "d4" / name, output / name)
        shutil.copyfile(work / "d4/sr_boundary_data.c", output / "shared/sr_boundary_data.c")
        shutil.copyfile(work / "d5/export-plan.json", output / "export-plan.json")
        shutil.copyfile(root / "native/sr_module/build-android.sh", output / "build-android.sh")
        (output / "product-build.conf").write_text(render_android_product_config(profile, start_text=start_text, frame_limit=frame_limit, touch_drag=drag is not None, game_text=text is not None))
        report = {"schema": "armport_sr_native_product_v1", "decision": "GENERATED",
            "base_link_kit_identity": base["artifact_identity"], "marshal_plan_id": marshal["marshal_plan_id"],
            "export_plan_id": exports["export_plan_id"], "native_sources": len(NATIVE_SOURCES),
            "marshal_slots": marshal["summary"]["per_importer_slots"],
            "reverse_exports": len(exports["reverse_entries"]), "jni_slots": len(exports["jni_trampolines"]),
            "jni_surface": jni_surface, "jni_natives": len(exports.get("natives", exports.get("native_methods", []))),
            "exact_instruction_map_rows": sum(r[2] for r in tables.values()),
            "translated_objects": "PRESERVED", "provider_admission": "NOT_RUN", "guest_execution": "NOT_RUN",
            "unavailable_csharp_functions": sorted(declared - PROTOTYPES.keys()),
            "unsupported_syscalls": {image: {str(number): names for number, names in sorted(numbers.items())}
                                     for image, numbers in syscalls.items()}}
        if 'gl_buffer_shadows' in marshal:
            report['frontend_egl'] = dict(contract='egl10_public_tokens_v1',
                java_class='org.armport.runtime.SrEgl', java_source='frontend/org/armport/runtime/SrEgl.java',
                jni_source='frontend/sr_gl_frontend_jni.c', jni_owner=profile['runtime_owner'],
                jni_export='Java_org_armport_runtime_SrEgl_nativeEvent', native_service='sr_rt_gl_frontend_event')
        manifest.update(product=profile, native_boundary=True, diagnostic_context=bool(inputs))
        if math_intrinsics:
            manifest['libm_intrinsics'] = 'guarded-provider-body-v1'
            report['libm_intrinsics'] = 'guarded-provider-body-v1'
        if fast_validation:
            manifest['boundary_validation'] = 'acquire-granule-and-stack-block-v1'
            report['boundary_validation'] = 'acquire-granule-and-stack-block-v1'
        if configuration is not None:
            manifest.update(build_configuration=configuration,
                            diagnostic_context=configuration == "diagnostic")
            report['build_configuration'] = configuration
            from armport.sr_product_layout import write_layout_assets
            write_layout_assets(output, base['libraries'])
            manifest['stable_translation_layout'] = True
        write_json(output / "native-integration.json", report)
        if framebuffer_trace:
            manifest['framebuffer_trace'] = 'guest_host_post_call_status_v1'
        manifest["artifact_identity"] = tree_identity(output)
        write_json(output / "manifest.json", manifest)
        with acquire_lock(destination):
            if destination.exists() or destination.is_symlink():
                raise InputError("SR_NATIVE_OUTPUT: fresh namespace required")
            output.rename(destination)
    return report


def audit_native_context(link_kit: Path, libraries: Path, report_path: Path) -> dict[str, Any]:
    """Check every linked diagnostic instruction row against its bound kit.

    This proves map construction/link placement, not game execution or unwind
    completeness. Source records are streamed and linked symbols indexed once.
    """
    manifest = read_json(link_kit / "manifest.json")
    if (manifest.get("schema") != "armport_sr_c5_link_kit_v1" or not manifest.get("diagnostic_context") or
            not manifest.get("native_boundary") or manifest.get("artifact_identity") !=
            tree_identity(link_kit, exclude=("manifest.json",))):
        raise InputError("SR_NATIVE_CONTEXT_AUDIT: diagnostic artifact binding differs")
    if report_path.exists() or {p.name for p in libraries.glob("*.so")} != set(manifest["libraries"]):
        raise InputError("SR_NATIVE_CONTEXT_AUDIT: output or library set differs")
    total = 0
    for name in sorted(manifest["libraries"]):
        count = manifest["tables"][name]["host_map"]
        with (libraries / name).open("rb") as handle:
            elf = ELFFile(handle)
            table = elf.get_section_by_name(".symtab")
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN" or not table or count <= 0:
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: missing diagnostic ELF metadata")
            symbols = {s.name: s for s in table.iter_symbols() if isinstance(s["st_shndx"], int)}
            required = ("sr_library_tables", "sr_library_tables_anchor", "sr_library_tables_host_map")
            if any(s not in symbols for s in required):
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: missing linked map/table")
            root, anchor, mapping = (symbols[s] for s in required)
            section = elf.get_section(mapping["st_shndx"])
            start = mapping["st_value"] - section["sh_addr"]
            if start < 0 or start + count * 16 > section["sh_size"]:
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: linked map exceeds its section")
            data = memoryview(section.data())[start:start + count * 16]
            # These offsets are the existing LP64 sr_runtime_tables ABI (176
            # bytes), not positions in translated instructions or fixtures.
            header_section = elf.get_section(root["st_shndx"])
            header_start = root["st_value"] - header_section["sh_addr"]
            header = header_section.data()[header_start:header_start + 176]
            if root["st_size"] != 176 or len(header) != 176 or struct.unpack_from("<I", header, 128)[0] != count:
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: runtime map count differs")
            relative = {}
            relocations = elf.get_section_by_name(".rela.dyn")
            if relocations:
                relative = {r["r_offset"]: r["r_addend"] for r in relocations.iter_relocations()
                            if r["r_info_type"] == 1027}
            if (relative.get(root["st_value"] + 120) != mapping["st_value"] or
                    relative.get(root["st_value"] + 160) != anchor["st_value"]):
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: runtime map pointer relocation differs")
            previous_end, checked, active = None, 0, False
            with (link_kit / "libraries" / safe_library_name(name) / "tables.S").open() as stream:
                for line in stream:
                    if not active:
                        active = line == "sr_library_tables_host_map:\n"
                        continue
                    if line == ".p2align 3\n": break
                    match = re.fullmatch(r"\.word (sr_f_[0-9a-f]{8}) \+ ([0-9]+) - sr_library_tables_anchor\n", line)
                    if not match or checked >= count or match[1] not in symbols:
                        raise InputError("SR_NATIVE_CONTEXT_AUDIT: malformed source map")
                    try:
                        extent = int(next(stream).removeprefix(".word "))
                        guest = int(next(stream).removeprefix(".word "), 16)
                        isa, size = map(int, next(stream).removeprefix(".byte ").split(","))
                        reserved = next(stream)
                    except (ValueError, StopIteration) as error:
                        raise InputError("SR_NATIVE_CONTEXT_AUDIT: incomplete source row") from error
                    actual = struct.unpack_from("<iIIBBH", data, checked * 16)
                    offset = symbols[match[1]]["st_value"] + int(match[2]) - anchor["st_value"]
                    if (reserved != ".hword 0\n" or actual != (offset, extent, guest, isa, size, 0) or
                            (previous_end is not None and offset < previous_end)):
                        raise InputError(f"SR_NATIVE_CONTEXT_AUDIT: linked instruction row differs: {name} row {checked}")
                    previous_end = offset + extent
                    checked += 1
            if checked != count:
                raise InputError("SR_NATIVE_CONTEXT_AUDIT: source/linked map coverage differs")
            total += checked
    report = {"schema": "armport_sr_native_context_audit_v1", "decision": "PASS",
              "libraries": len(manifest["libraries"]), "exact_instruction_rows": total,
              "runtime_pointer_bindings": "VERIFIED", "game_execution": "NOT_RUN",
              "guest_pc_promotion": "NOT_MEASURED"}
    write_json(report_path, report)
    return report
