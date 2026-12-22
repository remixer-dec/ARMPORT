"""Generate opt-in SR-E2 diagnostic thunk adapters without rewriting D2 kits.

The backend ABI is a transport seam, not a claim that the device recorder and
full output/object replay adapters already exist. No original stub is promoted.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .io import read_json, stable_digest, write_json
from .sr_boundary import load_boundary_ledger
from .sr_replay import scalar_replay_reason
from .sr_replay_trace import trace_imports
from .sr_thunkgen import _HLE_NATIVE_IDS, _safe_name, load_thunk_plan
from .sr_trace import (TRACE_SAMPLE_LIMIT, TraceError, _parameter_words,
                       _trace_policy, load_trace_plan, replay_capture_buffer_rules, replay_capture_parameters)


# Same private D2 register-save contract; two additional diagnostic arguments
# expose the real host call instruction and guest interworking return target.
TRACE_MACRO = r'''
    .macro SR_E2_THUNK name, helper
    .global \name
    .hidden \name
    .type \name, %function
\name:
    sub sp, sp, #160
    stp x29, x30, [sp, #64]
    stp x15, x10, [sp, #80]
    stp q4, q5, [sp, #96]
    stp q6, q7, [sp, #128]
    mov x29, sp
    stp w0, w1, [sp, #0]
    stp w2, w3, [sp, #8]
    str w27, [sp, #16]
    str wzr, [sp, #20]
    str wzr, [sp, #24]
    str wzr, [sp, #28]
    str x15, [sp, #32]
    str x28, [sp, #40]
    str w27, [x15, #SR_CTX_GUEST_SP]
    mov x0, sp
    ldr x1, [sp, #72]
    ldr w2, [sp, #88]
    ldr x3, [sp, #64]
    bl \helper
    ldr w17, [sp, #28]
    ldp w0, w1, [sp, #20]
    ldp q4, q5, [sp, #96]
    ldp q6, q7, [sp, #128]
    ldp x15, x10, [sp, #80]
    ldp x29, x30, [sp, #64]
    add sp, sp, #160
    cbz w17, 9f
    cmp w17, #SR_TRAP_HANDLE_INVALID
    b.eq 8f
    cmp w17, #SR_TRAP_IMPORT_UNIMPLEMENTED
    b.eq 7f
    cmp w17, #SR_TRAP_SIGNAL_UNSUPPORTED
    b.eq 6f
    cmp w17, #SR_TRAP_SYSCALL_UNSUPPORTED
    b.eq 5f
    brk #SR_TRAP_WINDOW_RANGE
5:  brk #SR_TRAP_SYSCALL_UNSUPPORTED
6:  brk #SR_TRAP_SIGNAL_UNSUPPORTED
7:  brk #SR_TRAP_IMPORT_UNIMPLEMENTED
8:  brk #SR_TRAP_HANDLE_INVALID
9:  ret
    .size \name, .-\name
    .endm
'''


# Register-only GL and math thunks are emitted inline. The kit's C source still
# defines their checked frame helper, which the trace build calls instead.
_INLINE_THUNK = re.compile(
    r"^    \.global sr_thunk_([A-Za-z_][A-Za-z0-9_]*)\n(?:.*\n)*?"
    r"    \.size sr_thunk_\1, \.-sr_thunk_\1\n", re.M)


def _frame_thunks(assembly: str, helpers: str) -> str:
    def replace(match: re.Match[str]) -> str:
        helper = f"sr_hostcall_{_safe_name(match[1])}"
        if f" void {helper}(struct sr_thunk_frame *f)" not in helpers:
            raise TraceError("SR_E2_OVERLAY_SHAPE: inline thunk has no frame helper")
        return f"    SR_DIRECT_THUNK sr_thunk_{match[1]}, {helper}\n"
    return _INLINE_THUNK.sub(replace, assembly)


def _ledger_binding(plan: dict[str, Any], thunk_plan: dict[str, Any],
                    trace_ledger: Path | None, thunk_ledger: Path | None) -> str:
    if plan["boundary_ledger_id"] == thunk_plan["boundary_ledger_id"]:
        return "identical_ledger"
    if trace_ledger is None or thunk_ledger is None:
        raise TraceError("SR_E2_OVERLAY_BINDING: distinct ledgers require both original ledger artifacts")
    reference = load_boundary_ledger(trace_ledger)
    target = load_boundary_ledger(thunk_ledger)
    if (reference["boundary_ledger_id"] != plan["boundary_ledger_id"] or
            target["boundary_ledger_id"] != thunk_plan["boundary_ledger_id"]):
        raise TraceError("SR_E2_OVERLAY_BINDING: supplied ledger identity differs")
    # Compatibility is a semantic projection, not an identity migration or an
    # exception for a named symbol. Even untraced source changes fail closed.
    sources = lambda ledger: {s["name"]: s["source_sha256"] for s in ledger["sources"]}
    if (sources(reference) != sources(target) or reference["sr_contract_id"] != target["sr_contract_id"]
            or reference["android_api"] != target["android_api"]):
        raise TraceError("SR_E2_OVERLAY_BINDING: source/ABI contract differs")
    entries = [{e["symbol"]: e for e in ledger["entries"] if e["kind"] == "import"}
               for ledger in (reference, target)]
    complete = set(plan.get("replay_capture", {}).get("complete_symbols", ()))
    profile = plan.get('replay_capture', {})
    if profile.get('sampling_semantics') == 'baseline-v1':
        complete = set(profile['always_symbols'])
    slots = {(r["image"], r["symbol"]): r for r in thunk_plan["trampolines"]}
    for meta in plan["imports"]:
        symbol = meta["symbol"]
        a, b = entries[0].get(symbol), entries[1].get(symbol)
        if a is None or a != b:
            raise TraceError(f"SR_E2_OVERLAY_BINDING: traced import semantics differ: {symbol}")
        parameters, variadic = replay_capture_parameters(a, plan.get("replay_capture"))
        if (meta["parameters"] != parameters or meta["return_class"] != a["return_class"]
                or meta.get("variadic") != variadic
                or meta["boundary_class"] != a["boundary_class"] or meta["errno"] != a["errno"]
                or meta["buffers"] != [r.as_record() for r in replay_capture_buffer_rules(a, plan.get("replay_capture"))]
                or meta["trace_policy"] != ("always" if symbol in complete else _trace_policy(symbol))
                or meta["sample_limit"] != (0 if symbol in complete or _trace_policy(symbol) == "passthrough" else TRACE_SAMPLE_LIMIT)
                or not set(meta["images"]) <= set(a["images"])):
            raise TraceError(f"SR_E2_OVERLAY_BINDING: trace metadata differs: {symbol}")
        if any((image, symbol) not in slots or slots[image, symbol]["boundary_class"] != meta["boundary_class"]
               for image in meta["images"]):
            raise TraceError(f"SR_E2_OVERLAY_BINDING: missing/incompatible importer slot: {symbol}")
    return "validated_trace_projection"


def generate_trace_overlay(plan_path: Path, thunk_kit: Path, output: Path, *,
                           trace_ledger: Path | None = None, thunk_ledger: Path | None = None) -> dict[str, Any]:
    plan = load_trace_plan(plan_path)
    imports = trace_imports(plan)
    thunk_plan = load_thunk_plan(thunk_kit / "thunk-plan.json")
    if thunk_plan["stub_mode"]:
        raise TraceError("SR_E2_OVERLAY_BINDING: full-mode kit required")
    binding = _ledger_binding(plan, thunk_plan, trace_ledger, thunk_ledger)
    if output.exists():
        raise TraceError("SR_E2_OVERLAY_OUTPUT: fresh output directory required")
    if len({_safe_name(image) for image in thunk_plan["libraries"]}) != len(thunk_plan["libraries"]):
        raise TraceError("SR_E2_OVERLAY_SHAPE: importer directories collide")
    replacements = {}
    wrappers = {}
    counts = {"instrumented": 0, "passthrough": 0, "unsupported_stubs": 0, "uncensused": 0}
    for image in thunk_plan["libraries"]:
        source = thunk_kit / _safe_name(image) / "sr_thunks.S"
        assembly = _frame_thunks(source.read_text(), (source.parent / "sr_thunks.c").read_text())
        calls = list(re.finditer(r"^    (SR_DIRECT_THUNK|SR_NATIVE_THUNK|SR_TRAP_THUNK) (sr_thunk_([A-Za-z_][A-Za-z0-9_]*))(?:, ([A-Za-z0-9_]+))?$", assembly, re.M))
        expected = {r["symbol"] for r in thunk_plan["trampolines"] if r["image"] == image}
        if {m[3] for m in calls} != expected or len(calls) != len(expected):
            raise TraceError("SR_E2_OVERLAY_SHAPE: importer macro census differs from validated plan")
        generated = ['#include "sr_e2_trace.h"', '#include "sr_e1_trace_internal.h"', ""]
        rewritten = assembly
        for match in reversed(calls):
            route, thunk, symbol, target = match.groups()
            meta = imports.get(symbol)
            if meta is None or image not in meta["images"]:
                counts["uncensused"] += 1
                continue
            if meta.get("trace_policy") == "passthrough":
                counts["passthrough"] += 1
                continue
            if route == "SR_TRAP_THUNK":
                counts["unsupported_stubs"] += 1
                continue
            helper = f"sr_e2_call_{_safe_name(symbol)}"
            live = target
            if route == "SR_NATIVE_THUNK":
                if target != str(_HLE_NATIVE_IDS.get(symbol)):
                    raise TraceError("SR_E2_OVERLAY_SHAPE: native operation differs")
                live = f"sr_e2_live_{_safe_name(symbol)}"
                generated.extend([f"static void {live}(struct sr_e2_frame *f) {{",
                                  f"  sr_rt_hle_dispatch((struct sr_hle_frame *)f, {target});", "}"])
            else:
                if target not in {f"sr_hostcall_{_safe_name(symbol)}", f"sr_marshal_hostcall_{_safe_name(symbol)}"}:
                    raise TraceError("SR_E2_OVERLAY_SHAPE: unknown direct helper")
                generated.append(f"extern void {live}(struct sr_e2_frame *);")
            words = max((p["word"] + p["width"] for p in meta["parameters"]), default=0)
            result_words = 0 if meta["return_class"] == "void" else 2 if meta["return_class"] in {"f64_softfp", "int64_pair", "int64", "uint64"} else 1
            safe = int(scalar_replay_reason(meta) is None)
            variadic = meta.get("variadic")
            if variadic:
                params = meta["parameters"]
                generated.extend([f'static const struct sr_e1_meta capture_{_safe_name(symbol)} = {{',
                    f'  .symbol="{symbol}", .argument_count={len(params)}, .buffer_count={len(meta["buffers"])},',
                    '  .argument_word={' + ','.join(str(p["word"]) for p in params) + '},',
                    '  .argument_width={' + ','.join(str(p["width"]) for p in params) + '},',
                    f'  .variadic_mode={1 if variadic["mode"] == "printf" else 2}, '
                    f'.format_argument={variadic["format_argument"]}, .variadic_word={variadic["first_word"]}', '};'])
            invocation = (f'sr_rt_trace_invoke_capture(f, &meta_{_safe_name(symbol)}, &capture_{_safe_name(symbol)}, '
                          if variadic else f'sr_rt_trace_invoke(f, &meta_{_safe_name(symbol)}, ')
            generated.extend([f"static const struct sr_e2_meta meta_{_safe_name(symbol)} = {{",
                              f'  {meta["index"]}, "{symbol}", {words}, {result_words}, {safe}', "};",
                              f"void {helper}(struct sr_e2_frame *f, uint64_t host_return, uint32_t guest_return, uint64_t caller_fp) {{",
                              f"  {invocation}host_return, guest_return, caller_fp, {live});", "}", ""])
            rewritten = rewritten[:match.start()] + f"    SR_E2_THUNK {thunk}, {helper}" + rewritten[match.end():]
            counts["instrumented"] += 1
        replacements[image] = rewritten.replace(
            "    .arch armv8-a", "    .arch armv8-a\n" + TRACE_MACRO, 1)
        wrappers[image] = "\n".join(generated)
    root = Path(__file__).resolve().parents[2]
    # Only construct after all source/plan gates pass. Original kits stay intact.
    shutil.copytree(thunk_kit, output, ignore=shutil.ignore_patterns("objects", "objects-*", "linux-link", "*.o", "*.so"))
    for image in thunk_plan["libraries"]:
        directory = output / _safe_name(image)
        (directory / "sr_thunks.S").write_text(replacements[image])
        (directory / "sr_e2_calls.c").write_text(wrappers[image])
    for name in ("sr_e2_trace.h", "sr_e2_trace.c", "sr_e1_trace_internal.h", "sr_e1_variadic.h", "sr_e1_observe.h",
                 "sr_e1_observe.c", "sr_e2_variadic.c"):
        shutil.copyfile(root / "native/sr_trace" / name, output / "include" / name if name.endswith(".h") else output / name)
    report = {"schema": "armport_sr_e2_overlay_v1", "trace_plan_id": plan["trace_plan_id"],
              "thunk_plan_id": thunk_plan["thunk_plan_id"], "ledger_binding": binding, "summary": counts,
              "backend": "immutable_callback_abi", "device_recorder": "PENDING",
              "product_build_integration": "PENDING", "full_output_object_replay": "PENDING", "m1_gate": "PENDING"}
    report["overlay_id"] = stable_digest(report)
    write_json(output / "trace-overlay.json", report)
    shutil.copyfile(plan_path, output / "trace-plan.json")
    return report


def compile_trace_overlay(overlay: Path, output: Path) -> dict[str, Any]:
    """Compile the complete offline source overlay, not just the new adapters."""
    manifest = read_json(overlay / "trace-overlay.json")
    if (manifest.get("schema") != "armport_sr_e2_overlay_v1" or
            manifest.get("overlay_id") != stable_digest({k: v for k, v in manifest.items() if k != "overlay_id"})):
        raise TraceError("SR_E2_OVERLAY_BINDING: overlay contract identity differs")
    trace = load_trace_plan(overlay / "trace-plan.json")
    thunks = load_thunk_plan(overlay / "thunk-plan.json")
    if trace["trace_plan_id"] != manifest["trace_plan_id"] or thunks["thunk_plan_id"] != manifest["thunk_plan_id"]:
        raise TraceError("SR_E2_OVERLAY_BINDING: overlay input plans differ")
    if output.exists():
        raise TraceError("SR_E2_COMPILE_OUTPUT: fresh compilation namespace required")
    compiler = shutil.which("gcc")
    if compiler is None:
        raise TraceError("SR_E2_COMPILER: native AArch64 compiler unavailable")
    sources = []
    for image in sorted(thunks["libraries"]):
        directory = overlay / _safe_name(image)
        sources.extend(directory / n for n in ("sr_thunks.c", "sr_thunks.S", "sr_trampolines.c", "sr_e2_calls.c"))
        if (directory / "sr_marshal_calls.c").is_file():
            sources.append(directory / "sr_marshal_calls.c")
    sources += [overlay / n for n in ("sr_thunk_support.c", "sr_boundary_data.c", "sr_reverse_templates.S", "sr_e2_trace.c",
                                     "sr_e1_observe.c", "sr_e2_variadic.c")]
    if any(not s.is_file() for s in sources):
        raise TraceError("SR_E2_COMPILE_INPUT: missing source")
    output.mkdir(parents=True)
    for index, source in enumerate(sources):
        command = [compiler, "-D_GNU_SOURCE", "-march=armv8-a", "-fPIC", "-fvisibility=hidden",
                   "-Wall", "-Wextra", "-Werror", "-I", str(overlay / "include")]
        if source.suffix == ".c":
            command += ["-std=c11", "-O2", "-fno-builtin"]
        command += ["-c", str(source), "-o", str(output / f"{index:03d}-{source.stem}.o")]
        completed = subprocess.run(command, capture_output=True, text=True)
        if completed.returncode:
            # Stop at the first failure; keep partial output for diagnosis.
            detail = next((l for l in completed.stderr.splitlines() if "error:" in l), "source compile failed")
            raise TraceError(f"SR_E2_COMPILE: {source.name}: {detail}")
    result = {"schema": "armport_sr_e2_compile_v1", "decision": "PASS", "sources": len(sources),
              "objects": len(sources), "product_link": "NOT_RUN"}
    write_json(output / "compile-summary.json", result)
    return result


def audit_product_replay_cohort(link_kit: Path, plan_path: Path) -> dict[str, Any]:
    """Read-only whole-cohort route gate; NOT semantic/provider admission.

    Count every predeclared importer slot, including unobserved imports.
    Route availability is never guest-PC promotion or permission to execute.
    """
    from collections import Counter
    from .io import tree_identity
    from .sr_product import safe_library_name

    manifest = read_json(link_kit / "manifest.json")
    if (manifest.get("schema") != "armport_sr_c5_link_kit_v1" or manifest.get("thunk_mode") != "full" or
            manifest.get("artifact_identity") != tree_identity(link_kit, exclude=("manifest.json",))):
        raise TraceError("SR_E2_PRODUCT_BINDING: original full link-kit bytes differ")
    plan = load_trace_plan(plan_path)
    imports = trace_imports(plan)
    selected = (plan.get("replay_capture") or {}).get("complete_symbols")
    if not isinstance(selected, list) or not selected or len(set(selected)) != len(selected) or not set(selected) <= imports.keys():
        raise TraceError("SR_E2_PRODUCT_COHORT: explicit complete cohort required")
    routes = {}
    for image in manifest["libraries"]:
        source = (link_kit / "libraries" / safe_library_name(image) / "sr_thunks.S").read_text()
        for route, symbol in re.findall(r"^    (SR_[A-Z0-9_]+_THUNK) sr_thunk_([A-Za-z_][A-Za-z0-9_]*)[,\s]", source, re.M):
            key = (image, symbol)
            if key in routes: raise TraceError("SR_E2_PRODUCT_COHORT: duplicate importer route")
            routes[key] = route
    reasons, blocked = Counter(), set()
    required = implemented = 0
    executable = {"SR_DIRECT_THUNK", "SR_NATIVE_THUNK", "SR_MARSHAL_THUNK", "SR_E2_THUNK"}
    for symbol in selected:
        for image in imports[symbol]["images"]:
            required += 1
            route = routes.get((image, symbol))
            if route in executable: implemented += 1
            else:
                reasons["trap_route" if route == "SR_TRAP_THUNK" else "missing_or_unknown_route"] += 1
                blocked.add(symbol)
    return {"schema": "armport_sr_e2_product_cohort_v1", "decision": "STOP" if blocked else "ROUTES_READY",
        "gate": "whole_cohort_native_routes", "selected_imports": len(selected), "required_importer_slots": required,
        "implemented_importer_slots": implemented, "blocked_imports": sorted(blocked), "reason_counts": dict(sorted(reasons.items())),
        "provider_admission": "NOT_RUN", "guest_execution": "NOT_RUN", "successful_subset_filtering": False,
        "exact_PC_promotion": "NOT_APPLICABLE_TO_STATIC_HOST_IMPORT_ROUTES"}


def integrate_product_trace(link_kit: Path, overlay: Path, output: Path, *,
                            product: dict[str, Any] | None = None) -> dict[str, Any]:
    """Fresh diagnostic C5 boundary; preserve accepted translated objects/kit.

    Runtime ownership and dependency order come only from the supplied profile.
    The new boundary identity covers all integrated code and original objects.
    Binding a backend remains a host responsibility BEFORE guest execution.
    """
    from .io import tree_identity
    from .sr_product import (profile_from_manifest, render_android_product_config,
                             render_product_version_script, safe_library_name)

    base = read_json(link_kit / "manifest.json")
    if (base.get("schema") != "armport_sr_c5_link_kit_v1" or base.get("thunk_mode") != "full" or
            base.get("artifact_identity") != tree_identity(link_kit, exclude=("manifest.json",))):
        raise TraceError("SR_E2_PRODUCT_BINDING: original full link-kit bytes differ")
    profile = profile_from_manifest(base, product)
    manifest = read_json(overlay / "trace-overlay.json")
    if (manifest.get("schema") != "armport_sr_e2_overlay_v1" or
            manifest.get("overlay_id") != stable_digest({k: v for k, v in manifest.items() if k != "overlay_id"})):
        raise TraceError("SR_E2_PRODUCT_BINDING: overlay contract differs")
    trace = load_trace_plan(overlay / "trace-plan.json")
    thunks = load_thunk_plan(overlay / "thunk-plan.json")
    if (trace["trace_plan_id"] != manifest["trace_plan_id"] or
            thunks["thunk_plan_id"] != manifest["thunk_plan_id"] or thunks["stub_mode"] or
            not set(thunks["libraries"]) <= set(base["libraries"])):
        raise TraceError("SR_E2_PRODUCT_BINDING: diagnostic plans/importer set differs")
    # Match unmodified helper/lifecycle code. No overlay may swap an API adapter
    # or trampoline from a differently constructed D2 kit.
    for name in thunks["libraries"]:
        source, original = overlay / _safe_name(name), link_kit / "libraries" / safe_library_name(name)
        for filename in ("sr_thunks.c", "sr_trampolines.c"):
            if (source / filename).read_bytes() != (original / filename).read_bytes():
                raise TraceError(f"SR_E2_PRODUCT_BINDING: original importer helper differs: {filename}")
        # Undo only the generator's defined substitutions and require exact
        # original assembly; changes to passthroughs/stubs cannot slip through.
        assembly = (source / "sr_thunks.S").read_text().replace("\n" + TRACE_MACRO, "", 1)
        original_assembly = (original / "sr_thunks.S").read_text()
        routes = {m[2]: m[0] for m in re.findall(
            r"^    ((SR_DIRECT_THUNK|SR_NATIVE_THUNK) (sr_thunk_[A-Za-z0-9_]+), [A-Za-z0-9_]+)$",
            original_assembly, re.M)}
        assembly = re.sub(r"^    SR_E2_THUNK (sr_thunk_[A-Za-z0-9_]+), sr_e2_call_[A-Za-z0-9_]+$",
                          lambda m: "    " + routes.get(m[1], "INVALID_OVERLAY_ROUTE"), assembly, flags=re.M)
        if assembly != original_assembly:
            raise TraceError("SR_E2_PRODUCT_BINDING: original importer assembly differs")
    if output.exists():
        raise TraceError("SR_E2_PRODUCT_OUTPUT: fresh link-kit namespace required")
    root = Path(__file__).resolve().parents[2]
    shutil.copytree(link_kit, output)  # Includes accepted immutable translated.o.
    (output / "manifest.json").unlink()  # Only the fresh copied manifest, never the baseline.
    for name in thunks["libraries"]:
        for filename in ("sr_thunks.S", "sr_e2_calls.c"):
            shutil.copyfile(overlay / _safe_name(name) / filename,
                            output / "libraries" / safe_library_name(name) / filename)
    for filename in ("sr_e2_trace.c", "sr_e2_memory_effects.c", "sr_e2_file_effects.c", "sr_e2_cursor.c",
                     "sr_e2_recorder.c", "sr_e1_observe.c", "sr_e2_payload_capture.c", "sr_e2_report.c", "sr_e2_api_bytes.c",
                     "sr_e2_api.c", "sr_e2_api_effects.c", "sr_e2_variadic.c"):
        shutil.copyfile(root / "native/sr_trace" / filename, output / "runtime" / filename)
    for filename in ("sr_e2_trace.h", "sr_e2_memory_effects.h", "sr_e2_file_effects.h", "sr_e2_cursor.h", "sr_e1_trace_internal.h",
                     "sr_e2_recorder.h", "sr_e1_observe.h", "sr_e1_extent.h", "sr_e2_payload_capture.h", "sr_trace_digest.h", "sr_e2_reference.h", "sr_e2_api_bytes.h",
                     "sr_e2_api.h", "sr_e2_verify.h", "sr_e2_api_effects.h", "sr_e1_variadic.h"):
        shutil.copyfile(root / "native/sr_trace" / filename, output / "include" / filename)
    # Keep the accepted runtime implementation, adding only fail-closed entry
    # checks to the fresh diagnostic copy. A backend must precede initializers,
    # exports and reverse calls, not merely the first observed import.
    init_path = output / "runtime/sr_init.c"
    init_source = init_path.read_text()
    guards = {
        "    if (!atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) return EINVAL;\n    const int slot = sr_registration_index(tables);":
        "    if (!sr_rt_trace_ready()) return EAGAIN;\n    if (!atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) return EINVAL;\n    const int slot = sr_registration_index(tables);",
        "int sr_call_guest(struct sr_guest_call *call) {":
        "int sr_call_guest(struct sr_guest_call *call) {\n    if (!sr_rt_trace_ready()) return SR_CALL_NO_CONTEXT;",
    }
    for original, guarded in guards.items():
        if init_source.count(original) != 1:
            raise TraceError("SR_E2_PRODUCT_BINDING: unknown guest entry guard shape")
        init_source = init_source.replace(original, guarded, 1)
    init_path.write_text('#include "sr_e2_trace.h"\n' + init_source)
    shutil.copyfile(root / "native/sr_module/build-android.sh", output / "build-android.sh")
    (output / "product-build.conf").write_text(render_android_product_config(profile))
    for name in base["libraries"]:
        native_exports = None
        if base.get("native_boundary"):
            from .sr_exports import load_export_plan
            native_exports = [r["symbol"] for r in load_export_plan(link_kit / "export-plan.json")["reverse_entries"]
                              if r["owner"] == name]
        (output / "libraries" / safe_library_name(name) / "exports.map").write_text(
            render_product_version_script(profile, name, native_exports=native_exports))
    report = {"schema": "armport_sr_e2_product_integration_v1", "decision": "GENERATED",
              "base_link_kit_identity": base["artifact_identity"], "overlay_id": manifest["overlay_id"],
              "trace_plan_id": trace["trace_plan_id"], "importers": len(thunks["libraries"]),
              "instrumented": manifest["summary"]["instrumented"], "backend_binding": "HOST_REQUIRED_BEFORE_GUEST",
              "game_replay": "NOT_RUN"}
    write_json(output / "trace-integration.json", report)
    shutil.copyfile(overlay / "trace-plan.json", output / "trace-plan.json")
    base = dict(base, product=profile, diagnostic_trace=True)
    base["artifact_identity"] = tree_identity(output)
    write_json(output / "manifest.json", base)
    return report
