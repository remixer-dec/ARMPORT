from __future__ import annotations

import copy
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import stable_digest, write_json
from armport.sr_boundary import load_boundary_ledger
from armport.sr_marshal import (
    audit_sr_marshal_linkage,
    build_marshal_plan,
    compile_marshal_kit,
    generate_marshal_kit,
    run_sr_marshal_linux_gate,
    run_sr_marshal_linux_link_gate,
    validate_marshal_plan,
)
from armport.sr_thunkgen import load_thunk_plan, marshal_overlay_assembly


LEDGER = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")
THUNKS = Path("armport-workspace/runs/sr-d2-thunks-20261001-v1/full-v6/thunk-plan.json")
THUNK_KIT = THUNKS.parent


class SrMarshalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LEDGER.is_file() or not THUNKS.is_file():
            raise unittest.SkipTest("accepted SR-D1/D2 artifacts are unavailable")
        cls.ledger = load_boundary_ledger(LEDGER)
        cls.thunks = load_thunk_plan(THUNKS)

    def test_plan_covers_declared_layout_handle_and_importer_cohorts(self) -> None:
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual(plan["summary"], {
            "symbols": 139,
            "per_importer_slots": 165,
            "layout_families": 19,
            "handle_families": 22,
            "jni_functions": 5,
            "logical_object_families": 19,
        })
        symbols = {item["symbol"] for item in plan["operations"]}
        self.assertIn("AConfiguration_new", symbols)
        self.assertIn("fopen", symbols)
        self.assertIn("gethostbyname", symbols)
        self.assertIn("writev", symbols)
        self.assertIn("pthread_self", symbols)
        # LP64 results that cannot be truncated go through the D3 width helpers.
        self.assertLessEqual({"lseek", "strtol", "strtoul", "time"}, symbols)
        self.assertNotIn("struct hostent", plan["handle_families"])
        self.assertNotIn("struct passwd", plan["handle_families"])
        self.assertEqual(
            {item["name"] for item in plan["jni_functions"]},
            {"GetDirectBufferAddress", "NewGlobalRef", "DeleteGlobalRef",
             "DeleteLocalRef", "NewLocalRef"},
        )

    def test_framebuffer_diagnostics_preserve_legacy_and_execute_real_abi(self):
        from armport.sr_marshal import _marshal_calls_c, _GL_FRAMEBUFFER_CALLS
        old = build_marshal_plan(self.ledger, self.thunks)
        new = build_marshal_plan(self.ledger, self.thunks, framebuffer_trace=True)
        self.assertNotIn('framebuffer_trace', old)
        self.assertEqual(old, build_marshal_plan(self.ledger, self.thunks))
        self.assertLessEqual(_GL_FRAMEBUFFER_CALLS, {e['symbol'] for e in new['operations']})
        malformed = copy.deepcopy(self.ledger)
        entry = next(e for e in malformed['entries'] if e['symbol'] == 'glTexImage2D')
        entry['parameters'][-1]['class'] = 'int32'
        with self.assertRaisesRegex(InputError, 'diagnostic ABI differs'):
            build_marshal_plan(malformed, self.thunks, framebuffer_trace=True)
        selected = [e for e in self.ledger['entries'] if e['kind'] == 'import' and
                    e['symbol'] in {'glTexImage2D', 'glFramebufferTexture2D'}]
        source = _marshal_calls_c('independent', selected, framebuffer_trace=True)
        self.assertNotIn('glGetError', source)
        harness = r'''
#include "sr_marshal.h"
#include <assert.h>
#include <errno.h>
#include <string.h>
static unsigned char memory[1024];
static unsigned calls, probes; static int synced=0x12345;
int sr_rt_window_readable(uint32_t a,uint32_t n) { return a <= 1024 && n <= 1024-a; }
void *sr_rt_marshal_guest_pointer(struct sr_marshal_frame *f,uint32_t a,int w,int s) {
 (void)w;(void)s; if (!a) return 0;
 if (!sr_rt_window_readable(a,1)) { f->status=SR_TRAP_WINDOW_RANGE; return 0; }
 return f->window+a;
}
int sr_rt_capture_host_errno(void) { return errno; }
void sr_rt_marshal_sync_errno(struct sr_marshal_frame *f,int e) { (void)f;synced=e; }
uint32_t glCheckFramebufferStatus(uint32_t t) {
 assert(t==0x8d40); ++probes; errno=EDOM; return 0x8cd6;
}
void glTexImage2D(uint32_t t,int32_t l,int32_t i,int32_t w,int32_t h,int32_t b,
 uint32_t fmt,uint32_t type,const void *p) {
 assert(t==0x0de1 && l==-1 && i==0x1907 && w==512 && h==256 && b==0);
 assert(fmt==0x1907 && type==0x8363 && (p==memory+600 || p==0));
 ++calls; errno=EAGAIN;
}
void glFramebufferTexture2D(uint32_t t,uint32_t a,uint32_t tt,uint32_t tex,int32_t l) {
 assert(t==0x8d40 && a==0x8ce0 && tt==0x0de1 && tex==0xfedcba98 && l==-3);
 ++calls; errno=EINTR;
}
void sr_marshal_hostcall_glTexImage2D(struct sr_marshal_frame *);
void sr_marshal_hostcall_glFramebufferTexture2D(struct sr_marshal_frame *);
int main(void) {
 struct sr_marshal_frame f={.core={0x0de1,UINT32_MAX,0x1907,512},.guest_sp=128,.window=memory};
 uint32_t stack[]={256,0,0x1907,0x8363,600}; memcpy(memory+128,stack,sizeof(stack));
 sr_marshal_hostcall_glTexImage2D(&f); assert(!f.status && calls==1 && probes==1 && synced==0x12345 && errno==EAGAIN);
 stack[4]=0; memcpy(memory+128,stack,sizeof(stack));
 sr_marshal_hostcall_glTexImage2D(&f); assert(calls==2 && probes==2);
 f.guest_sp=1022; sr_marshal_hostcall_glTexImage2D(&f);
 assert(f.status && calls==2 && probes==2);
 f=(struct sr_marshal_frame){.core={0x8d40,0x8ce0,0x0de1,0xfedcba98},.guest_sp=128,.window=memory};
 stack[0]=(uint32_t)-3; memcpy(memory+128,stack,4);
 sr_marshal_hostcall_glFramebufferTexture2D(&f);
 assert(!f.status && calls==3 && probes==3 && synced==0x12345 && errno==EINTR);
 return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='sr-l2-bridge-') as temporary:
            root = Path(temporary); (root/'calls.c').write_text(source); (root/'test.c').write_text(harness)
            subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-DSR_GL_DIAGNOSTIC_TEST', '-Inative/sr_marshal', '-Inative/sr_runtime',
                str(root/'calls.c'), str(root/'test.c'), '-o', str(root/'gate')], check=True, capture_output=True)
            result = subprocess.run([str(root/'gate')], check=True, capture_output=True, text=True)
            # An importer with no GL calls (the real FMOD shape) must still
            # compile with diagnostics enabled and -Werror. No unused TLS state.
            nongl = next(e for e in self.ledger['entries'] if e['symbol'] == 'clock_gettime')
            (root/'nongl.c').write_text(_marshal_calls_c('nongl', [nongl], framebuffer_trace=True))
            subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-DSR_GL_DIAGNOSTIC_TEST', '-Inative/sr_marshal', '-Inative/sr_runtime',
                '-c', str(root/'nongl.c'), '-o', str(root/'nongl.o')], check=True, capture_output=True)
        rows = result.stdout.splitlines()
        self.assertEqual(len(rows), 3)
        self.assertIn('seq=1', rows[0]); self.assertIn('seq=3', rows[2])
        self.assertIn('guest=00000de1,ffffffff,00001907,00000200,00000100,00000000,00001907,00008363,00000258', rows[0])
        self.assertIn('host=0000000000000de1,00000000ffffffff', rows[0])
        self.assertIn('check_status=00008cd6', rows[0])
        self.assertIn('guest=00008d40,00008ce0,00000de1,fedcba98,fffffffd', rows[2])

    def test_pointer_slot_contract_preserves_old_plan_and_executes_conversions(self) -> None:
        previous = build_marshal_plan(self.ledger, self.thunks)
        plan = build_marshal_plan(self.ledger, self.thunks, pointer_slots=True)
        self.assertNotIn("pointer_slots", previous)
        self.assertEqual(build_marshal_plan(self.ledger, self.thunks), previous)
        old_symbols = {item["symbol"] for item in previous["operations"]}
        new_symbols = {item["symbol"] for item in plan["operations"]} - old_symbols
        self.assertEqual(new_symbols, {"ALooper_pollAll", "strtod", "strtok_r", "strtoll"})
        for value in (False, "true"):
            changed = copy.deepcopy(plan); changed["pointer_slots"] = value
            with self.assertRaisesRegex(InputError, "invalid pointer-slot contract"):
                validate_marshal_plan(changed)
        selected = [item for item in self.ledger["entries"] if item["kind"] == "import"
                    and item["symbol"] in new_symbols]
        with tempfile.TemporaryDirectory(prefix="sr-d4-pointer-") as temporary:
            report = run_sr_marshal_linux_gate(Path(temporary), pointer_entries=selected)
            kit = Path(temporary) / "kit"
            generated = generate_marshal_kit(LEDGER, THUNK_KIT, kit, pointer_slots=True)
            self.assertEqual((kit / "thunk-plan.json").read_bytes(), THUNKS.read_bytes())
            self.assertEqual(generated, plan)
            compiled = compile_marshal_kit(kit)
        self.assertEqual(report["decision"], "PASS")
        self.assertIn("pointer_slot_bridge", report["families"])
        self.assertEqual(compiled["decision"], "PASS")

    def test_error_strings_preserve_old_plans_and_independent_libc_text(self) -> None:
        old = build_marshal_plan(self.ledger, self.thunks, pointer_slots=True)
        new = build_marshal_plan(self.ledger, self.thunks, pointer_slots=True, error_strings=True)
        self.assertNotIn('error_strings', old)
        self.assertEqual(new['summary']['per_importer_slots'], old['summary']['per_importer_slots'] + 1)
        self.assertEqual({r['symbol'] for r in new['operations']} - {r['symbol'] for r in old['operations']}, {'strerror'})
        for value in (False, 'true'):
            changed = copy.deepcopy(new); changed['error_strings'] = value
            with self.assertRaisesRegex(InputError, 'invalid error-string contract'):
                validate_marshal_plan(changed)
        entries = [r for r in self.ledger['entries'] if r['kind']=='import' and r['symbol']=='strerror']
        with tempfile.TemporaryDirectory() as temporary:
            result=run_sr_marshal_linux_gate(Path(temporary), error_entries=entries)
        self.assertEqual(result['decision'], 'PASS')
        self.assertIn('error_string_bridge',result['families'])

    def test_direct_lp64_result_without_width_adapter_fails_closed(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        entry = next(item for item in ledger["entries"] if item["symbol"] == "ftell")
        entry["boundary_class"] = "HLE_DIRECT"
        entry["parameters"] = [{"class": "gptr(inout,prototype_object)", "name": "p0"}]
        entry["return_class"] = "int32"
        with self.assertRaisesRegex(InputError, "SR_D4_WIDTH_RESULT: ftell"):
            build_marshal_plan(ledger, self.thunks)

    def test_file_views_preserve_old_identity_and_real_stdio_behavior(self) -> None:
        old = build_marshal_plan(self.ledger, self.thunks, pointer_slots=True, error_strings=True)
        new = build_marshal_plan(self.ledger, self.thunks, pointer_slots=True,
                                 error_strings=True, file_views=True)
        self.assertNotIn('file_views', old)
        self.assertEqual(new['summary'], old['summary'])
        self.assertEqual(new['file_views'], 'bionic_ilp32_descriptor_status_v1')
        self.assertEqual(old, build_marshal_plan(self.ledger, self.thunks,
                                                pointer_slots=True, error_strings=True))
        for value in (False, True, 'lp64'):
            changed = copy.deepcopy(new); changed['file_views'] = value
            with self.assertRaisesRegex(InputError, 'invalid FILE view contract'):
                validate_marshal_plan(changed)
        symbols = {'fopen','fdopen','fclose','fseek','fgetc','fputs'}
        entries = [r for r in self.ledger['entries'] if r['kind']=='import' and r['symbol'] in symbols]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = run_sr_marshal_linux_gate(root/'gate', file_entries=entries)
            kit = root/'kit'; generate_marshal_kit(LEDGER, THUNK_KIT, kit, file_views=True)
            self.assertEqual((kit/'thunk-plan.json').read_bytes(), THUNKS.read_bytes())
            self.assertIn('sr_rt_marshal_file_prebind(window, sr_data_sf)',
                          (kit/'sr_boundary_data.c').read_text())
            self.assertIn('sr_rt_marshal_file_create', (kit/'libMBExpMobile_so/sr_marshal_calls.c').read_text())
            compiled = compile_marshal_kit(kit)
        self.assertEqual(result['decision'], 'PASS')
        self.assertIn('bionic_file_view_bridge', result['families'])
        self.assertEqual(compiled['decision'], 'PASS')

    def test_shader_sources_preserve_old_plan_and_convert_native_arrays(self) -> None:
        old = build_marshal_plan(self.ledger,self.thunks,pointer_slots=True,error_strings=True,file_views=True)
        new = build_marshal_plan(self.ledger,self.thunks,pointer_slots=True,error_strings=True,
                                 file_views=True,shader_sources=True)
        self.assertNotIn('shader_sources',old)
        self.assertEqual(new['summary']['per_importer_slots'],old['summary']['per_importer_slots']+1)
        self.assertEqual({r['symbol'] for r in new['operations']}-{r['symbol'] for r in old['operations']},{'glShaderSource'})
        for value in (False,'true'):
            changed=copy.deepcopy(new);changed['shader_sources']=value
            with self.assertRaisesRegex(InputError,'invalid shader-source contract'):
                validate_marshal_plan(changed)
        ledger=copy.deepcopy(self.ledger)
        entry=next(r for r in ledger['entries'] if r['symbol']=='glShaderSource')
        entry['parameters'][2]['class']='gptr(out,prototype_object)'
        with self.assertRaisesRegex(InputError,'array ABI differs'):
            build_marshal_plan(ledger,self.thunks,shader_sources=True)
        entries=[r for r in self.ledger['entries'] if r['kind']=='import' and r['symbol']=='glShaderSource']
        with tempfile.TemporaryDirectory() as temporary:
            report=run_sr_marshal_linux_gate(Path(temporary),shader_entries=entries)
        self.assertEqual(report['decision'],'PASS')
        self.assertIn('shader_string_array_bridge',report['families'])

    def test_caller_scoped_special_imports_use_live_native_got_and_preserve_plans(self):
        import re
        from armport.sr_marshal import (_SPECIAL_OPERATIONS, _marshal_calls_c,
                                       _special_import_body, refresh_special_import_calls)
        entries = [e for e in self.ledger['entries']
                   if e['kind'] == 'import' and e['symbol'] in _SPECIAL_OPERATIONS]
        self.assertEqual({e['symbol'] for e in entries}, set(_SPECIAL_OPERATIONS))
        header = Path('native/sr_marshal/sr_marshal.h').read_text()
        self.assertEqual(set(re.findall(r'X\([A-Z_]+, (\w+)\)', header)), set(_SPECIAL_OPERATIONS))
        native = '\n'.join(Path(p).read_text() for p in (
            'native/sr_marshal/sr_marshal_bridge.c', 'native/sr_hle/sr_hle_core.c',
            'native/sr_hle/sr_hle_thread.c', 'native/sr_hle/sr_hle_width.c'))
        calls = set(re.findall(r'SR_HOST_CALL\((\w+)\)', native))
        calls.update(re.findall(r'sr_hle_import_target\(\s*"(\w+)"', native))
        self.assertEqual(calls, set(_SPECIAL_OPERATIONS))
        plan = build_marshal_plan(self.ledger, self.thunks, shader_sources=True)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_json(root/'marshal-plan.json', plan)
            frozen = (root/'marshal-plan.json').read_bytes()
            for image in self.thunks['libraries']:
                directory = root/'libraries'/image.replace('.', '_')
                directory.mkdir(parents=True)
                selected = {r['symbol'] for r in plan['slots'] if r['image'] == image}
                source = _marshal_calls_c(image, [e for e in entries if e['symbol'] in selected])
                for symbol in selected & set(_SPECIAL_OPERATIONS):
                    operation = _SPECIAL_OPERATIONS[symbol]
                    body = _special_import_body(symbol, operation)
                    legacy = ('__attribute__((visibility("hidden")))\n'
                              f'void sr_marshal_hostcall_{symbol}(struct sr_marshal_frame *f) {{\n'
                              f'  sr_rt_marshal_dispatch(f, {operation});\n}}\n')
                    source = source.replace(body, legacy)
                (directory/'sr_marshal_calls.c').write_text(source)
            count = refresh_special_import_calls(root)
            self.assertEqual(count, sum(r['symbol'] in _SPECIAL_OPERATIONS for r in plan['slots']))
            self.assertEqual(refresh_special_import_calls(root), count)
            self.assertEqual((root/'marshal-plan.json').read_bytes(), frozen)
            path = root/'libraries/libMBExpMobile_so/sr_marshal_calls.c'
            path.write_text(path.read_text().replace(':got:glShaderSource', ':got:wrongSymbol'))
            with self.assertRaisesRegex(InputError, 'unsupported generated body glShaderSource'):
                refresh_special_import_calls(root)
            report = run_sr_marshal_linux_gate(root/'native', caller_entries=entries,
                shader_entries=[e for e in entries if e['symbol'] == 'glShaderSource'])
        self.assertEqual(report['decision'], 'PASS')
        self.assertIn('caller_scoped_special_imports', report['families'])

    def test_gl_buffer_offsets_preserve_old_plan_and_native_context_semantics(self) -> None:
        options = dict(pointer_slots=True, error_strings=True, file_views=True, shader_sources=True)
        old = build_marshal_plan(self.ledger, self.thunks, **options)
        new = build_marshal_plan(self.ledger, self.thunks, **options, gl_buffer_offsets=True)
        self.assertNotIn('gl_buffer_offsets', old)
        self.assertEqual(old, build_marshal_plan(self.ledger, self.thunks, **options))
        self.assertEqual(new['summary']['per_importer_slots'], old['summary']['per_importer_slots'] + 2)
        self.assertEqual({r['symbol'] for r in new['operations']} - {r['symbol'] for r in old['operations']},
                         {'glVertexAttribPointer', 'glDrawElements'})
        for value in (False, True, 'shadow_binding'):
            changed = copy.deepcopy(new); changed['gl_buffer_offsets'] = value
            with self.assertRaisesRegex(InputError, 'invalid GL buffer-offset contract'):
                validate_marshal_plan(changed)
        for symbol in ('glVertexAttribPointer', 'glDrawElements'):
            for near_miss in ('pointer_direction', 'boundary_class', 'prototype'):
                ledger = copy.deepcopy(self.ledger)
                entry = next(r for r in ledger['entries'] if r['kind'] == 'import' and r['symbol'] == symbol)
                if near_miss == 'pointer_direction':
                    entry['parameters'][-1]['class'] = 'gptr(out,prototype_object)'
                elif near_miss == 'boundary_class':
                    entry['boundary_class'] = 'HLE_MARSHAL'
                else:
                    entry['prototype'] = entry['prototype'].replace('const void *', 'void **')
                with self.assertRaisesRegex(InputError, 'pointer/offset ABI differs'):
                    build_marshal_plan(ledger, self.thunks, gl_buffer_offsets=True)
        entries = [r for r in self.ledger['entries'] if r['kind'] == 'import' and
                   r['symbol'] in {'glVertexAttribPointer', 'glDrawElements'}]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = run_sr_marshal_linux_gate(root/'gate', gl_buffer_entries=entries)
            kit = root/'kit'
            generate_marshal_kit(LEDGER, THUNK_KIT, kit, gl_buffer_offsets=True)
            self.assertEqual((kit/'thunk-plan.json').read_bytes(), THUNKS.read_bytes())
            self.assertEqual((kit/'libMBExpMobile_so/sr_thunks.c').read_bytes(),
                             (THUNK_KIT/'libMBExpMobile_so/sr_thunks.c').read_bytes())
            self.assertEqual(compile_marshal_kit(kit)['decision'], 'PASS')
        self.assertEqual(report['decision'], 'PASS')
        self.assertIn('gl_context_buffer_offset_bridge', report['families'])

    def test_plan_rejects_missing_family_slot_and_identity(self) -> None:
        plan = build_marshal_plan(self.ledger, self.thunks)
        changed = copy.deepcopy(plan)
        changed["layout_families"].pop()
        changed["marshal_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "marshal_plan_id"
        })
        with self.assertRaisesRegex(InputError, "family declarations differ"):
            validate_marshal_plan(changed, ledger=self.ledger, thunk_plan=self.thunks)

        changed = copy.deepcopy(plan)
        changed["slots"].pop()
        changed["marshal_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "marshal_plan_id"
        })
        with self.assertRaisesRegex(InputError, "slot coverage differs"):
            validate_marshal_plan(changed, ledger=self.ledger, thunk_plan=self.thunks)

        changed = copy.deepcopy(plan)
        changed["summary"]["symbols"] += 1
        with self.assertRaisesRegex(InputError, "artifact identity differs"):
            validate_marshal_plan(changed)

    def test_overlay_routes_every_d4_slot_without_changing_native_routes(self) -> None:
        plan = build_marshal_plan(self.ledger, self.thunks)
        entries = {item["symbol"]: item for item in self.ledger["entries"]
                   if item["kind"] == "import"}
        mb_symbols = {item["symbol"] for item in plan["slots"]
                      if item["image"] == "libMBExpMobile.so"}
        selected = [entries[item["symbol"]] for item in self.thunks["trampolines"]
                    if item["image"] == "libMBExpMobile.so"]
        assembly = marshal_overlay_assembly(selected, sorted(mb_symbols))
        self.assertEqual(assembly.count("sr_marshal_hostcall_"), len(mb_symbols))
        self.assertIn("sr_rt_hle_dispatch", assembly)
        self.assertIn("SR_DIRECT_THUNK sr_thunk_fopen, sr_marshal_hostcall_fopen", assembly)
        self.assertNotIn("SR_TRAP_THUNK sr_thunk_fopen", assembly)

    def test_linux_roundtrips_and_logical_comparison(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d4-marshal-") as temporary:
            report = run_sr_marshal_linux_gate(Path(temporary))
        self.assertEqual((report["decision"], report["cases"]), ("PASS", 18))
        self.assertIn("logical_object", report["families"])
        self.assertIn("jni_direct_buffer", report["families"])

    def test_generated_overlay_compiles_and_has_one_bridge_owner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d4-kit-") as temporary:
            root = Path(temporary)
            kit = root / "kit"
            plan = generate_marshal_kit(LEDGER, THUNK_KIT, kit)
            self.assertEqual((kit / "thunk-plan.json").read_bytes(), THUNKS.read_bytes())
            compile_report = compile_marshal_kit(kit)
            link_report = run_sr_marshal_linux_link_gate(kit, root / "link")
        self.assertEqual(compile_report["decision"], "PASS")
        self.assertEqual(link_report["bridge_providers"], 1)
        self.assertEqual(link_report["marshal_slots"], plan["summary"]["per_importer_slots"])

    def test_link_audit_uses_generic_declared_owner_and_every_consumer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d4-generic-link-") as temporary:
            root = Path(temporary)
            kit, libraries = root / "kit", root / "libraries"
            kit.mkdir(); libraries.mkdir()
            names = ("engine.so", "audio.so", "platform.so")
            plan = build_marshal_plan(self.ledger, self.thunks)
            plan["slots"] = [{"image": name, "symbol": "pthread_self"} for name in names]
            plan["summary"]["per_importer_slots"] = len(names)
            plan["marshal_plan_id"] = stable_digest({
                key: value for key, value in plan.items() if key != "marshal_plan_id"})
            write_json(kit / "marshal-plan.json", plan)

            def profile(owner):
                return {"schema": "armport_sr_product_v1", "runtime_owner": owner,
                    "boundary_owner": owner, "boundary_base": 0x70000000,
                    "lookup_owners": [], "libraries": [{"name": name, "tag": f"owner_{i}",
                        "dependencies": [] if name == owner else [owner], "android_libraries": []}
                        for i, name in enumerate(names)],
                    "images": [{"name": f"image_{i}", "owner": name, "guest_base": (i + 1) * 65536}
                               for i, name in enumerate(names)]}

            def link(name, text):
                source = root / (name + ".c")
                source.write_text(text)
                subprocess.run(["gcc", "-shared", "-nostdlib", "-fno-builtin", str(source),
                                "-Wl,-z,max-page-size=16384", "-o", str(libraries / name)],
                               check=True, capture_output=True)

            # The runtime is deliberately the last alphabetic owner, not a product name.
            link("platform.so", "void sr_rt_marshal_wide_in(void) {}")
            for name in names[:2]:
                link(name, "extern void sr_rt_marshal_wide_in(void); "
                           "void invoke(void) { sr_rt_marshal_wide_in(); }")
            report = audit_sr_marshal_linkage(kit, libraries, root / "pass.json",
                                              target="linux-aarch64", product=profile("platform.so"))
            self.assertEqual((report["libraries"], report["bridge_providers"],
                              report["importer_bridge_plt"]), (3, 1, 2))
            with self.assertRaisesRegex(InputError, "ownership or visibility"):
                audit_sr_marshal_linkage(kit, libraries, root / "wrong-owner.json",
                                        target="linux-aarch64", product=profile("engine.so"))
            self.assertFalse((root / "wrong-owner.json").exists())
            link("audio.so", "void invoke(void) {}")
            with self.assertRaisesRegex(InputError, "ownership or visibility"):
                audit_sr_marshal_linkage(kit, libraries, root / "missing-consumer.json",
                                        target="linux-aarch64", product=profile("platform.so"))
            self.assertFalse((root / "missing-consumer.json").exists())


if __name__ == "__main__":
    unittest.main()
