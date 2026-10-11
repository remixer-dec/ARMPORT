"""Real record-only controller, lifecycle wire records and drained finalization."""
import platform
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_module import _tree_identity
from armport.sr_diagnostic_product import (integrate_record_only, refresh_record_only,
    render_record_contracts, _render_record_contracts, audit_record_metadata)
from armport.sr_replay import read_trace
from armport.sr_replay_payloads import materialize_payloads
from tests.fixtures.sr_replay_fixture import meta, plan

ROOT = Path(__file__).resolve().parents[1]


class SrRecordIntegrationTests(unittest.TestCase):
    def test_old_native_base_without_lifecycle_hooks_rejects_before_copy(self):
        with tempfile.TemporaryDirectory(prefix='sr-record-integration-') as temporary:
            root = Path(temporary)
            kit = root/'kit'; (kit/'runtime').mkdir(parents=True)
            write_json(kit/'manifest.json', dict(build_configuration='diagnostic',
                                               native_boundary=True, diagnostic_context=True))
            item = meta(0, 'getpid', [])
            item.update(image_mask=1, timestamp=False, sample_limit=0)
            trace_plan = root/'plan.json'; write_json(trace_plan, plan([item]))
            for bridge in ('/* old base */',
                           'sr_rt_trace_record_activity(UINT32_C(0xffffffff));'):
                (kit/'runtime/sr_export_bridge.c').write_text(bridge)
                with self.assertRaisesRegex(InputError, 'regenerate native diagnostic base'):
                    integrate_record_only(kit, trace_plan, root/'output')
                self.assertFalse((root/'output').exists())

    def test_refresh_preserves_base_identity_and_shares_only_immutable_inputs(self):
        with tempfile.TemporaryDirectory(prefix='sr-record-refresh-') as temporary:
            root = Path(temporary); kit = root/'kit'
            (kit/'runtime').mkdir(parents=True); (kit/'include').mkdir()
            library = kit/'libraries/libfixture_so'; library.mkdir(parents=True)
            for name in ('translated.o', 'tables.o', 'tables.S'):
                (library/name).write_bytes(b'immutable fixture bytes')
            item = meta(0, 'getpid', [])
            void = meta(1, 'supplied_effect', ['int32'], 'void')
            for m in (item, void):
                m.update(image_mask=1, images=['libfixture.so'], timestamp=False, sample_limit=0)
            source_plan = plan([item, void]); write_json(kit/'trace-plan.json', source_plan)
            legacy = _render_record_contracts(source_plan, legacy_void_words=True)
            (kit/'runtime/sr_e2_record_contracts.c').write_text(legacy)
            (library/'sr_e2_calls.c').write_text(
                'static const struct sr_e2_meta meta_getpid = {\n  0, "getpid", 0, 1, 1\n};\n'
                'static const struct sr_e2_meta meta_supplied_effect = {\n  1, "supplied_effect", 1, 0, 0\n};\n')
            (kit/'runtime/sr_export_bridge.c').write_text('/* old bridge */')
            write_json(kit/'record-only-integration.json', dict(decision='GENERATED',replay_imports=0,
                                                              reference_rows=0,instrumented_slots=2))
            manifest = dict(schema='armport_sr_c5_link_kit_v1', build_configuration='diagnostic',
                diagnostic_context=True, diagnostic_record_only=True,libraries={'libfixture.so':{}})
            manifest['artifact_identity'] = _tree_identity(kit, exclude=('manifest.json',))
            write_json(kit/'manifest.json', manifest)
            before = (kit/'manifest.json').read_bytes()
            report = refresh_record_only(kit, root/'out')
            self.assertEqual(report['translated_objects'], 'PRESERVED')
            self.assertEqual(report['capture_metadata_repair'], 'VOID_RESULT_EXTENT')
            self.assertEqual(report['metadata_admission'], dict(decision='PASS',imports=2,
                                                                instrumented_slots=2,void_slots=1))
            self.assertEqual((kit/'runtime/sr_e2_record_contracts.c').read_text(), legacy)
            self.assertEqual((root/'out/runtime/sr_e2_record_contracts.c').read_text(),
                             render_record_contracts(source_plan))
            self.assertEqual(report['immutable_shared_bytes'], 3*len(b'immutable fixture bytes'))
            self.assertEqual((kit/'manifest.json').read_bytes(), before)
            self.assertEqual(_tree_identity(kit, exclude=('manifest.json',)), manifest['artifact_identity'])
            self.assertEqual(read_json(root/'out/manifest.json')['artifact_identity'],
                             _tree_identity(root/'out', exclude=('manifest.json',)))
            self.assertEqual((library/'translated.o').stat().st_ino,
                             (root/'out/libraries/libfixture_so/translated.o').stat().st_ino)
            self.assertNotEqual((kit/'runtime/sr_export_bridge.c').stat().st_ino,
                                (root/'out/runtime/sr_export_bridge.c').stat().st_ino)
            callbacks = root/'out/libraries/libfixture_so/sr_e2_calls.c'
            callbacks.write_text(callbacks.read_text().replace('"getpid", 0, 1, 1', '"getpid", 0, 0, 1'))
            with self.assertRaisesRegex(InputError, 'callback contract differs: getpid'):
                audit_record_metadata(root/'out')
            (kit/'runtime/sr_export_bridge.c').write_text('/* changed accepted input */')
            with self.assertRaisesRegex(InputError, 'immutable record-only base'):
                refresh_record_only(kit, root/'rejected')
            self.assertFalse((root/'rejected').exists())


DRIVER = r'''
#include "sr_e2_recorder.h"
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
extern int sr_rt_trace_record_open_session(const char *,const char *);
extern int sr_rt_trace_record_activity(uint32_t);
extern const struct sr_e2_cursor_import sr_e2_record_imports[];
static uint8_t window[4096];
static _Thread_local struct sr_thread_context ctx;
static sem_t entered,release_call;
static int blocking;
static unsigned context_maps;
void *sr_rt_window_base(void){return window;}
struct sr_thread_context *sr_rt_thread_context_current(void){return &ctx;}
int sr_rt_window_readable(uint32_t a,uint32_t n){return a>=4 && a<=sizeof(window) && n<=sizeof(window)-a;}
int sr_rt_window_writable(uint32_t a,uint32_t n){return sr_rt_window_readable(a,n);}
uint32_t sr_rt_host_to_guest(const void *p){++context_maps;return (uintptr_t)p==0x100 ? 0x1010:0;}
static void live(struct sr_e2_frame *f){
 if(blocking && ctx.thread_ordinal==2){sem_post(&entered);sem_wait(&release_call);}
 f->result[0]=f->core[0]+1;
}
static int invoke(void){
 struct sr_e2_frame f={.core={7},.context=&ctx,.window=window};
 sr_rt_trace_invoke(&f,&sr_e2_record_imports[0].meta,0x104,0x1004,0,live);
 return f.status || f.result[0]!=8;
}
static void *worker(void *x){(void)x;ctx.thread_ordinal=2;ctx.errno_slot_address=68;return (void *)(uintptr_t)invoke();}
int main(int argc,char **argv){
 if(argc!=4)return 1;
 ctx.thread_ordinal=1;ctx.errno_slot_address=64;
 if(sr_rt_trace_record_open_session(argv[1],argv[2]))return 2;
 /* Constructor-shaped calls execute with real results but neither record nor
    unwind. Two calls ensure this is a scope rule, not a one-call exception. */
 if(invoke() || invoke() || context_maps)return 10;
 errno=37;
 if(sr_rt_trace_record_activity(UINT32_MAX) || errno!=37)return 3;
 pthread_t child;blocking=!strcmp(argv[3],"blocked");
 if(blocking){sem_init(&entered,0,0);sem_init(&release_call,0,0);pthread_create(&child,NULL,worker,NULL);sem_wait(&entered);}
 else if(invoke())return 4;
 if(sr_rt_trace_record_activity(UINT32_MAX-1))return 5;
 puts("READY");fflush(stdout);
 if(getchar()==EOF)return 6;
 if(blocking){void *result;sem_post(&release_call);pthread_join(child,&result);if(result)return 7;}
 puts("DRAINED");fflush(stdout);
 if(getchar()==EOF)return 8;
 unsigned maps=context_maps;
 if(invoke() || invoke() || maps!=context_maps)return 9;
 return 0;
}
'''


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('gcc'), 'native AArch64 required')
class SrRecordControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-record-controller-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        item = meta(0, 'observe', ['int32']); item.update(image_mask=1, timestamp=False, sample_limit=0)
        cls.plan = plan([item])
        (cls.root/'contracts.c').write_text(render_record_contracts(cls.plan))
        (cls.root/'driver.c').write_text(DRIVER)
        native = ROOT/'native/sr_trace'
        sources = ['sr_e2_trace.c', 'sr_e2_cursor.c', 'sr_e2_recorder.c', 'sr_e1_observe.c',
                   'sr_e2_payload_capture.c', 'sr_e2_report.c', 'sr_e2_record_only.c']
        cls.binary = cls.root/'controller'
        result = subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            '-DSR_E2_TRACE_REQUIRED', '-DSR_E2_RECORD_ONLY_NO_AUTO', '-I', str(native),
            '-I', str(ROOT/'native/sr_runtime'), *[str(native/n) for n in sources],
            str(cls.root/'contracts.c'), str(cls.root/'driver.c'), '-o', str(cls.binary)], capture_output=True, text=True)
        if result.returncode: raise AssertionError(result.stderr)
        cls.client = cls.root/'control-client'
        result = subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            str(native/'sr_record_control.c'), '-o', str(cls.client)], capture_output=True, text=True)
        if result.returncode: raise AssertionError(result.stderr)

    def start(self, mode):
        self.session = uuid.uuid4().hex
        self.directory = self.root/self.session; self.directory.mkdir()
        self.process = subprocess.Popen([str(self.binary), str(self.directory), self.session, mode],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            if self.process.poll() is None: self.process.kill()
            self.process.communicate(timeout=5)
        self.addCleanup(cleanup)
        self.assertEqual(self.process.stdout.readline().strip(), 'READY')

    def command(self, command):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(15); s.connect('\0armport-sr-'+self.session)
            s.sendall(command.encode()+b'\n')
            return s.recv(100).decode()

    def finish(self):
        self.process.stdin.write('x\n'); self.process.stdin.flush()
        self.assertEqual(self.process.wait(timeout=5), 0, self.process.stderr.read())
        rows = read_trace(self.directory/'calls.trace', self.plan)
        materialize_payloads(self.directory/'outputs.payload', self.plan, self.directory/'calls.trace', self.directory/'payload.json')
        self.assertEqual([r['name'] for r in rows if r['kind']=='event'],
                         ['onCreate.enter', 'onCreate.exit', 'capture.mark', 'capture.mark'])
        self.assertEqual(sum(r['kind']=='call' for r in rows), 1)
        return rows

    def test_lifecycle_marks_finalization_and_live_passthrough_after_freeze(self):
        self.start('normal')
        client = subprocess.run([str(self.client), self.session, 'STATUS'], capture_output=True, text=True, timeout=5)
        self.assertEqual((client.returncode, client.stdout), (0, 'OK RECORDING\n'))
        self.assertEqual(self.command('MARK 7'), 'OK\n')
        self.assertEqual(self.command('MARK -1'), 'ERR COMMAND\n')
        self.assertEqual(self.command('FREEZE'), 'OK FROZEN\n')
        self.assertEqual(self.command('FREEZE'), 'OK FROZEN\n')
        self.assertEqual(self.command('MARK 8'), 'ERR STATE\n')
        self.process.stdin.write('r'); self.process.stdin.flush()
        self.assertEqual(self.process.stdout.readline().strip(), 'DRAINED')
        self.finish()

    def test_declared_entry_seed_sets_host_and_guest_errno_and_invalid_slot_rejects(self):
        native=ROOT/'native/sr_trace'
        seed_plan=dict(self.plan,replay_capture={'entry_errno_seed':233})
        contracts=self.root/'seed-contracts.c'; contracts.write_text(render_record_contracts(seed_plan))
        driver=self.root/'seed-driver.c'
        original='if(sr_rt_trace_record_activity(UINT32_MAX) || errno!=37)return 3;'
        replacement='''if(!strcmp(argv[3],"bad-seed")){
 ctx.errno_slot_address=4094;
 if(sr_rt_trace_record_activity(UINT32_MAX)!=-1 || errno!=37)return 31;
 return 0;
 }
 if(sr_rt_trace_record_activity(UINT32_MAX) || errno!=233)return 3;
 int32_t guest_errno;memcpy(&guest_errno,window+64,4);if(guest_errno!=233)return 32;'''
        self.assertIn(original,DRIVER); driver.write_text(DRIVER.replace(original,replacement))
        binary=self.root/'seed-controller'
        sources=['sr_e2_trace.c','sr_e2_cursor.c','sr_e2_recorder.c','sr_e1_observe.c',
                 'sr_e2_payload_capture.c','sr_e2_report.c','sr_e2_record_only.c']
        result=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pthread',
            '-DSR_E2_TRACE_REQUIRED','-DSR_E2_RECORD_ONLY_NO_AUTO','-I',str(native),
            '-I',str(ROOT/'native/sr_runtime'),*[str(native/n) for n in sources],
            str(contracts),str(driver),'-o',str(binary)],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.binary=binary
        self.start('normal')
        self.assertEqual(self.command('MARK 7'),'OK\n'); self.assertEqual(self.command('FREEZE'),'OK FROZEN\n')
        self.process.stdin.write('r');self.process.stdin.flush()
        self.assertEqual(self.process.stdout.readline().strip(),'DRAINED')
        rows=self.finish();self.assertEqual(rows[0]['result'][0],233)
        session=uuid.uuid4().hex; directory=self.root/session;directory.mkdir()
        result=subprocess.run([str(binary),str(directory),session,'bad-seed'],capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_freeze_waits_for_pending_call_and_retains_its_result(self):
        self.start('blocked')
        self.assertEqual(self.command('MARK 7'), 'OK\n')
        result = []
        thread = threading.Thread(target=lambda: result.append(self.command('FREEZE')))
        thread.start()
        thread.join(timeout=0.1)
        self.assertTrue(thread.is_alive(), 'freeze returned before the pending call completed')
        self.process.stdin.write('r'); self.process.stdin.flush()
        self.assertEqual(self.process.stdout.readline().strip(), 'DRAINED')
        thread.join(timeout=15); self.assertFalse(thread.is_alive())
        self.assertEqual(result, ['OK FROZEN\n'])
        rows = self.finish()
        self.assertEqual(next(r['result'][0] for r in rows if r['kind']=='call'), 8)

    def test_killed_prefix_cannot_materialize_complete_payloads(self):
        self.start('normal'); self.process.kill(); self.process.wait(timeout=5)
        with self.assertRaises(Exception):
            materialize_payloads(self.directory/'outputs.payload', self.plan, self.directory/'calls.trace', self.directory/'bad.json')

    def test_freeze_timeout_preserves_rejected_capture(self):
        self.start('blocked')
        self.assertEqual(self.command('FREEZE'), 'ERR CAPTURE\n')
        self.assertEqual(self.command('STATUS'), 'ERR CAPTURE\n')
        with self.assertRaises(Exception):
            materialize_payloads(self.directory/'outputs.payload', self.plan, self.directory/'calls.trace', self.directory/'bad.json')
