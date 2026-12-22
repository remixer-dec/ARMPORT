import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from armport.io import write_json, sha256_file, stable_digest
from armport.sr_replay import compare_traces
from armport.sr_replay_trace import buffer_record, write_trace
from armport.sr_replay_payloads import (RAW_END_MAGIC, RAW_HEADER, RAW_ROW, RAW_ROW_MAGIC,
                                       write_payloads, materialize_payloads, load_payloads)
from armport.sr_replay_reference import prepare_native_reference
from armport.sr_trace import TraceError, write_format_capture_extension, write_replay_capture_kit
from armport.sr_diagnostic_product import _authenticate_format_extension
from armport.errors import InputError
from armport.sr_trace import BufferRule
from armport.sr_variadic import arm32_format_layout, resolve_format_arguments
from tests.fixtures.sr_replay_fixture import meta, plan, record

ROOT = Path(__file__).resolve().parents[1]


class SrVariadicTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        m = meta(0, '__android_log_print', ['int32', 'gptr(in,nul_terminated)',
            'gptr(in,nul_terminated)', 'varargs(c_format_arg_2)'], policy='sample')
        m.update(sample_limit=8, timestamp=False, image_mask=1)
        m['buffers'] = [BufferRule(2,'pre','cstring').as_record()]
        self.base = plan([m]); self.base['summary'] = dict(buffer_rules=1,image_memberships=1,
            relocation_slots=1,interposed_relocation_slots=1)
        self.base['trace_plan_id'] = stable_digest({k:v for k,v in self.base.items() if k!='trace_plan_id'})
        self.path = self.root/'base.json'; write_json(self.path, self.base)
        self.p = write_format_capture_extension(self.path, self.root/'kit', entry_errno_seed=0)
        self.plan_path = self.root/'kit/trace-plan.json'

    def row(self, format=b'%p', values=None):
        classes = [p['class'] for p in self.p['imports'][0]['parameters']]
        words = [[0] for _ in classes]; words[:3] = [[4], [100], [200]]
        for w,v in (values or {3:300}).items(): words[w] = [v]
        r = record('__android_log_print', 0, words=words, classes=classes)
        r['buffers'] = [buffer_record(2, 'pre', format)]
        return r

    def test_extension_preserves_old_bytes_sampling_and_declares_input_seed(self):
        before = sha256_file(self.path)
        self.assertEqual(self.p['imports'][0]['sample_limit'], self.base['imports'][0]['sample_limit'])
        self.assertEqual(self.p['imports'][0]['trace_policy'], self.base['imports'][0]['trace_policy'])
        self.assertEqual(self.p['replay_capture']['entry_errno_seed'], 0)
        self.assertEqual(len(self.p['imports'][0]['parameters']), 24)
        self.assertEqual(sha256_file(self.path), before)
        with self.assertRaises(TraceError):
            write_format_capture_extension(self.path, self.root/'bad', entry_errno_seed=True)
        self.assertFalse((self.root/'bad').exists())

    def test_pointer_scalar_wide_and_star_types_follow_format_and_alignment(self):
        classes, buffers = arm32_format_layout(b'%p %d %llu %.*s', 'printf', 3,
            {3:100, 4:17, 6:18, 7:19, 8:2, 9:500})
        self.assertTrue(classes[3].startswith('gptr(')); self.assertEqual(classes[4], 'int32')
        self.assertEqual(classes[6], 'uint64_lo'); self.assertEqual(classes[7], 'uint64_hi')
        self.assertNotIn(5, classes); self.assertEqual(classes[8], 'int32')
        self.assertEqual(buffers, [(9,'pre')])
        self.assertEqual(arm32_format_layout(b'%% literal', 'printf', 24, {}), ({}, []))

    def test_source_capture_base_must_be_exact_canonical_extension(self):
        source = self.root/'source'
        source_plan = write_replay_capture_kit(self.path, ['__android_log_print'], source)
        extension = self.root/'extension'
        expected = write_format_capture_extension(source/'trace-plan.json', extension, entry_errno_seed=233)
        work = self.root/'admission'; work.mkdir()
        actual = _authenticate_format_extension(self.path, extension/'trace-plan.json',
                                                 source/'trace-plan.json', work)
        self.assertEqual(actual, expected)
        changed = copy.deepcopy(source_plan)
        changed['imports'][0]['return_class'] = 'uint32'
        changed['trace_plan_id'] = stable_digest({k:v for k,v in changed.items() if k!='trace_plan_id'})
        write_json(source/'trace-plan.json', changed)
        rejected = self.root/'rejected'; rejected.mkdir()
        with self.assertRaisesRegex(InputError, 'source base differs'):
            _authenticate_format_extension(self.path, extension/'trace-plan.json',
                                            source/'trace-plan.json', rejected)

    def test_native_reference_accepts_exact_format_extension_payloads(self):
        symbol = '__android_log_print'
        capture = self.root/'capture'
        write_replay_capture_kit(self.path, [symbol], capture)
        extension = self.root/'extension'
        extended = write_format_capture_extension(capture/'trace-plan.json', extension, entry_errno_seed=0)
        trace, raw, payload = (self.root/name for name in ('reference.trace', 'payload.raw', 'payload.json'))
        fmt = b'%p'
        write_trace(trace, extended, [self.row(fmt)])
        raw.write_bytes(
            RAW_HEADER.pack(b'SRE2PAY1', bytes.fromhex(extended['boundary_ledger_id']), 1, 0)
            + RAW_ROW.pack(1, 0, 2, 1, 0, len(fmt), RAW_ROW_MAGIC) + fmt
            + RAW_ROW.pack(0, 0, 0, 0, 0, 0, RAW_END_MAGIC)
        )
        materialize_payloads(raw, extended, trace, payload)
        report = prepare_native_reference(extension/'trace-plan.json', trace, payload, [symbol], self.root/'native')
        self.assertEqual((report['decision'], report['post_buffers'], report['post_bytes']),
                         ('PREPARED_NOT_ADMITTED', 0, 0))
        missing = self.root/'missing.json'
        write_payloads(missing, extended, trace, {})
        with self.assertRaisesRegex(TraceError, 'SR_E2_REFERENCE_PAYLOAD'):
            prepare_native_reference(extension/'trace-plan.json', trace, missing, [symbol], self.root/'rejected')
        self.assertFalse((self.root/'rejected').exists())

    def test_scanf_suppression_scanset_and_all_pointer_widths(self):
        c,b = arm32_format_layout(b'%*d %hhd %hu %lld %lf %3[^]] %2c', 'scanf', 2,
                                  {i:100+4*i for i in range(2,8)})
        self.assertEqual(len(c),6); self.assertTrue(all(v.startswith('gptr(out,') for v in c.values()))
        self.assertEqual(c[2],'gptr(out,format_1_bytes)'); self.assertEqual(c[3],'gptr(out,format_2_bytes)')
        self.assertEqual(c[4],'gptr(out,format_8_bytes)'); self.assertEqual(c[5],'gptr(out,format_8_bytes)')
        self.assertEqual(b,[(i,'post') for i in range(2,8)])

    def test_unsupported_or_missing_formats_arguments_pointees_and_padding_reject(self):
        for fmt in (b'%2$d', b'%n', b'%ls', b'%Lf', b'%ms', b'%', b'%[abc', b'%9999999999d'):
            with self.subTest(fmt=fmt), self.assertRaises(TraceError):
                arm32_format_layout(fmt,'printf',3,{i:1 for i in range(3,24)})
        with self.assertRaisesRegex(TraceError,'consumed argument not captured'):
            arm32_format_layout(b'%d %d','printf',3,{3:1})
        r=self.row(); data={(1,0,2,'pre'):b'%p'}
        with self.assertRaisesRegex(TraceError,'PRE bytes'):
            resolve_format_arguments([r],self.p,{(1,0,2,'pre'):b'%d'})
        changed=copy.deepcopy(r); changed['arguments'][4]['words']=[7]
        with self.assertRaisesRegex(TraceError,'unconsumed'):
            resolve_format_arguments([changed],self.p,data)
        string=self.row(b'%s')
        with self.assertRaisesRegex(TraceError,'pointee'):
            resolve_format_arguments([string],self.p,{(1,0,2,'pre'):b'%s'})

    def compare(self, left, right, format=b'%p'):
        paths=[self.root/n for n in ('left.trace','right.trace','left.json','right.json')]
        for trace,payload,row in [(paths[0],paths[2],left),(paths[1],paths[3],right)]:
            write_trace(trace,self.p,[row]); write_payloads(payload,self.p,trace,{(1,0,2,'pre'):format})
        return compare_traces(self.plan_path,*paths[:2],reference_payload_path=paths[2],candidate_payload_path=paths[3])

    def test_pointer_addresses_can_differ_but_alias_null_errno_and_scalars_stay_strict(self):
        a=self.row(); b=copy.deepcopy(a); b['arguments'][3]['words']=[800]
        self.assertEqual(self.compare(a,b)['decision'],'PASS')
        for trace in self.root.glob('*.trace'): trace.unlink()
        for payload in (self.root/'left.json',self.root/'right.json'): payload.unlink()
        b['arguments'][3]['words']=[200] # aliases existing format pointer only in candidate
        self.assertEqual(self.compare(a,b)['first_divergence']['reason'],'pointer_alias')

    def test_errno_is_never_relaxed_by_format_typing(self):
        a=self.row(); b=copy.deepcopy(a); b['arguments'][3]['words']=[900]; b['errno']=84
        self.assertEqual(self.compare(a,b)['first_divergence']['reason'],'errno')

    def test_scalar_conversion_cannot_be_reclassified_as_pointer(self):
        a=self.row(b'%u'); b=copy.deepcopy(a); b['arguments'][3]['words']=[900]
        self.assertEqual(self.compare(a,b,b'%u')['first_divergence']['reason'],'arguments')

    def test_source_output_mask_requires_authenticated_formats_and_keeps_input_types(self):
        from armport.sr_trace_nondeterminism import build_output_mask, load_output_mask
        a=self.row(); b=copy.deepcopy(a); b['arguments'][3]['words']=[800]
        b['result'][0]=1
        self.compare(a,b)
        traces=[self.root/'left.trace',self.root/'right.trace']; payloads=[self.root/'left.json',self.root/'right.json']
        with self.assertRaisesRegex(TraceError,'source format payloads'):
            build_output_mask(self.plan_path,traces,scenario='M1')
        mask=build_output_mask(self.plan_path,traces,scenario='M1',source_payloads=payloads)
        self.assertEqual(mask['fields']['__android_log_print']['result_words'],[0])
        self.assertFalse(mask['fields']['__android_log_print']['errno'])
        path=self.root/'mask.json'; write_json(path,mask)
        self.assertEqual(load_output_mask(path,self.plan_path,traces[0]),mask['fields'])
        payloads[1].write_text('{}')
        with self.assertRaises(TraceError): load_output_mask(path,self.plan_path,traces[0])

    @unittest.skipUnless(shutil.which('gcc'),'C compiler needed for independent layout checkpoint')
    def test_layout_matches_native_used_and_pointer_masks_on_different_shapes(self):
        code=self.root/'layout.c'; binary=self.root/'layout'
        code.write_text('''#include "sr_e1_variadic.h"
#include <stdio.h>
static int reader(void *unused,unsigned word,uint32_t *v){(void)unused;*v=word+100;return word<24;}
int main(int argc,char **argv){if(argc!=4)return 1;uint32_t words[24]={0};struct sr_e1_variadic_layout l;
if(!sr_e1_format_layout(argv[1],atoi(argv[2]),atoi(argv[3]),reader,0,words,&l))return 2;
printf("%u %u %u\\n",l.used_mask,l.pointer_mask,l.count);return 0;}''')
        subprocess.run(['gcc','-std=c11','-D_GNU_SOURCE','-O2','-Wall','-Wextra','-Werror',
            '-I',str(ROOT/'native/sr_trace'),str(code),'-o',str(binary)],check=True,capture_output=True)
        for fmt,mode,first in [(b'%p %d %llu %.*s','printf',3),(b'%hhd %hu %lld %lf %3s %2c','scanf',2),
                               (b'%*d %u','scanf',5),(b'%f %jd %zu %p','printf',1)]:
            with self.subTest(fmt=fmt):
                classes,buffers=arm32_format_layout(fmt,mode,first,{w:w+100 for w in range(24)})
                actual=subprocess.check_output([str(binary),fmt.decode(),str(1 if mode=='printf' else 2),str(first)],text=True)
                self.assertEqual(tuple(map(int,actual.split())),(sum(1<<w for w in classes),
                    sum(1<<w for w,c in classes.items() if c.startswith('gptr(')),len(buffers)))

    @unittest.skipUnless(shutil.which('gcc'),'C compiler needed')
    def test_native_recorder_freezes_actual_pre_format_bytes_including_empty_format(self):
        native=ROOT/'native/sr_trace'; binary=self.root/'recorder'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pthread','-DSR_E2_TRACE_REQUIRED',
            '-I',str(native),'-I',str(ROOT/'native/sr_runtime'),
            *[str(native/n) for n in ['sr_e2_trace.c','sr_e2_variadic.c','sr_e2_cursor.c','sr_e2_recorder.c',
               'sr_e1_observe.c','sr_e2_payload_capture.c','sr_e2_report.c','tests/e2_format_recorder_tests.c']],
            '-o',str(binary)],check=True,capture_output=True)
        trace,payload,context=[self.root/n for n in ('actual.trace','actual.raw','actual.context')]
        subprocess.run([str(binary),str(trace),str(payload),str(context)],check=True,capture_output=True)
        materialized=self.root/'actual.json'
        self.assertEqual(materialize_payloads(payload,self.p,trace,materialized),dict(decision='PASS',buffers=2,bytes=2))
        from armport.sr_replay_trace import read_trace
        rows=read_trace(trace,self.p); data=load_payloads(materialized,self.p,sha256_file(trace),rows)
        self.assertEqual(data[(1,1,2,'pre')],b'%p'); self.assertEqual(data[(1,2,2,'pre')],b'')
        typed=resolve_format_arguments(rows,self.p,data)
        self.assertTrue(typed[1]['arguments'][3]['class'].startswith('gptr('))
        self.assertTrue(all(a['words']==[0] for a in typed[2]['arguments'][3:]))
        legacy=copy.deepcopy(self.p); del legacy['replay_capture']['pre_format_payloads']
        with self.assertRaisesRegex(TraceError,'coverage'):
            materialize_payloads(payload,legacy,trace,self.root/'legacy.json')
