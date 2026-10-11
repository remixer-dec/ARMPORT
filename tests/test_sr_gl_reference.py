from __future__ import annotations
import json
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from armport.io import stable_digest
from armport.sr_gl_reference import HEADER, ROW, SYMBOLS, COUNTS, QUERIES, inspect_gl_diagnostic, write_gl_diagnostic_kit, analyze_gl_resources
from armport.sr_trace import TraceError, load_trace_plan
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'armport-workspace/runs/sr-verify-v1-plain-20261007-v1/kit-payload'
IMAGES=ROOT/'armport-workspace/runs/sr-c4-eh-20261001-v1/inputs'
spec=importlib.util.spec_from_file_location('gl_control',ROOT/'tools/sr_reference_control.py')
control=importlib.util.module_from_spec(spec);spec.loader.exec_module(control)

class SrGlReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/'armport-workspace');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.plan={'boundary_ledger_id':'00'*32}
    def capture(self, rows):
        p=self.root/'capture.gl';p.write_bytes(HEADER.pack(b'SRE1GL1\0',bytes(32),1,ROW.size)+b''.join(rows));return p
    def row(self, symbol=1, sequence=0, **changes):
        values=dict(symbol=symbol,thread=1,sequence=sequence,timestamp=3,context=42,nwords=COUNTS[symbol-1],result=0,err=37,phase=2,
                    words=[0]*9,status=0x8cd5 if symbol in QUERIES else 0,diagnostic=int(symbol in QUERIES))
        values.update(changes)
        v=values
        return ROW.pack(v['symbol'],v['thread'],v['sequence'],v['timestamp'],v['context'],v['nwords'],v['result'],v['err'],v['phase'],*v['words'],v['status'],v['diagnostic'])
    def test_native_queries_original_argument_preservation_errno_and_bounds(self):
        binary=self.root/'native'
        result=subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-I'+str(ROOT/'native/sr_trace'),
            str(ROOT/'native/sr_trace/sr_e1_gl_diagnostic.c'),str(ROOT/'native/sr_trace/tests/e1_gl_diagnostic_tests.c'),'-o',str(binary)],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        result=subprocess.run([str(binary),str(self.root/'native.gl')],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
    def test_strict_reader_reports_calls_statuses_and_never_promotes(self):
        r=inspect_gl_diagnostic(self.capture([self.row(i,i) for i in range(1,13)]),self.plan)
        self.assertEqual(r['calls'],12);self.assertEqual(r['post_status_counts'],{'0x8cd5':7})
        self.assertEqual(r['classification'],'NOT_RUN');self.assertEqual(r['promotion'],'NONE')
    def test_reader_rejects_invalid_query_layout_result_sequence_and_truncation(self):
        for changes in ({'nwords':1},{'diagnostic':0},{'result':5},{'thread':0},{'timestamp':0},{'words':[0]*8+[1]}):
            with self.subTest(changes=changes),self.assertRaises(TraceError):
                inspect_gl_diagnostic(self.capture([self.row(**changes)]),self.plan)
        with self.assertRaises(TraceError):inspect_gl_diagnostic(self.capture([self.row(),self.row()]),self.plan)
        p=self.capture([self.row()]);p.write_bytes(p.read_bytes()[:-1])
        with self.assertRaises(TraceError):inspect_gl_diagnostic(p,self.plan)
        p=self.capture([]);p.write_bytes(p.read_bytes().replace(b'SRE1GL1',b'SRE1GL2'))
        with self.assertRaises(TraceError):inspect_gl_diagnostic(p,self.plan)
    @unittest.skipUnless(BASE.exists() and IMAGES.exists(),'real frozen V1 inputs unavailable')
    def test_diagnostic_kit_preserves_trace_plan_and_predeclares_original_relocations(self):
        out=self.root/'kit'
        r=write_gl_diagnostic_kit(BASE,{n:IMAGES/n for n in ('libMBExpMobile.so','libfmodex.so')},out)
        self.assertGreaterEqual(r['expected_extra_relocations'],11)
        for n in ('trace-plan.json','sr_e1_generated.S'):self.assertEqual((out/n).read_bytes(),(BASE/n).read_bytes())
        self.assertTrue((out/'sr_e1_generated.c').read_bytes().startswith((BASE/'sr_e1_generated.c').read_bytes()))
        self.assertEqual(load_trace_plan(out/'trace-plan.json')['trace_plan_id'],load_trace_plan(BASE/'trace-plan.json')['trace_plan_id'])
        with self.assertRaises(FileExistsError):write_gl_diagnostic_kit(BASE,{n:IMAGES/n for n in ('libMBExpMobile.so','libfmodex.so')},out)
    @unittest.skipUnless(BASE.exists() and IMAGES.exists(),'real frozen V1 inputs unavailable')
    def test_unsupported_near_miss_metadata_is_rejected_before_emission(self):
        base=self.root/'base';base.mkdir()
        p=json.loads((BASE/'trace-plan.json').read_text())
        item=next(i for i in p['imports'] if i['symbol']=='glTexImage2D');item['parameters'][8]['width']=2
        p['trace_plan_id']=stable_digest({k:v for k,v in p.items() if k!='trace_plan_id'})
        (base/'trace-plan.json').write_text(json.dumps(p))
        with self.assertRaises(TraceError):write_gl_diagnostic_kit(base,{n:IMAGES/n for n in ('libMBExpMobile.so','libfmodex.so')},self.root/'reject')
        self.assertFalse((self.root/'reject').exists())

    def test_gl_transfer_requires_finalization_and_constant_total_preserves_rejected_prefix(self):
        content=self.capture([self.row()]).read_bytes()
        class Client:
            complete=True
            changed=False
            def request(client,method,path,body=None):
                if method=='GET':return dict(session_id='one',state='stopped',trace=dict(paused=True,bytes=64),
                    gl_diagnostics=dict(enabled=True,complete=client.complete,capture_errors=0,bytes=len(content)))
                self.assertEqual(body['stream'],'gl')
                start=body['offset'];data=content[start:start+body['length']]
                total=len(content)+(1 if client.changed and start else 0)
                return dict(session_id='one',offset=start,length=len(data),data_hex=data.hex(),total_bytes=total,complete=True,capture_errors=0)
        client=Client();out=self.root/'pulled.gl'
        self.assertEqual(control.pull_trace(client,'one',out,gl_diagnostics=True),len(content))
        self.assertEqual(out.read_bytes(),content)
        client.complete=False
        with self.assertRaises(control.ControlError):control.pull_trace(client,'one',self.root/'unfinalized.gl',gl_diagnostics=True)
        self.assertFalse((self.root/'unfinalized.gl').exists())
        client.complete=True;client.changed=True;prior=control.MAX_CHUNK;control.MAX_CHUNK=64
        try:
            with self.assertRaises(control.ControlError):control.pull_trace(client,'one',self.root/'changed.gl',gl_diagnostics=True)
        finally:control.MAX_CHUNK=prior
        self.assertFalse((self.root/'changed.gl').exists())
        self.assertEqual((self.root/'changed.gl.partial').read_bytes(),content[:64])
    def test_gl_request_is_explicit_and_legacy_start_stays_compatible(self):
        class Client:
            def __init__(client):client.body=None
            def request(client,method,path,body=None):
                client.body=body
                return dict(session_id=body['session_id'],state='running')
        client=Client();control.start_reference(client,'M1')
        self.assertNotIn('gl_diagnostics',client.body)
        control.start_reference(client,'M1',gl_diagnostics=True)
        self.assertIs(client.body['gl_diagnostics'],True)
        with self.assertRaises(control.ControlError):control.pull_trace(client,'one',self.root/'both',payloads=True,gl_diagnostics=True)

    def resource_rows(self, *, texture=77, framebuffer=23, context=42, format=0x1906):
        # Independent GL request: bind texture, configure it, allocate alpha,
        # bind an FBO, attach COLOR_ATTACHMENT0 and observe complete status.
        specs = [(8,[0xde1,texture]),(10,[0xde1,0x2801,0x2601]),
                 (6,[0xde1,0,format,2048,2048,0,format,0x1401,0]),
                 (1,[0x8d40,framebuffer]),(2,[0x8d40,0x8ce0,0xde1,texture,0])]
        return [self.row(symbol,seq,context=context,words=words+[0]*(9-len(words)))
                for seq,(symbol,words) in enumerate(specs)]

    def test_resource_reconstruction_retains_parameters_attachment_order_and_normalizes_ids(self):
        a=analyze_gl_resources(self.capture(self.resource_rows()),self.plan,self.root/'first')
        b=analyze_gl_resources(self.capture(self.resource_rows(texture=991,framebuffer=700,context=555)),self.plan,self.root/'second')
        self.assertEqual(a['decision'],'PASS');self.assertEqual(a['resources'],b['resources'])
        resource=a['resources'][0]
        self.assertEqual(resource['parameters'],[dict(order=2,pname=0x2801,value=0x2601)])
        self.assertEqual(resource['allocations'][0]['pixels_null'],True)
        self.assertEqual(resource['attachment_queries'][0]['status'],0x8cd5)
        rows=[json.loads(line) for line in (self.root/'first/calls.jsonl').read_text().splitlines()]
        self.assertEqual([r['thread_sequence'] for r in rows],list(range(5)))
        self.assertEqual(rows[2]['arguments'][-1],'null');self.assertEqual(rows[4]['errno'],37)
        self.assertEqual(a['classification'],'REFERENCE_ONLY');self.assertEqual(a['promotion'],'NONE')

    def test_resource_near_miss_and_cross_context_attachment_cannot_establish_requested_resource(self):
        a=analyze_gl_resources(self.capture(self.resource_rows(format=0x1908)),self.plan,self.root/'rgba')
        self.assertEqual(a['decision'],'INCOMPLETE')
        self.assertIn('REQUESTED_ALPHA_RESOURCE_NOT_OBSERVED',a['reason_counts'])
        rows=self.resource_rows()[:3]+[self.row(1,3,context=99,words=[0x8d40,23]+[0]*7),
                                      self.row(2,4,context=99,words=[0x8d40,0x8ce0,0xde1,77,0]+[0]*4)]
        a=analyze_gl_resources(self.capture(rows),self.plan,self.root/'cross-context')
        self.assertEqual(a['attached_candidates'],0)
        self.assertIn('REQUESTED_COLOR_ATTACHMENT_NOT_OBSERVED',a['reason_counts'])

    def test_resource_detach_renderbuffer_replacement_and_reallocation_stop_status_attribution(self):
        base=self.resource_rows()
        endings=[[(3,[0x8d40,0x8ce0,0x8d41,99])],
                 [(2,[0x8d40,0x8ce0,0xde1,0,0])],
                 [(6,[0xde1,0,0x1908,2048,2048,0,0x1908,0x1401,0])]]
        for number,specs in enumerate(endings):
            rows=base+[self.row(symbol,5+i,words=words+[0]*(9-len(words))) for i,(symbol,words) in enumerate(specs)]
            rows.append(self.row(1,6,words=[0x8d40,23]+[0]*7,status=0x8cd6))
            result=analyze_gl_resources(self.capture(rows),self.plan,self.root/str(number))
            self.assertEqual(result['resources'][0]['post_status_counts'],{'0x8cd5':1})

    def test_rejected_gl_recovery_keeps_error_contract_and_cannot_use_success_path(self):
        content=self.capture([self.row()]).read_bytes()
        class Client:
            changed=False
            def request(client,method,path,body=None):
                if method=='GET':return dict(session_id='one',state='stopped',trace=dict(paused=True,bytes=64,capture_errors=2),
                    gl_diagnostics=dict(enabled=True,complete=False,capture_errors=3,bytes=len(content)))
                start=body['offset'];data=content[start:start+body['length']]
                return dict(session_id='one',offset=start,length=len(data),data_hex=data.hex(),total_bytes=len(content),complete=False,
                            capture_errors=4 if client.changed and start else 3)
        client=Client();out=self.root/'saved.rejected.gl'
        self.assertEqual(control.pull_rejected_gl(client,'one',out),len(content))
        self.assertEqual(out.read_bytes(),content)
        with self.assertRaises(control.ControlError):control.pull_trace(client,'one',self.root/'accepted.gl',gl_diagnostics=True)
        with self.assertRaises(control.ControlError):control.pull_rejected_gl(client,'one',self.root/'unlabelled.gl')
        client.changed=True;prior=control.MAX_CHUNK;control.MAX_CHUNK=64
        try:
            with self.assertRaises(control.ControlError):control.pull_rejected_gl(client,'one',self.root/'changed.rejected.gl')
        finally:control.MAX_CHUNK=prior
        self.assertEqual((self.root/'changed.rejected.gl.partial').read_bytes(),content[:64])
