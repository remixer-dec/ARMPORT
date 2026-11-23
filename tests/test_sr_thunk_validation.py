"""Check generated validation against the original runtime permission contract."""
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_thunkgen import _direct_c
from tests.test_sr_gl_thunks import gl_entry


class SrThunkValidationTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == 'aarch64', 'native boundary execution')
    def test_permissions_strings_stack_blocks_and_errno_revalidation(self):
        entries = [dict(symbol='strlen', boundary_class='HLE_DIRECT', prototype_header='string.h',
                        parameters=[{'class':'gptr(in,nul_terminated)'}],
                        return_class='int32', errno='preserve'), gl_entry('glTexImage2D')]
        entries[1]["parameters"][-1] = {"class": "gptr(in,prototype_object)"}
        full = _direct_c('full', entries).replace('sr_hostcall_', 'sr_full_').replace(
            'sr_thunk_importer_name', 'sr_full_importer_name')
        fast = _direct_c('fast', entries, fast_validation=True)
        self.assertIn('sr_stack_values[5]', fast)
        self.assertNotIn('sr_stack_values', full)
        self.assertIn('memchr(f->window + at,0,span)', fast)
        # Stack arguments for a native GL binding query retain their individual
        # reads, because that query can call mods and mutate their input state.
        from armport.sr_boundary import PROTOTYPES
        p = PROTOTYPES['glVertexAttribPointer']
        entry = dict(symbol='glVertexAttribPointer', boundary_class='HLE_DIRECT',
                     prototype_header=p.header, errno='preserve', return_class='void',
                     parameters=[{'class':'int32'}]*5+[{'class':'gptr(in,opaque)'}])
        self.assertNotIn('sr_stack_values', _direct_c('guarded', [entry], fast_validation=True))
        harness = r'''
#define _GNU_SOURCE
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
struct sr_thunk_frame { uint32_t core[4],guest_sp,result[2],status;struct sr_thread_context *context;uint8_t *window; };
extern void sr_full_strlen(struct sr_thunk_frame *),sr_hostcall_strlen(struct sr_thunk_frame *);
extern void sr_full_glTexImage2D(struct sr_thunk_frame *),sr_hostcall_glTexImage2D(struct sr_thunk_frame *);
static uint64_t readable[1024],writable[1024];
const struct sr_window_permissions sr_rt_window_permissions={readable,writable};
static uint8_t *window;static unsigned checks,calls;static int revoke_errno;
static uint32_t seen[9];
static int valid(uint64_t *bits,uint32_t address,uint32_t bytes) {
 ++checks;if(!window || !bytes || (uint64_t)address+bytes>UINT64_C(0x100000000))return 0;
 for(uint64_t g=address>>16;g<=((uint64_t)address+bytes-1)>>16;++g)
  if(!((__atomic_load_n(&bits[g/64],__ATOMIC_ACQUIRE)>>(g%64))&1))return 0;
 return 1;
}
int sr_rt_window_readable(uint32_t address,uint32_t bytes) { return valid(readable,address,bytes); }
int sr_rt_window_writable(uint32_t address,uint32_t bytes) { return valid(writable,address,bytes); }
int sr_rt_capture_host_errno(void) { return 17; }
size_t strlen(const char *s) {
 ++calls;size_t n=0;while(s[n])++n;
 if(revoke_errno)__atomic_fetch_and(&writable[0],~(UINT64_C(1)<<3),__ATOMIC_RELEASE);
 return n;
}
const unsigned char *glGetString(uint32_t name) {
 return (const unsigned char *)(name==0x1f02 ? "OpenGL ES 2.0 fixture" : "");
}
void glGetIntegerv(uint32_t name,int32_t *value) {
 if(name==0x0cf5)*value=4;
}
void glTexImage2D(uint32_t a,int32_t b,int32_t c,int32_t d,int32_t e,int32_t f,uint32_t g,uint32_t h,const void *i) {
 ++calls;seen[0]=a;seen[1]=b;seen[2]=c;seen[3]=d;seen[4]=e;seen[5]=f;seen[6]=g;seen[7]=h;
 seen[8]=i?(uint32_t)((uintptr_t)i-(uintptr_t)window):0;
}
typedef void (*call)(struct sr_thunk_frame *);
static unsigned compare(call before,call after,struct sr_thunk_frame input,unsigned wanted_status,unsigned wanted_calls) {
 struct sr_thunk_frame a=input,b=input;uint32_t first_seen[9];
 unsigned oldchecks[2],oldcalls[2];uint32_t errors[2];
 for(unsigned variant=0;variant<2;++variant) {
  __atomic_store_n(&writable[0],UINT64_C(0xffff),__ATOMIC_RELEASE);
  calls=checks=0;memset(seen,0,sizeof(seen));uint32_t error=91;memcpy(window+0x30000,&error,4);
  (variant?after:before)(variant?&b:&a);
  oldchecks[variant]=checks;oldcalls[variant]=calls;memcpy(&errors[variant],window+0x30000,4);
  if(!variant)memcpy(first_seen,seen,sizeof(seen));else assert(!memcmp(first_seen,seen,sizeof(seen)));
 }
 assert(!memcmp(&a,&b,sizeof(a)) && a.status==wanted_status && errors[0]==errors[1]);
 assert(oldcalls[0]==wanted_calls && oldcalls[1]==wanted_calls);
 assert(oldchecks[0]>=oldchecks[1]);return oldchecks[0]-oldchecks[1];
}
int main(void) {
 window=mmap(0,UINT64_C(0x100000000),PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
 assert(window!=MAP_FAILED);
 assert(!mprotect(window+0x10000,0x50000,PROT_READ|PROT_WRITE));
 readable[0]=writable[0]=0xffff;
 struct sr_thread_context context={0};context.errno_slot_address=0x30000;
 struct sr_thunk_frame frame={.context=&context,.window=window,.guest_sp=0x4fff0};
 unsigned saved=0;
 memset(window+0x1ff00,'a',0x180);window[0x20080]=0;
 frame.core[0]=0x1ff00;
 saved+=compare(sr_full_strlen,sr_hostcall_strlen,frame,0,1);
 __atomic_fetch_and(&readable[0],~(UINT64_C(1)<<2),__ATOMIC_RELEASE);
 saved+=compare(sr_full_strlen,sr_hostcall_strlen,frame,SR_TRAP_WINDOW_RANGE,0);
 window[0x1ffff]=0;
 saved+=compare(sr_full_strlen,sr_hostcall_strlen,frame,0,1);
 readable[0]=0xffff;revoke_errno=1;
 saved+=compare(sr_full_strlen,sr_hostcall_strlen,frame,SR_TRAP_WINDOW_RANGE,1);
 revoke_errno=0;
 uint32_t stack[5]={51,61,71,81,0};memcpy(window+frame.guest_sp,stack,sizeof(stack));
 for(unsigned i=0;i<4;++i)frame.core[i]=11+10*i;
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,0,1);
 __atomic_fetch_and(&readable[0],~(UINT64_C(1)<<5),__ATOMIC_RELEASE);
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,SR_TRAP_WINDOW_RANGE,0);
 readable[0]=0xffff;
 stack[0]=2; stack[2]=0x1907; stack[3]=0x1401; stack[4]=0x1fff9;
 frame.core[3]=1;
 memcpy(window+frame.guest_sp,stack,sizeof(stack));
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,0,1);
 readable[0]&=~(UINT64_C(1)<<2);
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,0,1);
 ++stack[4]; memcpy(window+frame.guest_sp,stack,sizeof(stack));
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,0,0);
 frame.guest_sp=0xfffffffc;
 saved+=compare(sr_full_glTexImage2D,sr_hostcall_glTexImage2D,frame,SR_TRAP_WINDOW_RANGE,0);
 assert(saved>300);printf("validation=PASS checks_removed=%u\n",saved);
 assert(!munmap(window,UINT64_C(0x100000000)));return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='sr-thunk-validation-') as directory:
            root = Path(directory)
            for name, source in (('full.c',full),('fast.c',fast),('test.c',harness)):
                (root/name).write_text(source)
            result = subprocess.run(['gcc','-O2','-std=c11','-Wall','-Wextra','-Werror',
                '-fno-builtin','-Inative/sr_runtime',*(str(root/n) for n in ('full.c','fast.c','test.c')),
                '-o',str(root/'gate')],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            result = subprocess.run([str(root/'gate')],capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('validation=PASS',result.stdout)


if __name__=='__main__':
    unittest.main()
