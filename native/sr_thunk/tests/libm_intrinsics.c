#define _GNU_SOURCE
#include "sr_runtime.h"
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef void (*bridge)(void);
struct output { uint32_t result[2],lr,ctx_ok;unsigned char vectors[64];uint32_t sp,window,fpsr,fpcr; };
extern void invoke_math(bridge,const uint32_t *,struct sr_thread_context *,struct output *,uint64_t,uint64_t);
extern uintptr_t *sr_math_slot_sqrtf;
extern void alternate_sqrtf(void);
/* DECLARATIONS */
static struct row { bridge thin,full;int wide;uintptr_t *candidate; } rows[]={
/* ROWS */
};
int sr_rt_window_readable(uint32_t a,uint32_t n) { (void)a;(void)n;assert(0);return 0; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { (void)a;(void)n;assert(0);return 0; }
int sr_rt_capture_host_errno(void) { assert(0);return 0; }

static void compare(struct row r,const uint32_t words[4],uint32_t control,uint32_t flags) {
 struct sr_thread_context context={0};struct output before={0},after={0};
 context.errno_slot_address=UINT64_MAX;
 errno=123;
 invoke_math(r.full,words,&context,&before,control,flags);
 int provider_errno=errno;
 errno=123;
 invoke_math(r.thin,words,&context,&after,control,flags);
 if(errno!=provider_errno || memcmp(&before,&after,sizeof(before))) {
  for(unsigned j=0;j<sizeof(before)/4;++j) {
   uint32_t a,b;memcpy(&a,(unsigned char *)&before+4*j,4);memcpy(&b,(unsigned char *)&after+4*j,4);
   if(a!=b)fprintf(stderr,"word=%u expected=%08x actual=%08x input=%08x control=%08x wide=%d\n",j,a,b,words[0],control,r.wide);
  }
  assert(0);
 }
 assert(after.lr==0xabcd && after.ctx_ok==1 && after.sp==0x1230 && after.window==0x5670);
 assert(context.guest_sp==0x1230 && after.fpcr==control);
 for(unsigned j=0;j<64;++j)assert(after.vectors[j]==(unsigned char)(0x14+(j/16)*0x11));
}

int main(void) {
 const uint64_t values[]={0,0x8000000000000000ULL,0x3ff0000000000000ULL,0x4000000000000000ULL,
  0xbff0000000000000ULL,0x3fe0000000000000ULL,0xbfe0000000000000ULL,0x7ff0000000000000ULL,
  0xfff0000000000000ULL,0x7ff8000012345678ULL,0x7ff0000012345678ULL,1,0x000fffffffffffffULL,
  0x0010000000000000ULL,0x7fefffffffffffffULL,0x3fd5555555555555ULL,0xbfd5555555555555ULL,
  0x4023000000000000ULL,0xc023000000000000ULL,0x4340000000000001ULL};
 const uint32_t singles[]={0,0x80000000,0x3f800000,0x40000000,0xbf800000,0x3f000000,0xbf000000,
  0x7f800000,0xff800000,0x7fc12345,0x7f812345,1,0x007fffff,0x00800000,0x7f7fffff,
  0x3eaaaaab,0xbeaaaaab,0x41180000,0xc1180000,0x4b000001};
 unsigned cases=0;
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);++i) {
  if(rows[i].candidate) assert(*rows[i].candidate!=0);
  for(unsigned mode=0;mode<16;++mode)for(unsigned j=0;j<20;++j) {
   uint64_t v=values[j],w=values[(j+7)%20];
   uint32_t words[4]={rows[i].wide?(uint32_t)v:singles[j],
    rows[i].wide?(uint32_t)(v>>32):singles[(j+7)%20],(uint32_t)w,(uint32_t)(w>>32)};
   compare(rows[i],words,((mode&3)<<22)|((mode&4)<<22)|((mode&8)<<22),
           (j&1)?0x0800009f:0);++cases;
  }
 }
 const uint32_t words[]={0x40800000,0,0,0};
 uintptr_t *slot=sr_math_slot_sqrtf;assert(slot);uintptr_t original=*slot;
 long page=sysconf(_SC_PAGESIZE);
 assert(page>0 && mprotect((void *)((uintptr_t)slot&~((uintptr_t)page-1)),(size_t)page,PROT_READ|PROT_WRITE)==0);
 *slot=(uintptr_t)alternate_sqrtf;
 compare(rows[0],words,0,0);
 *slot=original;
 /* Same address, different body: target-address checks alone are insufficient. */
 void *code=(void *)(original&~((uintptr_t)page-1));
 assert(mprotect(code,(size_t)page,PROT_READ|PROT_WRITE|PROT_EXEC)==0);
 uint32_t saved;memcpy(&saved,(void *)original,4);
 uint32_t changed;memcpy(&changed,(void *)(uintptr_t)alternate_sqrtf,4);
 memcpy((void *)original,&changed,4);__builtin___clear_cache((char *)original,(char *)original+4);
 assert(mprotect(code,(size_t)page,PROT_READ|PROT_EXEC)==0);
 compare(rows[0],words,0,0);
 assert(mprotect(code,(size_t)page,PROT_READ|PROT_WRITE|PROT_EXEC)==0);
 memcpy((void *)original,&saved,4);__builtin___clear_cache((char *)original,(char *)original+4);
 assert(mprotect(code,(size_t)page,PROT_READ|PROT_EXEC)==0);
 printf("exact_cases=%u interposition=PASS body_patch=PASS\n",cases);
 return 0;
}
