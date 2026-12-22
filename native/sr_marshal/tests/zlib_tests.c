#include "contract_fixture.h"
#include "import_fixture.h"
#include <errno.h>
#include <dirent.h>
#include <pthread.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <zlib.h>

enum { COMP,UNCOMP,CRC,TABLE,OPEN,GETS,CLOSE,INIT,INFL,END };
#define DECL(n) CONTRACT_DECL(n)
DECL(compress);DECL(uncompress);DECL(crc32);DECL(get_crc_table);DECL(gzopen);
DECL(gzgets);DECL(gzclose);DECL(inflateInit2_);DECL(inflate);DECL(inflateEnd);
static const struct contract_call calls[]={
    CONTRACT_CALL(COMPRESS,compress),CONTRACT_CALL(UNCOMPRESS,uncompress),
    CONTRACT_CALL(CRC32,crc32),CONTRACT_CALL(GET_CRC_TABLE,get_crc_table),
    CONTRACT_CALL(GZOPEN,gzopen),CONTRACT_CALL(GZGETS,gzgets),CONTRACT_CALL(GZCLOSE,gzclose),
    CONTRACT_CALL(INFLATE_INIT2,inflateInit2_),CONTRACT_CALL(INFLATE,inflate),CONTRACT_CALL(INFLATE_END,inflateEnd)};
static uint8_t *memory;static struct sr_thread_context *context;
static unsigned cases,controls,hooks[2][10];
static const uint32_t input_at=0x20000,output_at=0x30000,length_at=0x40000,stream_at=0x50000,version_at=0x60000;
static void (*importer[2])(unsigned,struct sr_marshal_frame *);
static struct {
 int (*compress)(Bytef *,uLongf *,const Bytef *,uLong);
 int (*uncompress)(Bytef *,uLongf *,const Bytef *,uLong);
 uLong (*crc)(uLong,const Bytef *,uInt);
 const z_crc_t *(*table)(void);
 int (*init)(z_streamp,int,const char *,int);int (*inflate)(z_streamp,int);int (*end)(z_streamp);
 int (*definit)(z_streamp,int,int,int,int,int,const char *,int);
 int (*deflate)(z_streamp,int);int (*defend)(z_streamp);int (*dict)(z_streamp,const Bytef *,uInt);
 gzFile (*open)(const char *,const char *);char *(*gets)(gzFile,char *,int);int (*close)(gzFile);
 int (*write)(gzFile,voidpc,unsigned);
} ref,host;
static struct sr_marshal_frame frame(uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
 return (struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,.core={a,b,c,d}};
}
static struct sr_marshal_frame invoke(unsigned op,unsigned route,uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
 struct sr_marshal_frame f=frame(a,b,c,d);contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
 if(route<3) contract_invoke(calls[op],route,&f);else importer[route-3](calls[op].operation,&f);
 assert(errno==EBUSY);if(!f.status) assert(!f.result[1]);return f;
}
static void ok(struct sr_marshal_frame f,int result) {assert(!f.status && f.result[0]==(uint32_t)result);++cases;}
static void invalid_token(unsigned op,unsigned route,uint32_t token,uint32_t b,uint32_t c) {
 if(route==2) {
  pid_t child=fork();assert(child>=0);
  if(!child) {(void)invoke(op,route,token,b,c,0);_exit(99);}
  int status;assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGTRAP);
 } else assert(invoke(op,route,token,b,c,0).status==SR_TRAP_HANDLE_INVALID);
 ++cases;
}
static uint32_t word(unsigned offset) {return contract_word(memory+stream_at+offset);}
static void put(unsigned offset,uint32_t value) {contract_put(memory+stream_at+offset,value);}
static uint32_t polynomial(uint32_t seed,const uint8_t *bytes,unsigned n) {
 uint32_t crc=seed^UINT32_MAX;
 for(unsigned i=0;i<n;++i) {crc^=bytes[i];for(unsigned b=0;b<8;++b) crc=(crc>>1)^(0xedb88320U & (0U-(crc&1)));}
 return crc^UINT32_MAX;
}
static void checksums(unsigned route) {
 for(unsigned n=0;n<=1024;n=n ? n*4 : 1) for(unsigned initial=0;initial<3;++initial) {
  uint32_t seed=initial==0 ? 0 : initial==1 ? 0x80000001 : UINT32_MAX;
  uint32_t expected=polynomial(seed,memory+input_at,n);assert((uint32_t)ref.crc(seed,memory+input_at,n)==expected);++controls;
  ok(invoke(CRC,route,seed,input_at,n,0),expected);
 }
 ok(invoke(CRC,route,0xabcdef01,0,UINT32_MAX,0),0);
 struct sr_marshal_frame f=invoke(TABLE,route,0,0,0,0);assert(!f.status && f.result[0]);
 uint32_t ptr=f.result[0];assert(!memcmp(memory+ptr,ref.table(),256*4));
 for(unsigned i=0;i<256;++i) {uint8_t c=(uint8_t)i;uint32_t expected=polynomial(UINT32_MAX,&c,1)^UINT32_MAX;assert(contract_word(memory+ptr+i*4)==expected);}
 assert(invoke(TABLE,route,0,0,0,0).result[0]==ptr);++cases;
}
static void buffers(unsigned route) {
 const unsigned lengths[]={0,1,7,31,255,1024,4096};
 uint8_t compressed[16384],expected[8192];
 for(unsigned i=0;i<sizeof(lengths)/sizeof(*lengths);++i) {
  unsigned n=lengths[i];uLongf compressed_size=sizeof(compressed);
  assert(ref.compress(compressed,&compressed_size,memory+input_at,n)==Z_OK);++controls;
  memset(memory+output_at,0xa5,16384);contract_put(memory+length_at,16384);
  ok(invoke(COMP,route,output_at,length_at,input_at,n),Z_OK);
  uint32_t actual=contract_word(memory+length_at);assert(actual<=16384);
  uLongf recovered=sizeof(expected);assert(ref.uncompress(expected,&recovered,memory+output_at,actual)==Z_OK && recovered==n);
  assert(!memcmp(expected,memory+input_at,n));for(unsigned j=actual;j<16384;++j) assert(memory[output_at+j]==0xa5);
  memcpy(memory+0x70000,compressed,compressed_size);
  for(unsigned scenario=0;scenario<5;++scenario) {
   uint32_t capacity=scenario==1 ? n/2 : scenario==2 ? 0 : 8192;
   unsigned bytes=(unsigned)compressed_size;if(scenario==3 && bytes) --bytes;
   if(scenario==4) memory[0x70000]^=0x55;
   uLongf count=capacity;memset(expected,0xa5,sizeof(expected));
   int result=ref.uncompress(expected,&count,memory+0x70000,bytes);++controls;
   memset(memory+output_at,0xa5,8192);contract_put(memory+length_at,capacity);
   ok(invoke(UNCOMP,route,output_at,length_at,0x70000,bytes),result);
   assert(contract_word(memory+length_at)==(uint32_t)count && !memcmp(expected,memory+output_at,8192));
   if(scenario==4) memory[0x70000]^=0x55;
  }
  /* Both old utility bodies preserve destLen on insufficient output. */
  contract_put(memory+length_at,1);memset(memory+output_at,0xa5,8);
  ok(invoke(COMP,route,output_at,length_at,input_at,n),Z_BUF_ERROR);
  assert(contract_word(memory+length_at)==1);
 }
}
static unsigned compressed_stream(uint8_t *out,unsigned capacity,int bits,int dictionary) {
 z_stream s={0};assert(ref.definit(&s,6,Z_DEFLATED,bits,8,Z_DEFAULT_STRATEGY,"1.2.8",sizeof(s))==Z_OK);
 if(dictionary) assert(ref.dict(&s,memory+input_at,32)==Z_OK);
 s.next_in=memory+input_at;s.avail_in=4096;s.next_out=out;s.avail_out=capacity;
 assert(ref.deflate(&s,Z_FINISH)==Z_STREAM_END);unsigned n=(unsigned)s.total_out;assert(ref.defend(&s)==Z_OK);return n;
}
static void compare_stream(z_stream *s,unsigned in,unsigned out) {
 assert(word(0)==in && word(4)==s->avail_in && word(8)==(uint32_t)s->total_in);
 assert(word(12)==out && word(16)==s->avail_out && word(20)==(uint32_t)s->total_out);
 assert(word(44)==(uint32_t)s->data_type && word(48)==(uint32_t)s->adler);
 if(s->msg) {assert(word(24) && !strcmp((char *)memory+word(24),s->msg));}else assert(!word(24));
}
static void streams(unsigned route) {
 uint8_t compressed[16384],expected[16384];
 const int bits[]={15,-15,31,47};const unsigned steps[]={1,7,16384};
 for(unsigned shape=0;shape<4;++shape) for(unsigned step=0;step<3;++step) for(unsigned flush=0;flush<4;++flush) {
  unsigned count=compressed_stream(compressed,sizeof(compressed),shape==3 ? 31 : bits[shape],0);
  memcpy(memory+0x70000,compressed,count);memset(memory+output_at,0xa5,16384);memset(expected,0xa5,sizeof(expected));
  memset(memory+stream_at,0,56);put(0,0x70000);put(12,output_at);
  strcpy((char *)memory+version_at,"1.2.8");
  z_stream s={0};s.next_in=compressed;s.next_out=expected;
  int result=ref.init(&s,bits[shape],"1.2.8",sizeof(s));++controls;
  ok(invoke(INIT,route,stream_at,(uint32_t)bits[shape],version_at,56),result);
  uint32_t stale=word(28);assert(stale);compare_stream(&s,0x70000,output_at);
  unsigned fed=0,written=0;int ended=0;
  for(unsigned iteration=0;iteration<20000 && !ended;++iteration) {
   if(!s.avail_in) {unsigned next=count-fed;if(next>steps[step]) next=steps[step];s.next_in=compressed+fed;s.avail_in=next;put(0,0x70000+fed);put(4,next);fed+=next;}
   unsigned room=steps[step];if(room>sizeof(expected)-written) room=sizeof(expected)-written;
   s.next_out=expected+written;s.avail_out=room;put(12,output_at+written);put(16,room);
   const int modes[]={Z_NO_FLUSH,Z_FINISH,Z_BLOCK,Z_TREES};int mode=modes[flush];result=ref.inflate(&s,mode);++controls;
   ok(invoke(INFL,route,stream_at,(uint32_t)mode,0,0),result);
   written+=room-s.avail_out;
   compare_stream(&s,0x70000+(unsigned)(s.next_in-compressed),output_at+written);
   assert(!memcmp(memory+output_at,expected,sizeof(expected)));
   assert(result==Z_OK || result==Z_BUF_ERROR || result==Z_STREAM_END);ended=result==Z_STREAM_END;
  }
  assert(ended && written==4096 && !memcmp(memory+output_at,memory+input_at,4096));
  assert(ref.end(&s)==Z_OK);ok(invoke(END,route,stream_at,0,0,0),Z_OK);assert(!word(28));
  put(28,stale);invalid_token(INFL,route,stream_at,0,0);
 }
 for(unsigned dict=0;dict<2;++dict) {
  unsigned count=compressed_stream(compressed,sizeof(compressed),15,dict);
  if(!dict) compressed[0]^=0x55;
  memcpy(memory+0x70000,compressed,count);memset(memory+stream_at,0,56);
  ok(invoke(INIT,route,stream_at,15,version_at,56),Z_OK);
  put(0,0x70000);put(4,count);put(12,output_at);put(16,8192);
  ok(invoke(INFL,route,stream_at,Z_NO_FLUSH,0,0),dict ? Z_NEED_DICT : Z_DATA_ERROR);
  uint32_t msg=word(24);char saved[256]={0};if(msg) strcpy(saved,(char *)memory+msg);
  ok(invoke(END,route,stream_at,0,0,0),Z_OK);
  if(msg) assert(!strcmp(saved,(char *)memory+msg));
 }
}
static void gzip_cases(unsigned route) {
 char path[128];snprintf(path,sizeof(path),"/tmp/sr-zlib-%ld-%u.gz",(long)getpid(),route);
 gzFile control=ref.open(path,"wb");assert(control);const char data[]="first\nsecond\n\0tail\n";
 assert(ref.write(control,data,sizeof(data))==(int)sizeof(data));assert(ref.close(control)==Z_OK);
 strcpy((char *)memory+0x80000,path);strcpy((char *)memory+0x81000,"rb");
 struct sr_marshal_frame f=invoke(OPEN,route,0x80000,0x81000,0,0);assert(!f.status && f.result[0]);uint32_t token=f.result[0];
 control=ref.open(path,"rb");assert(control);
 const int lengths[]={0,1,2,7,32,32,32};
 for(unsigned i=0;i<sizeof(lengths)/sizeof(*lengths);++i) {
  char expected[64];memset(expected,0xa5,sizeof(expected));memset(memory+output_at,0xa5,64);
  errno=EDOM;char *result=ref.gets(control,expected,lengths[i]);int saved=errno;++controls;
  f=invoke(GETS,route,token,output_at,(uint32_t)lengths[i],0);
  assert(!f.status && f.result[0]==(result ? output_at : 0));assert(!memcmp(memory+output_at,expected,64));
  assert(contract_word(memory+context->errno_slot_address)==(uint32_t)saved);++cases;
 }
 assert(ref.close(control)==Z_OK);ok(invoke(CLOSE,route,token,0,0,0),Z_OK);
 invalid_token(GETS,route,token,output_at,2);unlink(path);++cases;
}
static unsigned allocations,releases,deny_alloc,callback_reentry;enum {ALLOC=0x70810001,FREE=0x70810005};
void *sr_rt_guest_entry(uint32_t target) {return target==ALLOC || target==FREE ? (void *)(uintptr_t)target : NULL;}
int sr_test_extra_guest_call(struct sr_guest_call *call,int *status) {
 if(call->target!=ALLOC && call->target!=FREE) return 0;
 assert(call->arguments[0]==0xfedcba98 || call->arguments[0]==0);
 if(callback_reentry) {
  struct sr_marshal_frame nested_frame=invoke(call->target==ALLOC ? INIT : END,0,stream_at,15,version_at,56);
  assert(nested_frame.status==SR_TRAP_HANDLE_INVALID);
 }
 if(call->target==ALLOC) {++allocations;call->result[0]=deny_alloc ? 0 : sr_rt_heap_malloc((uint64_t)call->arguments[1]*call->arguments[2]);}
 else {++releases;sr_rt_heap_free(call->arguments[1]);call->result[0]=0;}
 *status=SR_CALL_OK;return 1;
}
static void callbacks(void) {
 for(unsigned shape=1;shape<4;++shape) {
  memset(memory+stream_at,0,56);put(32,shape&1 ? ALLOC : 0);put(36,shape&2 ? FREE : 0);put(40,0xfedcba98);
  unsigned a=allocations,b=releases;
  ok(invoke(INIT,1,stream_at,15,version_at,56),Z_OK);
  assert(word(32)==(shape&1 ? ALLOC : 0) && word(36)==(shape&2 ? FREE : 0));
  assert(word(40)==(shape&1 ? 0xfedcba98 : 0));
  uint8_t compressed[16384];unsigned count=compressed_stream(compressed,sizeof(compressed),15,0);
  memcpy(memory+0x70000,compressed,count);put(0,0x70000);put(4,count);put(12,output_at);put(16,17);
  callback_reentry=1;ok(invoke(INFL,1,stream_at,Z_NO_FLUSH,0,0),Z_OK);
  unsigned written=word(20);int done=0;
  while(!done) {
   put(12,output_at+written);put(16,512);
   struct sr_marshal_frame f=invoke(INFL,1,stream_at,Z_NO_FLUSH,0,0);
   assert(!f.status && (f.result[0]==Z_OK || f.result[0]==Z_STREAM_END));done=f.result[0]==Z_STREAM_END;written=word(20);
  }
  assert(written==4096 && !memcmp(memory+output_at,memory+input_at,4096));
  ok(invoke(END,1,stream_at,0,0,0),Z_OK);callback_reentry=0;
  if(shape==3) assert(allocations-a==releases-b);
  if(shape&1) assert(allocations>a);
  if(shape&2) assert(releases>b);
 }
 memset(memory+stream_at,0,56);put(32,ALLOC);put(36,FREE);put(40,0xfedcba98);deny_alloc=1;
 ok(invoke(INIT,0,stream_at,15,version_at,56),Z_MEM_ERROR);assert(!word(28));deny_alloc=0;
 memset(memory+stream_at,0,56);put(32,0xeeee0001);
 assert(invoke(INIT,0,stream_at,15,version_at,56).status==SR_TRAP_IMPORT_UNIMPLEMENTED);++cases;
}
static unsigned hook_mode,nested;
static void event(unsigned who,unsigned op) {++hooks[who][op];}
#define HOOKS(tag) \
static int hc##tag(Bytef*d,uLongf*n,const Bytef*s,uLong z){event(tag,COMP);return host.compress(d,n,s,z);} \
static int hu##tag(Bytef*d,uLongf*n,const Bytef*s,uLong z){event(tag,UNCOMP);return ref.uncompress(d,n,s,z);} \
static uLong hr##tag(uLong c,const Bytef*s,uInt n){event(tag,CRC);if(tag==0 && !nested){nested=1;ok(invoke(CRC,4,7,input_at,13,0),(int)polynomial(7,memory+input_at,13));nested=0;}return host.crc(c,s,n);} \
static const z_crc_t *ht##tag(void){event(tag,TABLE);return host.table();} \
static gzFile ho##tag(const char*p,const char*m){event(tag,OPEN);return host.open(p,m);} \
static char *hg##tag(gzFile f,char*b,int n){event(tag,GETS);return host.gets(f,b,n);} \
static int hx##tag(gzFile f){event(tag,CLOSE);return host.close(f);} \
static int hi##tag(z_streamp s,int b,const char*v,int n){event(tag,INIT);return host.init(s,b,v,n);} \
static int hf##tag(z_streamp s,int mode){event(tag,INFL);if(hook_mode){uint32_t old=sr_test_write_low;sr_test_write_low=output_at;sr_test_write_high=output_at+8192;(void)old;}return host.inflate(s,mode);} \
static int he##tag(z_streamp s){event(tag,END);return host.end(s);}
HOOKS(0) HOOKS(1)
static void imports(void) {
 void *dsos[2]={dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL),dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL)};
 const char *names[]={"compress","uncompress","crc32","get_crc_table","gzopen","gzgets","gzclose","inflateInit2_","inflate","inflateEnd"};
 void *targets[2][10]={{hc0,hu0,hr0,ht0,ho0,hg0,hx0,hi0,hf0,he0},{hc1,hu1,hr1,ht1,ho1,hg1,hx1,hi1,hf1,he1}};
 void *old[2][10];
 for(unsigned who=0;who<2;++who) {assert(dsos[who]);importer[who]=(void (*)(unsigned,struct sr_marshal_frame *))dlsym(dsos[who],"sr_test_contract_import");assert(importer[who]);for(unsigned op=0;op<10;++op) old[who][op]=contract_import_patch(dsos[who],names[op],targets[who][op]);}
 for(unsigned who=0;who<2;++who) {checksums(3+who);buffers(3+who);streams(3+who);gzip_cases(3+who);}
 for(unsigned who=0;who<2;++who) for(unsigned op=0;op<10;++op) {assert(hooks[who][op]);contract_import_patch(dsos[who],names[op],NULL);}
 /* Explicit NULL GOT target falls back to the optional shared provider. */
 ok(invoke(CRC,3,0,input_at,31,0),(int)polynomial(0,memory+input_at,31));
 for(unsigned who=0;who<2;++who) {for(unsigned op=0;op<10;++op) contract_import_patch(dsos[who],names[op],old[who][op]);dlclose(dsos[who]);}
 puts("ZLIB_IMPORTS decision=PASS importers=2 slots=20");
}
static void near_misses(void) {
 uint8_t original[56];memset(memory+stream_at,0x5a,56);memcpy(original,memory+stream_at,56);
 ok(invoke(INIT,0,stream_at,15,0,56),Z_VERSION_ERROR);assert(!memcmp(original,memory+stream_at,56));
 ok(invoke(INIT,0,stream_at,15,version_at,112),Z_VERSION_ERROR);assert(!memcmp(original,memory+stream_at,56));
 ok(invoke(INIT,0,0,15,version_at,56),Z_STREAM_ERROR);
 memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,999,version_at,56),Z_STREAM_ERROR);assert(!word(28));
 memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);
 uint32_t token=word(28);assert(invoke(INIT,0,stream_at,15,version_at,56).status==SR_TRAP_HANDLE_INVALID);
 memcpy(memory+stream_at+256,memory+stream_at,56);
 assert(invoke(END,0,stream_at+256,0,0,0).status==SR_TRAP_HANDLE_INVALID);
 put(28,token);ok(invoke(END,0,stream_at,0,0,0),Z_OK);
 for(unsigned op=0;op<2;++op) {
  contract_put(memory+length_at,64);uint8_t saved[64];memset(memory+output_at,0xa5,64);memcpy(saved,memory+output_at,64);
  sr_test_read_low=input_at;sr_test_read_high=input_at+32;
  assert(invoke(op,0,output_at,length_at,input_at,32).status==SR_TRAP_WINDOW_RANGE);
  sr_test_read_low=sr_test_read_high=0;assert(!memcmp(saved,memory+output_at,64) && contract_word(memory+length_at)==64);++cases;
 }
}

static int isolate_compress(Bytef *dest,uLongf *size,const Bytef *source,uLong count) {
 memset(memory+input_at,0xdd,(size_t)count);contract_put(memory+length_at,1);
 return host.compress(dest,size,source,count);
}
static unsigned publication_mode;
static int revoke_inflate(z_streamp s,int mode) {
 if(publication_mode==1) {sr_test_write_low=output_at;sr_test_write_high=output_at+8192;}
 else {sr_test_write_low=stream_at;sr_test_write_high=stream_at+56;}
 return host.inflate(s,mode);
}
static gzFile revoke_open(const char *path,const char *mode) {
 gzFile result=host.open(path,mode);sr_test_write_low=(uint32_t)context->errno_slot_address;
 sr_test_write_high=sr_test_write_low+4;return result;
}
static char *revoke_gets(gzFile file,char *buf,int size) {
 char *result=host.gets(file,buf,size);
 sr_test_write_low=publication_mode==1 ? output_at : (uint32_t)context->errno_slot_address;
 sr_test_write_high=sr_test_write_low+(publication_mode==1 ? 64 : 4);return result;
}
static unsigned descriptors(void) {
 DIR *dir=opendir("/proc/self/fd");assert(dir);unsigned count=0;
 while(readdir(dir)) ++count;
 assert(!closedir(dir));return count;
}
static void publication(void) {
 uint8_t original[4096],compressed[16384],before[8192],stream[56],recovered[4096];
 memcpy(original,memory+input_at,sizeof(original));memset(memory+output_at,0xa5,sizeof(before));
 contract_put(memory+length_at,16384);struct sr_marshal_frame f=frame(output_at,length_at,input_at,sizeof(original));
 errno=EBUSY;sr_rt_marshal_dispatch_import(&f,calls[COMP].operation,(void *)isolate_compress);
 assert(!f.status && !f.result[0] && errno==EBUSY);uLongf size=sizeof(recovered);
 assert(ref.uncompress(recovered,&size,memory+output_at,contract_word(memory+length_at))==Z_OK && size==sizeof(original));
 assert(!memcmp(original,recovered,sizeof(original)));memcpy(memory+input_at,original,sizeof(original));++cases;
 for(publication_mode=1;publication_mode<=2;++publication_mode) {
  unsigned count=compressed_stream(compressed,sizeof(compressed),15,0);memcpy(memory+0x70000,compressed,count);
  memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);
  put(0,0x70000);put(4,count);put(12,output_at);put(16,8192);
  memset(memory+output_at,0xa5,sizeof(before));memcpy(before,memory+output_at,sizeof(before));memcpy(stream,memory+stream_at,56);
  f=frame(stream_at,Z_NO_FLUSH,0,0);sr_rt_marshal_dispatch_import(&f,calls[INFL].operation,(void *)revoke_inflate);
  assert(f.status==SR_TRAP_WINDOW_RANGE && !memcmp(stream,memory+stream_at,56) && !memcmp(before,memory+output_at,sizeof(before)));
  sr_test_write_low=sr_test_write_high=0;ok(invoke(END,0,stream_at,0,0,0),Z_OK);++cases;
 }
 char path[128];snprintf(path,sizeof(path),"/tmp/sr-zlib-publish-%ld.gz",(long)getpid());
 gzFile file=ref.open(path,"wb");assert(file && ref.write(file,original,sizeof(original))==(int)sizeof(original));assert(!ref.close(file));
 strcpy((char *)memory+0x80000,path);strcpy((char *)memory+0x81000,"rb");
 unsigned count=descriptors();f=frame(0x80000,0x81000,0,0);
 sr_rt_marshal_dispatch_import(&f,calls[OPEN].operation,(void *)revoke_open);
 assert(f.status==SR_TRAP_WINDOW_RANGE);sr_test_write_low=sr_test_write_high=0;assert(descriptors()==count);++cases;
 for(publication_mode=1;publication_mode<=2;++publication_mode) {
  f=invoke(OPEN,0,0x80000,0x81000,0,0);assert(!f.status && f.result[0]);uint32_t token=f.result[0];
  memset(memory+output_at,0xa5,64);memcpy(before,memory+output_at,64);f=frame(token,output_at,64,0);
  sr_rt_marshal_dispatch_import(&f,calls[GETS].operation,(void *)revoke_gets);
  assert(f.status==SR_TRAP_WINDOW_RANGE && !memcmp(before,memory+output_at,64));
  sr_test_write_low=sr_test_write_high=0;ok(invoke(CLOSE,0,token,0,0,0),Z_OK);++cases;
 }
 unlink(path);
}
static pthread_mutex_t claim_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t claim_changed=PTHREAD_COND_INITIALIZER;
static unsigned claim_entered,claim_release;
static int blocked_inflate(z_streamp s,int mode) {
 pthread_mutex_lock(&claim_lock);claim_entered=1;pthread_cond_broadcast(&claim_changed);
 struct timespec until;assert(!clock_gettime(CLOCK_REALTIME,&until));until.tv_sec+=5;
 while(!claim_release) assert(!pthread_cond_timedwait(&claim_changed,&claim_lock,&until));
 pthread_mutex_unlock(&claim_lock);return host.inflate(s,mode);
}
static void *inflight(void *arg) {
 struct sr_marshal_frame *f=arg;sr_rt_marshal_dispatch_import(f,calls[INFL].operation,(void *)blocked_inflate);return NULL;
}
static void concurrent_owners(void) {
 uint8_t compressed[16384];unsigned count=compressed_stream(compressed,sizeof(compressed),15,0);
 memcpy(memory+0x70000,compressed,count);memset(memory+stream_at,0,56);
 ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);put(0,0x70000);put(4,count);put(12,output_at);put(16,8192);
 struct sr_marshal_frame f=frame(stream_at,Z_NO_FLUSH,0,0);pthread_t thread;
 claim_entered=claim_release=0;assert(!pthread_create(&thread,NULL,inflight,&f));
 pthread_mutex_lock(&claim_lock);struct timespec until;assert(!clock_gettime(CLOCK_REALTIME,&until));until.tv_sec+=5;
 while(!claim_entered) assert(!pthread_cond_timedwait(&claim_changed,&claim_lock,&until));
 pthread_mutex_unlock(&claim_lock);
 assert(invoke(INFL,0,stream_at,0,0,0).status==SR_TRAP_HANDLE_INVALID);
 assert(invoke(END,0,stream_at,0,0,0).status==SR_TRAP_HANDLE_INVALID);
 /* An independent owner progresses while the first provider is blocked. */
 uint32_t other=stream_at+256;memset(memory+other,0,56);ok(invoke(INIT,0,other,15,version_at,56),Z_OK);
 contract_put(memory+other,0x70000);contract_put(memory+other+4,count);contract_put(memory+other+12,output_at+16384);contract_put(memory+other+16,8192);
 ok(invoke(INFL,0,other,Z_FINISH,0,0),Z_STREAM_END);ok(invoke(END,0,other,0,0,0),Z_OK);
 pthread_mutex_lock(&claim_lock);claim_release=1;pthread_cond_broadcast(&claim_changed);pthread_mutex_unlock(&claim_lock);
 assert(!pthread_join(thread,NULL));ok(f,Z_STREAM_END);ok(invoke(END,0,stream_at,0,0,0),Z_OK);++cases;
}
static void counter_wrap(void) {
 uint8_t compressed[16384],expected[8192];unsigned count=compressed_stream(compressed,sizeof(compressed),15,0);
 memcpy(memory+0x70000,compressed,count);memset(memory+stream_at,0,56);
 ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);put(0,0x70000);put(4,count);put(12,output_at);put(16,8192);
 put(8,UINT32_MAX-3);put(20,UINT32_MAX-7);
 z_stream s={0};assert(!ref.init(&s,15,"1.2.8",sizeof(s)));s.total_in=UINT32_MAX-3;s.total_out=UINT32_MAX-7;
 s.next_in=compressed;s.avail_in=count;s.next_out=expected;s.avail_out=sizeof(expected);
 int result=ref.inflate(&s,Z_FINISH);++controls;ok(invoke(INFL,0,stream_at,Z_FINISH,0,0),result);
 compare_stream(&s,0x70000+(unsigned)(s.next_in-compressed),output_at+(unsigned)(s.next_out-expected));
 assert(!memcmp(expected,memory+output_at,4096));assert(!ref.end(&s));ok(invoke(END,0,stream_at,0,0,0),Z_OK);
 memset(memory+stream_at+1,0,56);ok(invoke(INIT,0,stream_at+1,15,version_at,56),Z_OK);ok(invoke(END,0,stream_at+1,0,0,0),Z_OK);
}

static void limits_and_reset(void) {
 /* Repeated retired lifetimes never reuse a token; capacity is predeclared. */
 uint32_t addresses[1023],tokens[1023];
 for(unsigned i=0;i<1023;++i) {
  addresses[i]=0x90000+i*56;memset(memory+addresses[i],0,56);
  ok(invoke(INIT,0,addresses[i],15,version_at,56),Z_OK);
  tokens[i]=contract_word(memory+addresses[i]+28);assert(tokens[i]);
 }
 memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,15,version_at,56),Z_MEM_ERROR);
 for(unsigned i=0;i<1023;++i) ok(invoke(END,0,addresses[i],0,0,0),Z_OK);
 memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);
 for(unsigned i=0;i<1023;++i) assert(word(28)!=tokens[i]);
 uint32_t stale=word(28);sr_marshal_handles_reset();
 assert(invoke(END,0,stream_at,0,0,0).status==SR_TRAP_HANDLE_INVALID);
 memset(memory+stream_at,0,56);ok(invoke(INIT,0,stream_at,15,version_at,56),Z_OK);assert(word(28)!=stale);
 ok(invoke(END,0,stream_at,0,0,0),Z_OK);sr_marshal_handles_reset();++cases;
 contract_put(memory+length_at,UINT32_MAX);
 assert(invoke(COMP,0,output_at,length_at,input_at,1).status==SR_TRAP_IMPORT_UNIMPLEMENTED);++cases;
}
/* Archives unpack whole files: buffers over 1 MiB, fed by small inputs. */
static void large_buffers(unsigned route) {
 const uint32_t plain_at=0x400000,packed_at=0x540000,result_at=0x600000,size=0x15cce0;
 uint32_t state=1;for(unsigned i=0;i<size;++i) {if(!(i%5)) state=state*1103515245U+12345U;memory[plain_at+i]=(uint8_t)(state>>16);}
 uLongf packed=0xc0000;assert(ref.compress(memory+packed_at,&packed,memory+plain_at,size)==Z_OK);++controls;
 ok(invoke(CRC,route,0,plain_at,size,0),(int)polynomial(0,memory+plain_at,size));
 memset(memory+result_at,0xa5,size+16);contract_put(memory+length_at,size+16);
 ok(invoke(UNCOMP,route,result_at,length_at,packed_at,(uint32_t)packed),Z_OK);
 assert(contract_word(memory+length_at)==size && !memcmp(memory+result_at,memory+plain_at,size));
 memset(memory+result_at,0xa5,size+16);memset(memory+stream_at,0,56);
 ok(invoke(INIT,route,stream_at,15,version_at,56),Z_OK);
 put(0,packed_at);put(12,result_at);put(16,size+16);
 int result=Z_OK;for(uint32_t fed=0;result==Z_OK;fed+=word(4)) {
  assert(!word(4) && fed<packed);put(4,packed-fed<16384 ? (uint32_t)packed-fed : 16384);uint32_t given=word(4);
  struct sr_marshal_frame f=invoke(INFL,route,stream_at,Z_NO_FLUSH,0,0);assert(!f.status);result=(int)f.result[0];
  fed+=given-word(4)-word(4);
 }
 assert(result==Z_STREAM_END && word(20)==size && word(16)==16 && word(12)==result_at+size);
 assert(!memcmp(memory+result_at,memory+plain_at,size));
 for(unsigned i=0;i<16;++i) assert(memory[result_at+size+i]==0xa5);
 ok(invoke(END,route,stream_at,0,0,0),Z_OK);++cases;
}
static void transparent_gzip(void) {
 char path[128];snprintf(path,sizeof(path),"/tmp/sr-zlib-plain-%ld",(long)getpid());
 FILE *plain=fopen(path,"wb");assert(plain && fwrite("plain\n",1,6,plain)==6 && !fclose(plain));
 strcpy((char *)memory+0x80000,path);strcpy((char *)memory+0x81000,"rb");
 struct sr_marshal_frame f=invoke(OPEN,0,0x80000,0x81000,0,0);assert(!f.status && f.result[0]);uint32_t token=f.result[0];
 ok(invoke(GETS,0,token,output_at,64,0),(int)output_at);assert(!strcmp((char *)memory+output_at,"plain\n"));
 ok(invoke(GETS,0,token,UINT32_MAX,UINT32_MAX,0),0);ok(invoke(CLOSE,0,token,0,0,0),Z_OK);assert(!unlink(path));
 errno=EDOM;gzFile native=ref.open(path,"rb");assert(!native);int expected=errno;
 f=invoke(OPEN,0,0x80000,0x81000,0,0);assert(!f.status && !f.result[0] && contract_word(memory+context->errno_slot_address)==(uint32_t)expected);++cases;
 strcpy((char *)memory+0x81000,"wb");f=invoke(OPEN,0,0x80000,0x81000,0,0);assert(!f.status && f.result[0]);
 ok(invoke(CLOSE,0,f.result[0],0,0,0),Z_OK);assert(!unlink(path));
}
int sr_test_extra_contracts(uint8_t *window,size_t bytes,struct sr_thread_context *ctx) {
 struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));
 assert(bytes>=0x100000);memory=window;context=ctx;
 void *source=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/source-zlib.so",RTLD_NOW|RTLD_LOCAL),*candidate=dlopen("libz.so.1",RTLD_NOW|RTLD_LOCAL);assert(source&&candidate);
#define LOAD(field,name) ref.field=dlsym(source,"z_" name);host.field=dlsym(candidate,name);assert(ref.field&&host.field)
 LOAD(compress,"compress");LOAD(uncompress,"uncompress");LOAD(crc,"crc32");LOAD(table,"get_crc_table");
 LOAD(init,"inflateInit2_");LOAD(inflate,"inflate");LOAD(end,"inflateEnd");
 LOAD(definit,"deflateInit2_");LOAD(deflate,"deflate");LOAD(defend,"deflateEnd");LOAD(dict,"deflateSetDictionary");
 LOAD(open,"gzopen");LOAD(gets,"gzgets");LOAD(close,"gzclose");LOAD(write,"gzwrite");
#undef LOAD
 for(unsigned i=0;i<8192;++i) memory[input_at+i]=(uint8_t)((i*79U+i/13U)^0xa5);
 strcpy((char *)memory+version_at,"1.2.8");
 for(unsigned route=0;route<3;++route) {checksums(route);buffers(route);streams(route);gzip_cases(route);}
 assert(bytes>=0x800000);for(unsigned route=0;route<3;++route) large_buffers(route);
 callbacks();near_misses();imports();publication();concurrent_owners();counter_wrap();transparent_gzip();limits_and_reset();
 printf("ZLIB decision=PASS cases=%u source_controls=%u guest_pcs=PASS ownership=PASS callbacks=PASS errno=PASS\n",cases,controls);
 return 0;
}
