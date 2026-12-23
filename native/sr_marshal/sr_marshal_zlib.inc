/* Optional libz boundary. Opaque native objects live only in this owner. Guest
 * streams contain a revocable state token, ARM32 pointers/counters, and guest
 * callback addresses. Zero callback fields represent the default allocator. */
#include <dlfcn.h>
#include <zlib.h>

_Static_assert(sizeof(uInt) == 4 && sizeof(z_crc_t) == 4, "zlib word ABI");
_Static_assert(sizeof(z_stream) == 112, "AArch64 z_stream ABI");
static uint32_t sr_z_word(const void *at) { uint32_t word; memcpy(&word,at,4); return word; }
#define SR_Z_OWNERS 1024U
#define SR_Z_MESSAGE 1024U
struct sr_z_api {
    int (*compress_fn)(Bytef *, uLongf *, const Bytef *, uLong);
    int (*uncompress_fn)(Bytef *, uLongf *, const Bytef *, uLong);
    uLong (*crc_fn)(uLong, const Bytef *, uInt);
    const z_crc_t *(*table_fn)(void);
    gzFile (*open_fn)(const char *, const char *);
    char *(*gets_fn)(gzFile, char *, int);
    int (*close_fn)(gzFile);
    int (*init_fn)(z_streamp, int, const char *, int);
    int (*inflate_fn)(z_streamp, int);
    int (*end_fn)(z_streamp);
    int (*reset_fn)(z_streamp);
    int (*deflate_init_fn)(z_streamp, int, int, int, int, int, const char *, int);
    int (*deflate_fn)(z_streamp, int);
    int (*deflate_reset_fn)(z_streamp);
    int (*deflate_end_fn)(z_streamp);
};
enum { SR_Z_INFLATE = 1, SR_Z_GZIP = 2, SR_Z_DEFLATE = 3 };
static struct sr_z_api sr_z_api;
static pthread_once_t sr_z_once = PTHREAD_ONCE_INIT;
static void sr_z_load(void) {
    void *library = dlopen("libz.so", RTLD_NOW | RTLD_LOCAL);
#if !defined(__ANDROID__)
    if (!library) library = dlopen("libz.so.1", RTLD_NOW | RTLD_LOCAL);
#endif
    if (!library) return;
#define SR_Z_LOAD(field, name) do { void *symbol=dlsym(library,name); \
    memcpy(&sr_z_api.field,&symbol,sizeof(symbol)); } while(0)
    SR_Z_LOAD(compress_fn,"compress"); SR_Z_LOAD(uncompress_fn,"uncompress");
    SR_Z_LOAD(crc_fn,"crc32"); SR_Z_LOAD(table_fn,"get_crc_table");
    SR_Z_LOAD(open_fn,"gzopen"); SR_Z_LOAD(gets_fn,"gzgets"); SR_Z_LOAD(close_fn,"gzclose");
    SR_Z_LOAD(init_fn,"inflateInit2_"); SR_Z_LOAD(inflate_fn,"inflate"); SR_Z_LOAD(end_fn,"inflateEnd");
    SR_Z_LOAD(reset_fn,"inflateReset"); SR_Z_LOAD(deflate_init_fn,"deflateInit2_");
    SR_Z_LOAD(deflate_fn,"deflate"); SR_Z_LOAD(deflate_reset_fn,"deflateReset");
    SR_Z_LOAD(deflate_end_fn,"deflateEnd");
#undef SR_Z_LOAD
}
struct sr_z_allocation { struct sr_z_allocation *next; void *host; uint32_t guest, bytes; };
struct sr_z_owner {
    uint32_t token, address, alloc, release, opaque;
    uint8_t *window;
    unsigned busy, kind, allocation_count;
    size_t allocation_bytes;
    gzFile file;
    z_stream stream;
    struct sr_z_allocation *allocations;
    struct sr_marshal_frame *active;
};
struct sr_z_slot { struct sr_z_owner *owner; uint32_t generation; };
static struct sr_z_slot sr_z_slots[SR_Z_OWNERS];
static pthread_mutex_t sr_z_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t sr_z_crc_guest;
static uint8_t *sr_z_crc_window;
struct sr_z_message { struct sr_z_message *next; uint8_t *window; uint32_t guest; char text[SR_Z_MESSAGE]; };
static struct sr_z_message *sr_z_messages;
static unsigned sr_z_message_count;

static int sr_z_span(struct sr_marshal_frame *f, uint32_t at, uint32_t bytes, int write) {
    if (!bytes) return 1;
    if (!at ||
        !sr_hle_window_valid(f->window, at, bytes, false) ||
        (write && !sr_hle_window_valid(f->window, at, bytes, true))) {
        fail(f, SR_TRAP_WINDOW_RANGE); return 0;
    }
    return 1;
}
static void *sr_z_snapshot(struct sr_marshal_frame *f, uint32_t at, uint32_t bytes, int write) {
    if (!sr_z_span(f, at, bytes, write)) return NULL;
    if (!at) return NULL;
    void *copy = malloc(bytes ? bytes : 1);
    if (copy && bytes) memcpy(copy, f->window + at, bytes);
    return copy;
}
static int sr_z_window(struct sr_marshal_frame *f, uint8_t *expected) {
    if (f->window != expected || f->window != sr_rt_window_base()) {
        fail(f, SR_TRAP_WINDOW_RANGE); return 0;
    }
    return 1;
}
static struct sr_z_owner *sr_z_reserve(struct sr_marshal_frame *f, unsigned kind, uint32_t address) {
    struct sr_z_owner *o = calloc(1, sizeof(*o));
    if (!o) return NULL;
    pthread_mutex_lock(&sr_z_lock);
    unsigned slot;
    for (slot = 1; slot < SR_Z_OWNERS; ++slot) {
        if (address && sr_z_slots[slot].owner && sr_z_slots[slot].owner->address == address &&
            sr_z_slots[slot].owner->window == f->window) break;
    }
    if (slot < SR_Z_OWNERS) { pthread_mutex_unlock(&sr_z_lock); free(o); fail(f,SR_TRAP_HANDLE_INVALID); return NULL; }
    for (slot = 1; slot < SR_Z_OWNERS; ++slot)
        if (!sr_z_slots[slot].owner && sr_z_slots[slot].generation < 0x3fffffU) break;
    if (slot == SR_Z_OWNERS) { pthread_mutex_unlock(&sr_z_lock); free(o); return NULL; }
    o->token = (++sr_z_slots[slot].generation << 10) | slot;
    o->kind = kind; o->address = address; o->window = f->window; o->busy = 1;
    sr_z_slots[slot].owner = o;
    pthread_mutex_unlock(&sr_z_lock);
    return o;
}
static struct sr_z_owner *sr_z_claim(struct sr_marshal_frame *f, uint32_t token, unsigned kind, uint32_t address) {
    unsigned slot = token & (SR_Z_OWNERS - 1);
    pthread_mutex_lock(&sr_z_lock);
    struct sr_z_owner *o = sr_z_slots[slot].owner;
    if (!o || o->token != token || o->window != f->window || o->kind != kind ||
        o->address != address || o->busy) o = NULL;
    else o->busy = 1;
    pthread_mutex_unlock(&sr_z_lock);
    if (!o) fail(f, SR_TRAP_HANDLE_INVALID);
    return o;
}
static void sr_z_unclaim(struct sr_z_owner *o) {
    pthread_mutex_lock(&sr_z_lock); o->busy = 0; pthread_mutex_unlock(&sr_z_lock);
}
static void sr_z_forget(struct sr_z_owner *o) {
    pthread_mutex_lock(&sr_z_lock); sr_z_slots[o->token & (SR_Z_OWNERS - 1)].owner = NULL;
    pthread_mutex_unlock(&sr_z_lock);
    free(o);
}
static uint32_t sr_z_guest_call(struct sr_z_owner *o, uint32_t target, uint32_t a, uint32_t b, uint32_t c) {
    struct sr_guest_call call = {.target=target,.arguments={a,b,c,0}};
    if (!o->active || !sr_z_window(o->active,o->window)) return 0;
    if (sr_rt_call_guest(&call) != SR_CALL_OK) { fail(o->active, SR_TRAP_IMPORT_UNIMPLEMENTED); return 0; }
    return call.result[0];
}
static void sr_z_guest_free(struct sr_z_owner *o, uint32_t guest) {
    if (o->release) (void)sr_z_guest_call(o,o->release,o->opaque,guest,0);
    else sr_rt_heap_free(guest);
}
static voidpf sr_z_allocate(voidpf opaque, uInt count, uInt width) {
    struct sr_z_owner *o = opaque;
    uint64_t bytes = (uint64_t)count*width;
    if (!bytes || bytes > MARSHAL_GRAPH_LIMIT || !o->active ||
        o->allocation_count==MARSHAL_GRAPH_ITEMS || o->allocation_bytes>MARSHAL_GRAPH_LIMIT-bytes) return NULL;
    struct sr_z_allocation *a = calloc(1,sizeof(*a));
    if (!a) return NULL;
    a->host = calloc(1,(size_t)bytes);
    if (!a->host) { free(a); return NULL; }
    a->guest = o->alloc ? sr_z_guest_call(o,o->alloc,o->opaque,count,width) : sr_rt_heap_malloc(bytes);
    a->bytes = (uint32_t)bytes;
    if (!a->guest) { free(a->host); free(a); return NULL; }
    if (!sr_z_window(o->active,o->window) || !sr_z_span(o->active,a->guest,a->bytes,1)) {
        sr_z_guest_free(o,a->guest); free(a->host); free(a); return NULL;
    }
    if(socket_spans_overlap(a->guest,a->bytes,o->address,56)) {
        fail(o->active,SR_TRAP_IMPORT_UNIMPLEMENTED);sr_z_guest_free(o,a->guest);free(a->host);free(a);return NULL;
    }
    for (struct sr_z_allocation *p=o->allocations;p;p=p->next) {
        if (socket_spans_overlap(a->guest,a->bytes,p->guest,p->bytes)) {
            fail(o->active,SR_TRAP_IMPORT_UNIMPLEMENTED); free(a->host); free(a); return NULL;
        }
    }
    a->next=o->allocations;o->allocations=a;
    ++o->allocation_count;o->allocation_bytes+=(size_t)bytes;
    return a->host;
}
static void sr_z_release(voidpf opaque, voidpf host) {
    struct sr_z_owner *o=opaque;
    struct sr_z_allocation **at=&o->allocations;
    while (*at && (*at)->host!=host) at=&(*at)->next;
    if (!*at) { if(o->active) fail(o->active,SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    struct sr_z_allocation *a=*at;*at=a->next;
    --o->allocation_count;o->allocation_bytes-=a->bytes;
    if (o->active) sr_z_guest_free(o,a->guest);
    else if (!o->alloc) sr_rt_heap_free(a->guest); /* quiescent window teardown */
    free(a->host);free(a);
}
static void sr_z_end_stream(struct sr_z_owner *o) {
    int (*end)(z_streamp)=o->kind==SR_Z_DEFLATE ? sr_z_api.deflate_end_fn : sr_z_api.end_fn;
    if(o->stream.state && end) (void)end(&o->stream);
}
/* Called only at runtime reset/quiescence, never on ordinary entry/TLS paths. */
void sr_marshal_zlib_reset(void) {
    int saved=errno;
    for (unsigned i=1;i<SR_Z_OWNERS;++i) {
        struct sr_z_owner *o=sr_z_slots[i].owner;
        if(!o) continue;
        if(o->file && sr_z_api.close_fn) (void)sr_z_api.close_fn(o->file);
        sr_z_end_stream(o);
        while(o->allocations) sr_z_release(o,o->allocations->host);
        sr_z_forget(o);
    }
    if(sr_z_crc_window==sr_rt_window_base()) sr_rt_heap_free(sr_z_crc_guest);
    sr_z_crc_guest=0;sr_z_crc_window=NULL;
    while(sr_z_messages) {
        struct sr_z_message *m=sr_z_messages;sr_z_messages=m->next;
        if(m->window==sr_rt_window_base()) sr_rt_heap_free(m->guest);
        free(m);
    }
    sr_z_message_count=0;errno=saved;
}

/* Android 7 uncompr.c's utility algorithm, on owned native z_stream storage.
 * Newer uncompress() changes zero-capacity and error-path length behavior.
 * An explicit importer hook remains authoritative over its native operation. */
static int sr_z_uncompress_compat(Bytef *dest,uLongf *size,const Bytef *source,uLong bytes) {
    if(!sr_z_api.init_fn || !sr_z_api.inflate_fn || !sr_z_api.end_fn) return Z_STREAM_ERROR;
    z_stream s={0};s.next_in=(Bytef *)source;s.avail_in=(uInt)bytes;
    s.next_out=dest;s.avail_out=(uInt)*size;
    if((uLong)s.avail_in!=bytes || (uLong)s.avail_out!=*size) return Z_BUF_ERROR;
    int result=sr_z_api.init_fn(&s,15,ZLIB_VERSION,sizeof(s));
    if(result!=Z_OK) return result;
    result=sr_z_api.inflate_fn(&s,Z_FINISH);
    if(result!=Z_STREAM_END) {
        sr_z_api.end_fn(&s);
        return result==Z_NEED_DICT || (result==Z_BUF_ERROR && !s.avail_in) ? Z_DATA_ERROR : result;
    }
    *size=s.total_out;return sr_z_api.end_fn(&s);
}
static void sr_z_buffers(struct sr_marshal_frame *f, unsigned op) {
    uint32_t out=f->core[0], slot=f->core[1], in=f->core[2], bytes=f->core[3];
    if(!sr_z_span(f,slot,4,1)) return;
    uint32_t capacity=sr_z_word(f->window+slot);
    if(socket_spans_overlap(out,capacity,slot,4) || socket_spans_overlap(in,bytes,out,capacity) ||
       socket_spans_overlap(in,bytes,slot,4)) { fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);return; }
    uint8_t *window=f->window;
    uint8_t *source=sr_z_snapshot(f,in,bytes,0), *dest=sr_z_snapshot(f,out,capacity,1);
    if(f->status) goto done;
    if((in&&!source)||(out&&!dest)) { f->result[0]=(uint32_t)Z_MEM_ERROR;goto done; }
    uLongf count=capacity;
    int (*provider)(Bytef *,uLongf *,const Bytef *,uLong) = op==SR_MARSHAL_OP_COMPRESS ?
        sr_hle_import_target("compress",(void *)sr_z_api.compress_fn) :
        sr_hle_import_target("uncompress",(void *)sr_z_api.uncompress_fn);
    if(!provider) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
    if(op==SR_MARSHAL_OP_UNCOMPRESS && provider==sr_z_api.uncompress_fn) provider=sr_z_uncompress_compat;
    int result=provider(dest,&count,source,bytes);
    if(count>capacity) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
    if(!sr_z_window(f,window) || !sr_z_span(f,out,capacity,1) || !sr_z_span(f,slot,4,1)) goto done;
    if(capacity) memcpy(f->window+out,dest,capacity);
    /* Android 7 zlib 1.2.8 updates destLen only on success. Newer native
     * uncompress implementations also update it on errors; preserve LP32 source. */
    put_u32(f->window+slot,result==Z_OK ? (uint32_t)count : capacity);f->result[0]=(uint32_t)result;
 done: free(source);free(dest);
}
static void sr_z_crc(struct sr_marshal_frame *f) {
    uint32_t in=f->core[1],bytes=f->core[2];
    if(in && !sr_z_span(f,in,bytes,0)) return;
    const uint8_t *source=in ? f->window+in : NULL;
    uLong (*provider)(uLong,const Bytef *,uInt)=sr_hle_import_target("crc32",(void *)sr_z_api.crc_fn);
    if(!provider) fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);
    else f->result[0]=(uint32_t)provider(f->core[0],source,bytes);
}
static void sr_z_table(struct sr_marshal_frame *f) {
    const z_crc_t *(*provider)(void)=sr_hle_import_target("get_crc_table",(void *)sr_z_api.table_fn);
    if(!provider) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);return;}
    uint8_t *window=f->window;const z_crc_t *table=provider();
    if(!table || !sr_z_window(f,window)) return;
    uint32_t copy[256];memcpy(copy,table,sizeof(copy));
    pthread_mutex_lock(&sr_z_lock);
    if(sr_z_crc_window!=window) {sr_z_crc_guest=0;sr_z_crc_window=window;}
    if(!sr_z_crc_guest) sr_z_crc_guest=sr_rt_heap_malloc(sizeof(copy));
    uint32_t guest=sr_z_crc_guest;
    if(guest && sr_z_span(f,guest,sizeof(copy),1)) {memcpy(window+guest,copy,sizeof(copy));f->result[0]=guest;}
    else if(!f->status) fail(f,SR_TRAP_WINDOW_RANGE);
    pthread_mutex_unlock(&sr_z_lock);
}

static void sr_z_gzip(struct sr_marshal_frame *f,unsigned op) {
    int ignored;if(!libc_errno_begin(f,&ignored)) return;
    int seed=errno,result_errno=seed;uint8_t *window=f->window;
    uint64_t errno_at=f->context->errno_slot_address;
    struct sr_z_owner *o=NULL;char *path=NULL,*mode=NULL,*buffer=NULL;
    uint32_t at=f->core[1];int length=(int32_t)f->core[2];
    if(op==SR_MARSHAL_OP_GZOPEN) {
        size_t budget=0;int error;
        if(!f->core[0] || !f->core[1]) {fail(f,SR_TRAP_WINDOW_RANGE);goto done;}
        error=sr_printf_string(f,f->core[0],-1,1,&budget,(void **)&path);
        if(!error) error=sr_printf_string(f,f->core[1],-1,1,&budget,(void **)&mode);
        if(error) {fail(f,SR_TRAP_WINDOW_RANGE);goto done;}
        o=sr_z_reserve(f,SR_Z_GZIP,0);if(!o){result_errno=ENOMEM;goto done;}
        gzFile (*provider)(const char *,const char *)=sr_hle_import_target("gzopen",(void *)sr_z_api.open_fn);
        if(!provider || !sr_z_api.close_fn) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
        errno=seed;o->file=provider(path,mode);result_errno=errno;
        if(o->file && sr_z_window(f,window)) f->result[0]=o->token;
    } else {
        o=sr_z_claim(f,f->core[0],SR_Z_GZIP,0);if(!o) goto done;
        if(op==SR_MARSHAL_OP_GZCLOSE) {
            int (*provider)(gzFile)=sr_hle_import_target("gzclose",(void *)sr_z_api.close_fn);
            if(!provider) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            errno=seed;int result=provider(o->file);result_errno=errno;
            o->file=NULL;f->result[0]=(uint32_t)result;
        } else {
            if(length>0) {
                if(socket_spans_overlap(at,(uint32_t)length,(uint32_t)errno_at,4)) {fail(f,SR_TRAP_WINDOW_RANGE);goto done;}
                buffer=sr_z_snapshot(f,at,(uint32_t)length,1);
                if(f->status) goto done;
                if(at&&!buffer) {result_errno=ENOMEM;goto done;}
            }
            char *(*provider)(gzFile,char *,int)=sr_hle_import_target("gzgets",(void *)sr_z_api.gets_fn);
            if(!provider) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            errno=seed;char *result=provider(o->file,buffer,length);result_errno=errno;
            if(result && result!=buffer) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            if(!sr_z_window(f,window) || (length>0 && !sr_z_span(f,at,(uint32_t)length,1))) goto done;
            if(!f->context || f->context->errno_slot_address!=errno_at || !sr_z_span(f,(uint32_t)errno_at,4,1)) goto done;
            if(length>0) memcpy(window+at,buffer,(size_t)length);
            if(result) f->result[0]=at;
        }
    }
 done:
    if(!f->status && sr_z_window(f,window)) {
        if(!f->context || f->context->errno_slot_address!=errno_at || !sr_z_span(f,(uint32_t)errno_at,4,1)) fail(f,SR_TRAP_WINDOW_RANGE);
        else sr_rt_marshal_sync_errno(f,result_errno);
    }
    if(o) {
        if(!o->file || (op==SR_MARSHAL_OP_GZOPEN && f->status)) {
            if(o->file) (void)sr_z_api.close_fn(o->file);
            sr_z_forget(o);
        } else sr_z_unclaim(o);
    }
    free(path);free(mode);free(buffer);
}

static void sr_z_read_stream(struct sr_z_owner *o,const uint8_t *bytes) {
    o->stream.avail_in=sr_z_word(bytes+4);o->stream.total_in=sr_z_word(bytes+8);
    o->stream.avail_out=sr_z_word(bytes+16);o->stream.total_out=sr_z_word(bytes+20);
    o->stream.data_type=(int32_t)sr_z_word(bytes+44);o->stream.adler=sr_z_word(bytes+48);
    o->stream.reserved=sr_z_word(bytes+52);
}
/* Native diagnostics have static source lifetime. Intern guest copies until
 * quiescent reset, including after inflateEnd and failed initialization. */
static uint32_t sr_z_message(struct sr_marshal_frame *f,const char *text) {
    if(!text) return 0;
    size_t length=strnlen(text,SR_Z_MESSAGE);
    if(length==SR_Z_MESSAGE) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);return 0;}
    pthread_mutex_lock(&sr_z_lock);
    struct sr_z_message *m=sr_z_messages;
    while(m && (m->window!=f->window || strcmp(m->text,text))) m=m->next;
    if(!m && sr_z_message_count<MARSHAL_GRAPH_ITEMS) {
        m=calloc(1,sizeof(*m));
        if(m) {
            m->guest=sr_rt_heap_malloc(length+1);m->window=f->window;
            if(!m->guest) {free(m);m=NULL;}
            else {memcpy(m->text,text,length+1);m->next=sr_z_messages;sr_z_messages=m;++sr_z_message_count;}
        }
    }
    uint32_t guest=m ? m->guest : 0;
    if(!guest) fail(f,SR_TRAP_WINDOW_RANGE);
    else if(sr_z_span(f,guest,(uint32_t)length+1,1)) memcpy(f->window+guest,m->text,length+1);
    pthread_mutex_unlock(&sr_z_lock);return guest;
}
static void sr_z_publish(struct sr_marshal_frame *f,struct sr_z_owner *o,uint8_t *bytes,uint32_t msg) {
    put_u32(bytes+4,o->stream.avail_in);put_u32(bytes+8,(uint32_t)o->stream.total_in);
    put_u32(bytes+16,o->stream.avail_out);put_u32(bytes+20,(uint32_t)o->stream.total_out);
    put_u32(bytes+24,msg);put_u32(bytes+28,o->stream.state ? o->token : 0);
    put_u32(bytes+32,o->alloc);put_u32(bytes+36,o->release);put_u32(bytes+40,o->opaque);
    put_u32(bytes+44,(uint32_t)o->stream.data_type);put_u32(bytes+48,(uint32_t)o->stream.adler);
    put_u32(bytes+52,(uint32_t)o->stream.reserved);
    memcpy(f->window+o->address,bytes,56);
}
static void sr_z_stream(struct sr_marshal_frame *f,unsigned op) {
    uint32_t address=f->core[0];uint8_t bytes[56];uint8_t *window=f->window;
    char version[2]={0};
    unsigned kind=op>=SR_MARSHAL_OP_DEFLATE_INIT2 && op<=SR_MARSHAL_OP_DEFLATE_END ? SR_Z_DEFLATE : SR_Z_INFLATE;
    int starts=op==SR_MARSHAL_OP_INFLATE_INIT2 || op==SR_MARSHAL_OP_DEFLATE_INIT2;
    uint32_t memory_level=0,strategy=0;
    if(starts) {
        uint32_t version_at=f->core[2],size=f->core[3];
        if(kind==SR_Z_DEFLATE && (frame_stack_u32(f,0,&memory_level) || frame_stack_u32(f,1,&strategy) ||
                                  frame_stack_u32(f,2,&version_at) || frame_stack_u32(f,3,&size))) return;
        if(!version_at || size!=56) {f->result[0]=(uint32_t)Z_VERSION_ERROR;return;}
        if(!sr_z_span(f,version_at,1,0)) return;
        version[0]=(char)f->window[version_at];
        if(version[0]!=ZLIB_VERSION[0]) {f->result[0]=(uint32_t)Z_VERSION_ERROR;return;}
    }
    if(!address) {f->result[0]=(uint32_t)Z_STREAM_ERROR;return;}
    if(!sr_z_span(f,address,56,1)) return;
    memcpy(bytes,window+address,56);
    struct sr_z_owner *o=NULL;uint8_t *input=NULL,*output=NULL;uint32_t produced=0;
    uint32_t in=sr_z_word(bytes),in_size=sr_z_word(bytes+4),out=sr_z_word(bytes+12),out_size=sr_z_word(bytes+16);
    int result=Z_STREAM_ERROR;
    if(starts) {
        o=sr_z_reserve(f,kind,address);if(!o){result=Z_MEM_ERROR;goto done;}
        o->alloc=sr_z_word(bytes+32);o->release=sr_z_word(bytes+36);o->opaque=o->alloc ? sr_z_word(bytes+40) : 0;
        if((o->alloc&&!sr_rt_guest_entry(o->alloc)) || (o->release&&!sr_rt_guest_entry(o->release))) {
            fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;
        }
        sr_z_read_stream(o,bytes);
        if(o->alloc||o->release) {o->stream.zalloc=sr_z_allocate;o->stream.zfree=sr_z_release;o->stream.opaque=o;}
        if(kind==SR_Z_DEFLATE) {
            int (*provider)(z_streamp,int,int,int,int,int,const char *,int)=
                sr_hle_import_target("deflateInit2_",(void *)sr_z_api.deflate_init_fn);
            if(!provider || !sr_z_api.deflate_end_fn) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            o->active=f;result=provider(&o->stream,(int32_t)f->core[1],(int32_t)f->core[2],(int32_t)f->core[3],
                (int32_t)memory_level,(int32_t)strategy,version,sizeof(z_stream));o->active=NULL;
        } else {
            int (*provider)(z_streamp,int,const char *,int)=sr_hle_import_target("inflateInit2_",(void *)sr_z_api.init_fn);
            if(!provider || !sr_z_api.end_fn) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            o->active=f;result=provider(&o->stream,(int32_t)f->core[1],version,sizeof(z_stream));o->active=NULL;
        }
    } else {
        uint32_t token=sr_z_word(bytes+28);
        if(!token){f->result[0]=(uint32_t)Z_STREAM_ERROR;return;}
        o=sr_z_claim(f,token,kind,address);if(!o) return;
        if(sr_z_word(bytes+32)!=o->alloc || sr_z_word(bytes+36)!=o->release || sr_z_word(bytes+40)!=o->opaque) {
            fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;
        }
        if(op!=SR_MARSHAL_OP_INFLATE && op!=SR_MARSHAL_OP_DEFLATE) {
            sr_z_read_stream(o,bytes);
            int (*provider)(z_streamp)=
                op==SR_MARSHAL_OP_INFLATE_END ? sr_hle_import_target("inflateEnd",(void *)sr_z_api.end_fn) :
                op==SR_MARSHAL_OP_INFLATE_RESET ? sr_hle_import_target("inflateReset",(void *)sr_z_api.reset_fn) :
                op==SR_MARSHAL_OP_DEFLATE_END ? sr_hle_import_target("deflateEnd",(void *)sr_z_api.deflate_end_fn) :
                sr_hle_import_target("deflateReset",(void *)sr_z_api.deflate_reset_fn);
            if(!provider){fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            o->active=f;result=provider(&o->stream);o->active=NULL;
        } else {
            if(socket_spans_overlap(out,out_size,address,56) || socket_spans_overlap(in,in_size,address,56) ||
               socket_spans_overlap(in,in_size,out,out_size)) {fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            if(!sr_z_span(f,in,in_size,0) || !sr_z_span(f,out,out_size,1)) goto done;
            /* Callers feed small inputs into one large output, so only the bytes
             * this call produces are staged and copied, never the whole buffer. */
            input=in ? window+in : NULL;output=out ? malloc(out_size ? out_size : 1) : NULL;
            if(out&&!output){result=Z_MEM_ERROR;goto done;}
            sr_z_read_stream(o,bytes);o->stream.next_in=input;o->stream.next_out=output;
            int (*provider)(z_streamp,int)=kind==SR_Z_DEFLATE ?
                sr_hle_import_target("deflate",(void *)sr_z_api.deflate_fn) :
                sr_hle_import_target("inflate",(void *)sr_z_api.inflate_fn);
            if(!provider){fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;}
            o->active=f;result=provider(&o->stream,(int32_t)f->core[1]);o->active=NULL;
            if(o->stream.avail_in>in_size || o->stream.avail_out>out_size ||
               (uintptr_t)o->stream.next_in!=(uintptr_t)input+in_size-o->stream.avail_in ||
               (uintptr_t)o->stream.next_out!=(uintptr_t)output+out_size-o->stream.avail_out) {
                fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED);goto done;
            }
            produced=out_size-o->stream.avail_out;
            put_u32(bytes,in+in_size-o->stream.avail_in);put_u32(bytes+12,out+produced);
        }
    }
    if(f->status || !sr_z_window(f,window) || !sr_z_span(f,address,56,1) ||
       (output && !sr_z_span(f,out,out_size,1))) goto done;
    uint32_t msg=sr_z_message(f,o->stream.msg);
    if(f->status) goto done;
    if(produced) memcpy(window+out,output,produced);
    sr_z_publish(f,o,bytes,msg);
 done:
    free(output);
    if(o) {
        o->stream.next_in=NULL;o->stream.next_out=NULL;
        if((starts && (result!=Z_OK || f->status)) || !o->stream.state) {
            o->active=f;sr_z_end_stream(o);o->active=NULL;
            while(o->allocations) {o->active=f;sr_z_release(o,o->allocations->host);o->active=NULL;}
            sr_z_forget(o);
        } else sr_z_unclaim(o);
    }
    f->result[0]=(uint32_t)result;
}
static void dispatch_zlib(struct sr_marshal_frame *f,unsigned op) {
    if(!f || f->status) return;
    int saved=errno;pthread_once(&sr_z_once,sr_z_load);
    f->result[0]=0;f->result[1]=0;
    if(op!=SR_MARSHAL_OP_CRC32 || f->core[1]) {
        if(!f->window || !sr_z_window(f,f->window)) goto done;
    }
    switch(op) {
    case SR_MARSHAL_OP_COMPRESS:case SR_MARSHAL_OP_UNCOMPRESS:sr_z_buffers(f,op);break;
    case SR_MARSHAL_OP_CRC32:sr_z_crc(f);break;
    case SR_MARSHAL_OP_GET_CRC_TABLE:sr_z_table(f);break;
    case SR_MARSHAL_OP_GZOPEN:case SR_MARSHAL_OP_GZGETS:case SR_MARSHAL_OP_GZCLOSE:sr_z_gzip(f,op);break;
    default:sr_z_stream(f,op);break;
    }
 done:errno=saved;
}
