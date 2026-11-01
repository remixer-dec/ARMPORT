/* Independent Bionic source comparison, guest PCS and contended native access. */
#include "sr_marshal.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define __atomic_cmpxchg bionic_cmpxchg
#define __atomic_swap bionic_swap
#define __atomic_dec bionic_dec
#define __atomic_inc bionic_inc
#include "reference/bionic_arm_atomics.c"
#undef __atomic_cmpxchg
#undef __atomic_swap
#undef __atomic_dec
#undef __atomic_inc

extern int sr_test_atomic_deny_read, sr_test_atomic_deny_write;
void sr_marshal_hostcall___atomic_cmpxchg(struct sr_marshal_frame *);
void sr_marshal_hostcall___atomic_dec(struct sr_marshal_frame *);
void sr_marshal_hostcall___atomic_inc(struct sr_marshal_frame *);
void sr_marshal_hostcall___atomic_swap(struct sr_marshal_frame *);
void sr_thunk___atomic_cmpxchg(void);
void sr_thunk___atomic_dec(void);
void sr_thunk___atomic_inc(void);
void sr_thunk___atomic_swap(void);
struct capture { uint32_t result[2], nzcv, context; uint8_t vectors[64]; uint32_t sp, window; };
void invoke_window_bridge(void (*)(void), const uint32_t *, struct sr_thread_context *,
                          struct capture *, void *);
static const struct {
    unsigned operation;
    void (*call)(struct sr_marshal_frame *);
    void (*thunk)(void);
    unsigned pointer;
} operations[] = {
    {SR_MARSHAL_OP_ATOMIC_CMPXCHG, sr_marshal_hostcall___atomic_cmpxchg, sr_thunk___atomic_cmpxchg, 2},
    {SR_MARSHAL_OP_ATOMIC_DEC, sr_marshal_hostcall___atomic_dec, sr_thunk___atomic_dec, 0},
    {SR_MARSHAL_OP_ATOMIC_INC, sr_marshal_hostcall___atomic_inc, sr_thunk___atomic_inc, 0},
    {SR_MARSHAL_OP_ATOMIC_SWAP, sr_marshal_hostcall___atomic_swap, sr_thunk___atomic_swap, 1},
};
static unsigned cases;
static uint8_t *memory;
static struct sr_thread_context *context;
#define CELL 0x20000u
static struct sr_marshal_frame make_frame(unsigned op, uint32_t expected, uint32_t desired, uint32_t address) {
    struct sr_marshal_frame f = {.window=memory, .context=context, .guest_sp=0x8000,
                                .core={expected, desired, 0, 0xfeedbeef}, .result={0xaa,0xbb}};
    f.core[operations[op].pointer] = address;
    return f;
}
static uint32_t source(unsigned op, uint32_t *word, uint32_t expected, uint32_t desired) {
    switch(op) {
    case 0: return (uint32_t)bionic_cmpxchg((int)expected,(int)desired,(volatile int *)word);
    case 1: return (uint32_t)bionic_dec((volatile int *)word);
    case 2: return (uint32_t)bionic_inc((volatile int *)word);
    default: return (uint32_t)bionic_swap((int)expected,(volatile int *)word);
    }
}
static void compare_at(unsigned op, uint32_t initial, uint32_t expected, uint32_t desired, uint32_t address) {
    uint32_t reference = initial, result = source(op,&reference,expected,desired);
    for(unsigned route=0; route<3; ++route) {
        memcpy(memory+address,&initial,4);
        struct sr_marshal_frame f=make_frame(op,expected,desired,address);
        errno=EDOM;
        uint32_t guest_errno; memcpy(&guest_errno,memory+context->errno_slot_address,4);
        if(route==0) sr_rt_marshal_dispatch(&f,operations[op].operation);
        else if(route==1) operations[op].call(&f);
        else {
            struct capture out={0};
            invoke_window_bridge(operations[op].thunk,f.core,context,&out,memory);
            f.result[0]=out.result[0]; f.result[1]=out.result[1];
            assert(out.nzcv==0xabcd && out.context && out.sp==0x1230 && out.window==(uint32_t)(uintptr_t)memory);
            for(unsigned i=0;i<64;++i) assert(out.vectors[i]==(uint8_t)(0x14+(i/16)*0x11));
        }
        uint32_t actual, after_errno;
        memcpy(&actual,memory+address,4); memcpy(&after_errno,memory+context->errno_slot_address,4);
        assert(!f.status && f.result[0]==result && f.result[1]==0 && actual==reference);
        assert(errno==EDOM && after_errno==guest_errno);
        ++cases;
    }
}
#define compare(op,initial,expected,desired) compare_at(op,initial,expected,desired,CELL)

#define THREADS 4u
#define ITERATIONS 4096u
struct worker { unsigned index, mode; uint8_t *seen; };
static void *contend(void *arg) {
    struct worker *w=arg;
    for(unsigned i=0;i<ITERATIONS;++i) {
        uint32_t result=0;
        if(w->mode==0) { /* Every returned old value must be unique. */
            if(w->index & 1) result=(uint32_t)bionic_inc((volatile int *)(memory+CELL));
            else {
                struct sr_marshal_frame f=make_frame(2,0,0,CELL);
                operations[2].call(&f); assert(!f.status); result=f.result[0];
            }
        } else { /* Retry CAS against source-native atomic peers. */
            for(;;) {
                uint32_t old=__atomic_load_n((uint32_t *)(memory+CELL),__ATOMIC_SEQ_CST);
                if(w->index & 1) result=(uint32_t)bionic_cmpxchg((int)old,(int)(old+1),(volatile int *)(memory+CELL));
                else {
                    struct sr_marshal_frame f=make_frame(0,old,old+1,CELL);
                    operations[0].call(&f); assert(!f.status); result=f.result[0];
                }
                if(!result){result=old;break;}
            }
        }
        assert(result<THREADS*ITERATIONS);
        assert(!w->seen[result]); w->seen[result]=1; /* Per-thread private table. */
    }
    return NULL;
}

/* Store-buffering with seq_cst RMWs: both reads cannot see zero. The barriers
 * here only delimit iterations; the operations provide the tested ordering. */
static pthread_barrier_t start, finish;
static uint32_t observed[2];
static void *order_worker(void *arg) {
    unsigned side=(unsigned)(uintptr_t)arg;
    for(unsigned i=0;i<1024;++i) {
        pthread_barrier_wait(&start);
        struct sr_marshal_frame f=make_frame(3,1,0,CELL+side*4);
        operations[3].call(&f); assert(!f.status);
        f=make_frame(0,0,0,CELL+(1-side)*4);
        operations[0].call(&f); assert(!f.status);
        observed[side]=f.result[0];
        pthread_barrier_wait(&finish);
    }
    return NULL;
}

int sr_test_legacy_atomics(uint8_t *bytes, size_t capacity, struct sr_thread_context *ctx) {
    memory=bytes; context=ctx; assert(capacity>CELL+16);
    const uint32_t values[]={0,1,2,0x7fffffff,0x80000000,0xfffffffe,0xffffffff,0xa5c3e719};
    for(unsigned op=0;op<4;++op) for(unsigned i=0;i<sizeof(values)/sizeof(values[0]);++i)
        for(unsigned j=0;j<sizeof(values)/sizeof(values[0]);++j)
            compare(op,values[i],values[j],values[(j+3)%8]);
    uint32_t random=0xc001d00d;
    for(unsigned i=0;i<256;++i) {
        random=random*1664525u+1013904223u;
        for(unsigned op=0;op<4;++op) compare(op,random,i&1?random:~random,random^0x87654321);
    }
    for(unsigned op=0;op<4;++op) {
        compare_at(op,0xffffffff,0xffffffff,7,(uint32_t)capacity-4);
        compare_at(op,0,0,7,4);
        compare_at(op,3,3,7,0xfffc);
        uint32_t invalid[]={0,1,CELL+1,CELL+2,CELL+3,(uint32_t)capacity,UINT32_MAX-3,UINT32_MAX};
        for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i) {
            struct sr_marshal_frame f=make_frame(op,0,1,invalid[i]);
            operations[op].call(&f);
            assert(f.status==SR_TRAP_WINDOW_RANGE && f.result[0]==0xaa && f.result[1]==0xbb); ++cases;
        }
        for(unsigned deny=0;deny<2;++deny) {
            struct sr_marshal_frame f=make_frame(op,0,1,CELL);
            uint32_t sentinel=0x12345678; memcpy(memory+CELL,&sentinel,4);
            sr_test_atomic_deny_read=!deny; sr_test_atomic_deny_write=deny;
            operations[op].call(&f);
            sr_test_atomic_deny_read=sr_test_atomic_deny_write=0;
            uint32_t actual;memcpy(&actual,memory+CELL,4);
            assert(f.status==SR_TRAP_WINDOW_RANGE && actual==sentinel); ++cases;
            f=make_frame(op,0,1,CELL); operations[op].call(&f); assert(!f.status); ++cases;
        }
        struct sr_marshal_frame f=make_frame(op,0,1,CELL);f.window=NULL;
        operations[op].call(&f); assert(f.status==SR_TRAP_WINDOW_RANGE); ++cases;
        f=make_frame(op,0,1,CELL);f.status=SR_TRAP_HANDLE_INVALID;
        operations[op].call(&f); assert(f.status==SR_TRAP_HANDLE_INVALID && f.result[0]==0xaa); ++cases;
        f=make_frame(op,0,1,CELL);f.context=NULL;
        operations[op].call(&f); assert(!f.status); ++cases;
        f=make_frame(op,0,1,CELL);
        sr_rt_marshal_dispatch_import(&f,operations[op].operation,(void *)operations[op].call);
        assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED); ++cases;
    }
    for(unsigned mode=0;mode<2;++mode) {
        pthread_t threads[THREADS]; struct worker workers[THREADS];
        uint8_t seen[THREADS][THREADS*ITERATIONS]; memset(seen,0,sizeof(seen));
        memset(memory+CELL,0,4);
        for(unsigned t=0;t<THREADS;++t) {
            workers[t]=(struct worker){t,mode,seen[t]};
            assert(!pthread_create(&threads[t],NULL,contend,&workers[t]));
        }
        for(unsigned t=0;t<THREADS;++t) assert(!pthread_join(threads[t],NULL));
        for(unsigned i=0;i<THREADS*ITERATIONS;++i) {
            unsigned total=0; for(unsigned t=0;t<THREADS;++t) total+=seen[t][i]; assert(total==1);
        }
        uint32_t actual; memcpy(&actual,memory+CELL,4); assert(actual==THREADS*ITERATIONS); ++cases;
    }
    assert(!pthread_barrier_init(&start,NULL,3) && !pthread_barrier_init(&finish,NULL,3));
    pthread_t threads[2];
    for(unsigned t=0;t<2;++t) assert(!pthread_create(&threads[t],NULL,order_worker,(void *)(uintptr_t)t));
    for(unsigned i=0;i<1024;++i) {
        memset(memory+CELL,0,8); pthread_barrier_wait(&start); pthread_barrier_wait(&finish);
        assert(observed[0] || observed[1]); ++cases;
    }
    for(unsigned t=0;t<2;++t) assert(!pthread_join(threads[t],NULL));
    assert(!pthread_barrier_destroy(&start) && !pthread_barrier_destroy(&finish));
    printf("LEGACY_ATOMICS decision=PASS cases=%u contended_updates=%u ordering_iterations=1024\n",cases,2*THREADS*ITERATIONS);
    return 0;
}
