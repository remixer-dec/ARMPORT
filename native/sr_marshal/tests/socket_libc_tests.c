#include "contract_fixture.h"
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

CONTRACT_DECL(recvfrom); CONTRACT_DECL(sendto);
static const struct contract_call calls[] = {
    CONTRACT_CALL(RECVFROM, recvfrom), CONTRACT_CALL(SENDTO, sendto),
};
static uint8_t *memory;
static struct sr_thread_context *context;
static const uint32_t payload_at=0x40001, address_at=0x50003, length_at=0x60001;
static unsigned cases, provider_calls;
static const uint8_t bytes[]={0,1,2,0,0xff,0x80,7,8,9,10,11,12,13,14,15,16,17};

static void seed(void) { contract_put(memory+context->errno_slot_address,EDOM); errno=EBUSY; }
static void check_errno(int expected) {
    assert(contract_word(memory+context->errno_slot_address)==(uint32_t)expected && errno==EBUSY);
}
static struct sr_marshal_frame frame(int fd, uint32_t buffer, uint32_t n, int flags,
                                     uint32_t address, uint32_t length) {
    contract_put(memory+0x1230,address); contract_put(memory+0x1234,length);
    return (struct sr_marshal_frame){.context=context,.window=memory,.guest_sp=0x1230,
        .core={(uint32_t)fd,buffer,n,(uint32_t)flags}};
}
struct pair { int fd[2]; struct sockaddr_storage address[2]; socklen_t length[2]; };
static struct pair make_pair(int family) {
    struct pair p={0};
    for(unsigned i=0;i<2;++i) {
        p.fd[i]=socket(family,SOCK_DGRAM,0); assert(p.fd[i]>=0);
        struct timeval timeout={.tv_sec=2};
        assert(setsockopt(p.fd[i],SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0);
        if(family==AF_INET) {
            struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
            assert(bind(p.fd[i],(struct sockaddr *)&a,sizeof(a))==0);
        } else if(family==AF_INET6) {
            struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
            assert(bind(p.fd[i],(struct sockaddr *)&a,sizeof(a))==0);
        } else {
            /* Abstract Unix names include embedded NUL and non-text bytes. */
            struct sockaddr_un a={.sun_family=AF_UNIX};
            int written=snprintf(a.sun_path+1,sizeof(a.sun_path)-1,"sr-socket-%ld-%u",(long)getpid(),i);
            assert(written>0 && written<80); a.sun_path[written+2]=(char)0xfe;
            socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+written+3);
            assert(bind(p.fd[i],(struct sockaddr *)&a,length)==0);
        }
        p.length[i]=sizeof(p.address[i]);
        assert(getsockname(p.fd[i],(struct sockaddr *)&p.address[i],&p.length[i])==0);
    }
    return p;
}
static void queue(struct pair *p,size_t n) {
    assert(sendto(p->fd[0],bytes,n,0,(struct sockaddr *)&p->address[1],p->length[1])==(ssize_t)n);
}
static void drain(struct pair *p,size_t n) {
    uint8_t b[64]; assert(recvfrom(p->fd[1],b,sizeof(b),0,NULL,NULL)==(ssize_t)n);
    assert(!memcmp(b,bytes,n));
}
static void real_send(struct pair *p,unsigned route,size_t n,int connected,int null_payload) {
    memcpy(memory+payload_at,bytes,sizeof(bytes));
    memcpy(memory+address_at,&p->address[1],p->length[1]);
    const struct sockaddr *destination=connected?NULL:(struct sockaddr *)&p->address[1];
    socklen_t length=connected?UINT32_MAX:p->length[1];
    errno=EDOM;
    ssize_t expected=sendto(p->fd[0],n?bytes:NULL,n,MSG_NOSIGNAL,destination,length);
    int expected_errno=errno; assert(expected==(ssize_t)n); drain(p,n);
    struct sr_marshal_frame f=frame(p->fd[0],null_payload?0:n?payload_at:UINT32_MAX,
        (uint32_t)n,MSG_NOSIGNAL,connected?0:address_at,length);
    seed(); contract_invoke(calls[1],route,&f);
    assert(!f.status && (int32_t)f.result[0]==expected && f.result[1]==0);
    check_errno(expected_errno); drain(p,n); ++cases;
}
static void real_receive(struct pair *p,unsigned route,size_t n,uint32_t capacity,
                         int flags,uint32_t address_capacity,unsigned optional) {
    uint8_t expected[64], address[128];
    memset(expected,0xa5,sizeof(expected)); memset(address,0xa5,sizeof(address));
    socklen_t length=address_capacity;
    queue(p,n); errno=EDOM;
    ssize_t result=recvfrom(p->fd[1],expected,capacity,flags,
        optional==1?NULL:(struct sockaddr *)address,optional==2?NULL:&length);
    int expected_errno=errno;
    if(flags&MSG_PEEK) drain(p,n);
    queue(p,n);
    memset(memory+payload_at,0xa5,sizeof(expected)); memset(memory+address_at,0xa5,sizeof(address));
    contract_put(memory+length_at,address_capacity);
    struct sr_marshal_frame f=frame(p->fd[1],capacity?payload_at:UINT32_MAX,capacity,flags,
        optional==1?0:address_at,optional==1?UINT32_MAX:optional==2?0:length_at);
    seed(); contract_invoke(calls[0],route,&f);
    assert(!f.status && (int32_t)f.result[0]==result && f.result[1]==0);
    check_errno(expected_errno);
    if(result>=0) {
        assert(!memcmp(memory+payload_at,expected,sizeof(expected)));
        if(!optional) {
            assert(contract_word(memory+length_at)==length);
            assert(!memcmp(memory+address_at,address,sizeof(address)));
        }
    } else {
        for(unsigned i=0;i<sizeof(expected);++i) assert(memory[payload_at+i]==0xa5);
        assert(contract_word(memory+length_at)==address_capacity);
    }
    if(flags&MSG_PEEK) drain(p,n);
    ++cases;
}

/* Typed providers independently observe native widths, pointer alignment,
 * ignored arguments and transactional publication beyond real kernel cases. */
static int mode, seen_fd, seen_flags;
static size_t seen_size;
static socklen_t seen_length;
static int saw_payload, saw_address, saw_length;
static void observe(int fd,const void *p,size_t n,int flags,const struct sockaddr *a) {
    ++provider_calls; seen_fd=fd; seen_flags=flags; seen_size=n;
    saw_payload=p!=NULL; saw_address=a!=NULL;
    assert(!p || (uintptr_t)p<(uintptr_t)memory || (uintptr_t)p>=(uintptr_t)memory+0x800000);
    assert(!a || (uintptr_t)a%_Alignof(struct sockaddr_storage)==0);
}
static ssize_t fake_recv(int fd,void *p,size_t n,int flags,struct sockaddr *a,socklen_t *length) {
    observe(fd,p,n,flags,a); saw_length=length!=NULL; seen_length=length?*length:0;
    if(n) memset(p,0x37,n);
    if(a && length) { memset(a,0x3a,*length); *length=23; }
    if(mode==1) {errno=EIO;return -1;}
    if(mode==2) return (ssize_t)INT32_MAX+1;
    if(mode==3) return -2;
    if(mode==4) return (ssize_t)n+7;
    return n<3?(ssize_t)n:3;
}
static ssize_t fake_send(int fd,const void *p,size_t n,int flags,const struct sockaddr *a,socklen_t length) {
    observe(fd,p,n,flags,a); seen_length=length;
    if(n) assert(!memcmp(p,bytes,n));
    if(a && length) assert(!memcmp(a,memory+address_at,length));
    if(mode==1) {errno=EIO;return -1;}
    if(mode==2) return (ssize_t)INT32_MAX+1;
    if(mode==3) return -2;
    return (ssize_t)n;
}
static ssize_t whole_recv(int fd,void *p,size_t n,int flags,struct sockaddr *a,socklen_t *length) {
    (void)fd;(void)flags;(void)a;(void)length;memset(p,0x37,n);return (ssize_t)n;
}
static ssize_t whole_send(int fd,const void *p,size_t n,int flags,const struct sockaddr *a,socklen_t length) {
    (void)fd;(void)flags;(void)a;(void)length;assert(!memcmp(p,memory+0x400000,n));return (ssize_t)n;
}
static void test_large_payload(void) {
    const uint32_t size=0x180000;
    for(unsigned receive=0;receive<2;++receive) {
        memset(memory+0x400000,0xa5,size+1);
        struct sr_marshal_frame f=frame(-71,0x400000,size,0,0,0);
        seed();sr_rt_marshal_dispatch_import(&f,calls[receive?0:1].operation,
            receive?(void *)whole_recv:(void *)whole_send);
        assert(!f.status && f.result[0]==size);check_errno(EDOM);
        assert(memory[0x400000+size-1]==(receive?0x37:0xa5) && memory[0x400000+size]==0xa5);++cases;
    }
}
static void test_providers(void) {
    for(unsigned receive=0;receive<2;++receive) for(mode=0;mode<5;++mode) {
        memset(memory+payload_at,receive?0xa5:0,sizeof(bytes));
        if(!receive) memcpy(memory+payload_at,bytes,sizeof(bytes));
        memset(memory+address_at,0xa5,64); contract_put(memory+length_at,7);
        struct sr_marshal_frame f=frame(-71,payload_at,sizeof(bytes),INT_MIN,address_at,receive?length_at:7);
        seed(); sr_rt_marshal_dispatch_import(&f,calls[receive?0:1].operation,
            receive?(void *)fake_recv:(void *)fake_send);
        assert(!f.status && seen_fd==-71 && seen_flags==INT_MIN && seen_size==sizeof(bytes) && seen_length==7);
        int error=mode==1?EIO:mode==2||mode==3?EOVERFLOW:EDOM;
        check_errno(error);
        assert((int32_t)f.result[0]==(mode>=1&&mode<=3?-1:receive?mode==4?(int)sizeof(bytes)+7:3:(int)sizeof(bytes)));
        if(receive) {
            unsigned copied=mode==0?3:mode==4?sizeof(bytes):0;
            for(unsigned i=0;i<sizeof(bytes);++i) assert(memory[payload_at+i]==(i<copied?0x37:0xa5));
            for(unsigned i=0;i<64;++i) assert(memory[address_at+i]==(mode==0||mode==4?i<7?0x3a:0xa5:0xa5));
            assert(contract_word(memory+length_at)==(mode==0||mode==4?23:7));
        }
        ++cases;
    }
    mode=0;
    /* Adjacent receive regions are supported; only genuine overlap is denied. */
    contract_put(memory+length_at,7);
    struct sr_marshal_frame adjacent=frame(-71,length_at+4,17,0,length_at+21,length_at);
    seed();sr_rt_marshal_dispatch_import(&adjacent,SR_MARSHAL_OP_RECVFROM,(void *)fake_recv);
    assert(!adjacent.status && adjacent.result[0]==3 && contract_word(memory+length_at)==23);
    check_errno(EDOM);++cases;
    /* Input aliasing has no output-capacity dependency and is valid for send. */
    memcpy(memory+address_at,bytes,sizeof(bytes));
    adjacent=frame(-71,address_at,sizeof(bytes),0,address_at,sizeof(bytes));
    seed();sr_rt_marshal_dispatch_import(&adjacent,SR_MARSHAL_OP_SENDTO,(void *)fake_send);
    assert(!adjacent.status && adjacent.result[0]==sizeof(bytes));check_errno(EDOM);++cases;
    for(unsigned receive=0;receive<2;++receive) for(unsigned pointers=0;pointers<4;++pointers) {
        contract_put(memory+length_at,0);
        struct sr_marshal_frame f=frame(-71,pointers&1?UINT32_MAX:0,0,INT_MAX,
            pointers&2?UINT32_MAX:0,receive?length_at:0);
        seed(); sr_rt_marshal_dispatch_import(&f,calls[receive?0:1].operation,
            receive?(void *)fake_recv:(void *)fake_send);
        assert(!f.status && !f.result[0] && saw_payload==(int)(pointers&1) && saw_address==(int)((pointers>>1)&1));
        if(receive) assert(saw_length==(int)((pointers>>1)&1));
        check_errno(EDOM); ++cases;
    }
    /* Output-only receive memory and read-only send input each generalize. */
    for(unsigned receive=0;receive<2;++receive) {
        memcpy(memory+payload_at,bytes,sizeof(bytes)); memset(memory+address_at,0xa5,64);
        contract_put(memory+length_at,7);
        struct sr_marshal_frame f=frame(-71,payload_at,sizeof(bytes),0,address_at,receive?length_at:7);
        if(receive) {sr_test_read_low=payload_at;sr_test_read_high=address_at+7;}
        else {sr_test_write_low=payload_at;sr_test_write_high=address_at+7;}
        seed(); sr_rt_marshal_dispatch_import(&f,calls[receive?0:1].operation,
            receive?(void *)fake_recv:(void *)fake_send);
        assert(!f.status); check_errno(EDOM); ++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    for(unsigned receive=0;receive<2;++receive) for(unsigned kind=0;kind<16;++kind) {
        memcpy(memory+payload_at,bytes,sizeof(bytes)); memset(memory+address_at,0xa5,64);
        contract_put(memory+length_at,7);
        struct sr_marshal_frame f=frame(-71,payload_at,sizeof(bytes),0,address_at,receive?length_at:7);
        uint32_t deny=0;
        switch(kind) {
        case 0: f.core[1]=0; break;
        case 1: f.core[1]=UINT32_MAX-3; break;
        case 2: f.core[2]=UINT32_MAX-payload_at; break;
        case 3: contract_put(memory+0x1230,UINT32_MAX-3); break;
        case 4: if(receive) contract_put(memory+length_at,(1U<<20)+1); else contract_put(memory+0x1234,(1U<<20)+1); break;
        case 5: f.guest_sp=UINT32_MAX-2; break;
        case 6: deny=0x1234; break;
        case 7: deny=payload_at+sizeof(bytes)-1; break;
        case 8: deny=address_at+6; break;
        case 9: deny=(uint32_t)context->errno_slot_address; break;
        case 10: if(receive) contract_put(memory+0x1234,UINT32_MAX-2); else f.core[1]=UINT32_MAX; break;
        case 11: deny=receive?length_at+3:payload_at; break;
        case 12: if(receive) contract_put(memory+0x1230,payload_at+1); else f.core[1]=0; break;
        case 13: if(receive) contract_put(memory+0x1234,payload_at+1); else f.core[1]=0; break;
        case 14: if(receive) contract_put(memory+0x1230,length_at+1); else f.core[1]=0; break;
        case 15: deny=(uint32_t)context->errno_slot_address+3; break;
        }
        /* Length-alias case needs a small valid capacity before overlap check. */
        if(receive && kind==13) contract_put(memory+payload_at+1,7);
        if(deny) {
            if(kind==6 || !receive) {sr_test_read_low=deny;sr_test_read_high=deny+1;}
            else {sr_test_write_low=deny;sr_test_write_high=deny+1;}
        }
        unsigned before=provider_calls; seed();
        sr_rt_marshal_dispatch_import(&f,calls[receive?0:1].operation,receive?(void *)fake_recv:(void *)fake_send);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before && errno==EBUSY); ++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned a_calls,b_calls;
static struct sr_marshal_frame nested;
static ssize_t hook_b_recv(int fd,void *p,size_t n,int flags,struct sockaddr *a,socklen_t *l) {
    ++b_calls; return fake_recv(fd,p,n,flags,a,l);
}
static ssize_t hook_b_send(int fd,const void *p,size_t n,int flags,const struct sockaddr *a,socklen_t l) {
    ++b_calls; return fake_send(fd,p,n,flags,a,l);
}
static void nest(unsigned op) {
    struct sr_marshal_frame f=nested;
    importer_b(op,&f); assert(!f.status && !f.result[0]);
}
static ssize_t hook_a_recv(int fd,void *p,size_t n,int flags,struct sockaddr *a,socklen_t *l) {
    ++a_calls; nest(SR_MARSHAL_OP_SENDTO); return fake_recv(fd,p,n,flags,a,l);
}
static ssize_t hook_a_send(int fd,const void *p,size_t n,int flags,const struct sockaddr *a,socklen_t l) {
    ++a_calls; nest(SR_MARSHAL_OP_RECVFROM); return fake_send(fd,p,n,flags,a,l);
}
static void test_imports(struct pair *p) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL); assert(a&&b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import"); assert(importer_a&&importer_b);
    const char *symbols[]={"recvfrom","sendto"};
    void *hooks_a[]={(void *)hook_a_recv,(void *)hook_a_send};
    void *hooks_b[]={(void *)hook_b_recv,(void *)hook_b_send};
    void *original_a[2],*original_b[2];
    for(unsigned i=0;i<2;++i) {
        original_a[i]=contract_import_patch(a,symbols[i],hooks_a[i]);
        original_b[i]=contract_import_patch(b,symbols[i],hooks_b[i]);
    }
    nested=frame(-71,0,0,INT_MIN,0,0); nested.guest_sp=0x1500;
    contract_put(memory+0x1500,0);contract_put(memory+0x1504,0);mode=0;
    for(unsigned i=0;i<2;++i) {
        struct sr_marshal_frame f=frame(-71,0,0,INT_MIN,0,UINT32_MAX);
        unsigned old_a=a_calls,old_b=b_calls;
        seed(); importer_a(calls[i].operation,&f);
        assert(!f.status && !f.result[0] && a_calls==old_a+1 && b_calls==old_b+1);check_errno(EDOM);
        importer_b(calls[i].operation,&f);
        assert(!f.status && !f.result[0] && a_calls==old_a+1 && b_calls==old_b+2);check_errno(EDOM);
        contract_import_patch(a,symbols[i],NULL);
        memcpy(memory+payload_at,bytes,sizeof(bytes));
        memcpy(memory+address_at,&p->address[1],p->length[1]);
        if(!i) { queue(p,sizeof(bytes)); f=frame(p->fd[1],payload_at,sizeof(bytes),0,0,UINT32_MAX); }
        else f=frame(p->fd[0],payload_at,sizeof(bytes),0,address_at,p->length[1]);
        seed(); importer_a(calls[i].operation,&f);
        assert(!f.status && f.result[0]==sizeof(bytes) && a_calls==old_a+1 && b_calls==old_b+2);
        check_errno(EDOM); if(i)drain(p,sizeof(bytes)); cases+=3;
        contract_import_patch(a,symbols[i],original_a[i]);
    }
    for(unsigned i=0;i<2;++i) contract_import_patch(b,symbols[i],original_b[i]);
    dlclose(a);dlclose(b);
    puts("SOCKET_IMPORTS decision=PASS importers=2 slots=4 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *window,size_t capacity,struct sr_thread_context *ctx) {
    assert(capacity>=0x90000);memory=window;context=ctx;
    const int families[]={AF_INET,AF_INET6,AF_UNIX};
    for(unsigned family=0;family<3;++family) {
        struct pair p=make_pair(families[family]);
        for(unsigned route=0;route<3;++route) {
            real_send(&p,route,0,0,1);real_send(&p,route,0,0,0);
            real_send(&p,route,sizeof(bytes),0,0);
            real_receive(&p,route,0,32,0,128,0);
            real_receive(&p,route,sizeof(bytes),32,0,128,0);
            real_receive(&p,route,sizeof(bytes),4,0,3,0);
            real_receive(&p,route,sizeof(bytes),4,MSG_TRUNC,128,0);
            real_receive(&p,route,sizeof(bytes),4,MSG_PEEK,128,0);
            real_receive(&p,route,sizeof(bytes),0,MSG_TRUNC,0,0);
            real_receive(&p,route,sizeof(bytes),32,0,0,1);
            real_receive(&p,route,sizeof(bytes),32,0,128,2);
            struct sr_marshal_frame f=frame(p.fd[1],payload_at,32,MSG_DONTWAIT,0,UINT32_MAX);
            seed();contract_invoke(calls[0],route,&f);
            assert(!f.status && (int32_t)f.result[0]==-1);check_errno(EAGAIN);++cases;
            for(unsigned i=0;i<2;++i) {
                f=frame(-1,payload_at,32,INT_MIN,0,0); seed();contract_invoke(calls[i],route,&f);
                assert(!f.status && (int32_t)f.result[0]==-1);check_errno(EBADF);++cases;
            }
        }
        assert(connect(p.fd[0],(struct sockaddr *)&p.address[1],p.length[1])==0);
        for(unsigned route=0;route<3;++route) real_send(&p,route,sizeof(bytes),1,0);
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
        if(!family) test_imports(&p);
#endif
        assert(close(p.fd[0])==0 && close(p.fd[1])==0);
    }
    test_providers();test_large_payload();
    printf("SOCKET_LIBC decision=PASS cases=%u families=3 guest_pcs=PASS source_oracle=PASS bounds=PASS errno=PASS\n",cases);
    return 0;
}
