#include "contract_fixture.h"
#include <errno.h>
#include <stdio.h>
#include <wchar.h>
#include <wctype.h>

#define PREDICATE(name) \
    void sr_hostcall_##name(struct sr_marshal_frame *); void sr_thunk_##name(void)
PREDICATE(iswalnum); PREDICATE(iswalpha); PREDICATE(iswdigit);
PREDICATE(iswspace); PREDICATE(iswupper); PREDICATE(iswxdigit);
#define PRED_CALL(name) {0, sr_hostcall_##name, sr_thunk_##name}
static const struct contract_call predicates[]={PRED_CALL(iswalnum),PRED_CALL(iswalpha),
    PRED_CALL(iswdigit),PRED_CALL(iswspace),PRED_CALL(iswupper),PRED_CALL(iswxdigit)};

CONTRACT_DECL(mbrlen); CONTRACT_DECL(mbsrtowcs);
CONTRACT_DECL(wcsrtombs); CONTRACT_DECL(wcscpy);
static const struct contract_call calls[] = {
    CONTRACT_CALL(MBRLEN, mbrlen), CONTRACT_CALL(MBSRTOWCS, mbsrtowcs),
    CONTRACT_CALL(WCSRTOMBS, wcsrtombs), CONTRACT_CALL(WCSCPY, wcscpy),
};
static unsigned provider_calls;
static size_t counted_mbrlen(const char *s, size_t n, mbstate_t *state) {
    ++provider_calls; return mbrlen(s, n, state);
}
static size_t bad_pointer(wchar_t *dst, const char **src, size_t n, mbstate_t *state) {
    (void)dst; (void)n; (void)state; *src = (const char *)(uintptr_t)1; return 0;
}
static size_t oversized(const char *s, size_t n, mbstate_t *state) {
    (void)s; (void)n; (void)state; return (size_t)UINT32_MAX + 1;
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*wide_import_call)(unsigned, struct sr_marshal_frame *);
static wide_import_call importer_b;
static struct sr_marshal_frame import_nested;
static unsigned imported_a_calls, imported_b_calls, string_calls, copy_calls;
static uint8_t *import_memory;
static size_t imported_b(const char *s, size_t n, mbstate_t *state) {
    ++imported_b_calls; return mbrlen(s,n,state);
}
static void nested_import(void) {
    struct sr_marshal_frame inner=import_nested;
    importer_b(SR_MARSHAL_OP_MBRLEN,&inner);
    assert(!inner.status && inner.result[0]==1);
}
static size_t imported_a(const char *s, size_t n, mbstate_t *state) {
    ++imported_a_calls; nested_import(); return mbrlen(s,n,state);
}
static size_t imported_wide(wchar_t *dst, const char **src, size_t n, mbstate_t *state) {
    assert(dst && src && *src && state);
    assert((uintptr_t)*src < (uintptr_t)import_memory ||
           (uintptr_t)*src >= (uintptr_t)import_memory+2*1024*1024);
    ++string_calls; nested_import(); return mbsrtowcs(dst,src,n,state);
}
static size_t imported_bytes(char *dst, const wchar_t **src, size_t n, mbstate_t *state) {
    assert(dst && src && *src && state);
    ++string_calls; nested_import(); return wcsrtombs(dst,src,n,state);
}
static wchar_t *imported_copy(wchar_t *dst, const wchar_t *src) {
    ++copy_calls; nested_import();
    wchar_t *result=wcscpy(dst,src); dst[0]='M'; return result;
}
static void test_wide_imports(uint8_t *memory, struct sr_thread_context *context) {
    import_memory=memory;
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    if (!a || !b) { fprintf(stderr,"wide importer dlopen: %s\n",dlerror()); assert(a && b); }
    wide_import_call importer_a=(wide_import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(wide_import_call)dlsym(b,"sr_test_contract_import");
    assert(importer_a && importer_b);
    const char *symbols[]={"mbrlen","mbsrtowcs","wcsrtombs","wcscpy"};
    for(unsigned i=0;i<4;++i) assert(contract_import_slot(a,symbols[i]) && contract_import_slot(b,symbols[i]));
    const uint32_t input=0x60001, output=0x61003, slot=0x62001, state_at=0x63003;
    strcpy((char *)memory+input,"A");memset(memory+state_at,0,8);
    import_nested=(struct sr_marshal_frame){.context=context,.window=memory,
        .core={input,1,state_at+4,0},.guest_sp=0x1230};
    contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
    contract_import_patch(a,"mbrlen",(void *)imported_a);
    contract_import_patch(b,"mbrlen",(void *)imported_b);
    struct sr_marshal_frame f=import_nested;f.core[2]=state_at;
    importer_a(SR_MARSHAL_OP_MBRLEN,&f);
    assert(!f.status && f.result[0]==1 && imported_a_calls==1 && imported_b_calls==1);
    importer_b(SR_MARSHAL_OP_MBRLEN,&f);assert(imported_a_calls==1 && imported_b_calls==2);
    /* Unresolved slot fallback and restoring a modded slot remain live. */
    contract_import_patch(a,"mbrlen",NULL);
    importer_a(SR_MARSHAL_OP_MBRLEN,&f);
    assert(!f.status && f.result[0]==1 && imported_a_calls==1 && imported_b_calls==2);
    contract_import_patch(a,"mbrlen",(void *)imported_a);
    importer_a(SR_MARSHAL_OP_MBRLEN,&f);
    assert(!f.status && imported_a_calls==2 && imported_b_calls==3);
    /* A length-preserving patch changes only its own importer's output. */
    wchar_t source[]={'A','B',0};memcpy(memory+input,source,sizeof(source));
    contract_import_patch(a,"wcscpy",(void *)imported_copy);
    f=(struct sr_marshal_frame){.context=context,.window=memory,.core={output,input,0,0}};
    importer_a(SR_MARSHAL_OP_WCSCPY,&f);
    assert(!f.status && f.result[0]==output && contract_word(memory+output)=='M' && copy_calls==1);
    importer_b(SR_MARSHAL_OP_WCSCPY,&f);
    assert(!f.status && contract_word(memory+output)=='A' && copy_calls==1);
    /* Stateful conversions invoke the replacement with aligned staged native
     * objects and publish four-byte source pointers after nested import calls. */
    contract_import_patch(a,"mbsrtowcs",(void *)imported_wide);
    contract_import_patch(a,"wcsrtombs",(void *)imported_bytes);
    for(unsigned direction=0;direction<2;++direction) {
        if(direction)memcpy(memory+input,source,sizeof(source));else strcpy((char *)memory+input,"AB");
        contract_put(memory+slot,input);memset(memory+state_at,0,8);
        /* Nested mbrlen reads one ASCII byte from its own independent input. */
        strcpy((char *)memory+0x64001,"N");import_nested.core[0]=0x64001;
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={output,slot,8,state_at}};
        unsigned operation=direction?SR_MARSHAL_OP_WCSRTOMBS:SR_MARSHAL_OP_MBSRTOWCS;
        importer_a(operation,&f);
        assert(!f.status && f.result[0]==2 && contract_word(memory+slot)==0 && string_calls==direction+1);
        assert(direction ? !memcmp(memory+output,"AB",3) : !memcmp(memory+output,source,sizeof(source)));
        contract_put(memory+slot,input);
        importer_b(operation,&f);
        assert(!f.status && f.result[0]==2 && string_calls==direction+1);
    }
    assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==EDOM);
    dlclose(b);dlclose(a);
    puts("WIDE_IMPORTS decision=PASS importers=2 slots=8 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    const uint32_t input=0x20001, output=0x40003, slot=0x50001, state_at=0x51003;
    unsigned cases=0;
    int (*native_predicates[])(wint_t)={iswalnum,iswalpha,iswdigit,iswspace,iswupper,iswxdigit};
    const uint32_t extra_values[]={0xa0,0x100,0x20ac,0x1f600,0x10ffff,UINT32_MAX};
    for(unsigned p=0;p<6;++p)for(unsigned v=0;v<256+6;++v)for(unsigned route=1;route<3;++route) {
        uint32_t value=v<256?v:extra_values[v-256];
        uint32_t expected=(uint32_t)native_predicates[p]((wint_t)value);
        contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
        struct sr_marshal_frame f={.context=context,.window=memory,.core={value,0,0,0},.guest_sp=0x1230};
        contract_invoke(predicates[p],route,&f);
        assert(!f.status && f.result[0]==expected && !f.result[1]);
        assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==EDOM);++cases;
    }
    /* Every split of valid and malformed UTF-8 exercises state round-trip,
     * Bionic's incomplete/error sentinels and its reset-on-error behavior. */
    const char *samples[]={"", "A", "\xc2\xa2", "\xe2\x82\xac", "\xf0\x9f\x98\x80",
        "\x80", "\xc0\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xe2"};
    for (unsigned s=0;s<sizeof(samples)/sizeof(*samples);++s)
    for (size_t split=0;split<=strlen(samples[s]);++split)
    for (unsigned route=0;route<3;++route) {
        strcpy((char *)memory+input,samples[s]);
        memset(memory+state_at-1,0xa5,6);memset(memory+state_at,0,4);
        mbstate_t native={0};
        for (unsigned phase=0;phase<2;++phase) {
            size_t offset=phase?split:0, length=phase?strlen(samples[s])-split:split;
            errno=EDOM;size_t expected=mbrlen(samples[s]+offset,length,&native);int error=errno;
            contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
            struct sr_marshal_frame f={.context=context,.window=memory,
                .core={input+(uint32_t)offset,(uint32_t)length,state_at,0},.guest_sp=0x1230};
            contract_invoke(calls[0],route,&f);
            assert(!f.status && f.result[0]==(uint32_t)expected && !f.result[1]);
            assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==(uint32_t)error);
            assert(!memcmp(memory+state_at,&native,4));
            assert(memory[state_at-1]==0xa5 && memory[state_at+4]==0xa5);++cases;
        }
    }
    /* NULL input reset, zero-length input, and provider-owned NULL state. */
    memcpy(memory+input,"\xe2\x82\xac",4);memset(memory+state_at,0,4);
    struct sr_marshal_frame old={.context=context,.window=memory,.core={0,input,1,state_at}};
    sr_rt_marshal_dispatch(&old,SR_MARSHAL_OP_MBRTOWC);
    assert(!old.status && old.result[0]==UINT32_MAX-1 && contract_word(memory+context->errno_slot_address)!=EOVERFLOW);
    old.core[1]=input+1;old.core[2]=2;
    sr_rt_marshal_dispatch(&old,SR_MARSHAL_OP_MBRTOWC);assert(!old.status && old.result[0]==2);cases+=2;
    for (unsigned route=0;route<3;++route) {
        memset(memory+state_at,0,4);
        struct sr_marshal_frame f={.context=context,.window=memory,.core={0,123,state_at,0},.guest_sp=0x1230};
        contract_invoke(calls[0],route,&f);assert(!f.status && !f.result[0]);++cases;
        memcpy(memory+input,"\xe2\x82\xac",4);
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={input,1,0,0},.guest_sp=0x1230};
        contract_invoke(calls[0],route,&f);assert(!f.status && f.result[0]==UINT32_MAX-1);
        f.core[0]=input+1;f.core[1]=2;
        contract_invoke(calls[0],route,&f);assert(!f.status && f.result[0]==2);cases+=2;
    }
    /* Compare complete destination spans, source slots, state and errno with
     * direct Bionic calls. Length-only calls must ignore the supplied limit. */
    const wchar_t wide_samples[][8]={{0},{'A',0},{0xa2,0x20ac,0x1f600,0},
        {'A',0x200000,0},{0xd800,0},{0x10ffff,0}};
    for(unsigned direction=0;direction<2;++direction)
    for(unsigned s=0;s<sizeof(wide_samples)/sizeof(*wide_samples);++s)
    for(unsigned limit=0;limit<14;++limit)
    for(unsigned measure=0;measure<2;++measure)
    for(unsigned route=0;route<3;++route) {
        const char *text=samples[s];
        if(direction)memcpy(memory+input,wide_samples[s],sizeof(wide_samples[s]));
        else strcpy((char *)memory+input,text);
        _Alignas(wchar_t) unsigned char expected_output[64];memset(expected_output,0xa5,sizeof(expected_output));
        memset(memory+output-1,0xa5,66);memset(memory+state_at,0,4);
        mbstate_t native={0};const char *bs=text;const wchar_t *ws=wide_samples[s];
        errno=EDOM;
        size_t expected=direction ? wcsrtombs(measure?NULL:(char *)expected_output,&ws,limit,&native) :
            mbsrtowcs(measure?NULL:(wchar_t *)(void *)expected_output,&bs,limit,&native);
        int error=errno;
        uint32_t next=direction ? (ws?input+(uint32_t)((const char *)ws-(const char *)wide_samples[s]):0) :
            (bs?input+(uint32_t)(bs-text):0);
        contract_put(memory+slot,input);contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
        struct sr_marshal_frame f={.context=context,.window=memory,
            .core={measure?0:output,slot,limit,state_at},.guest_sp=0x1230};
        contract_invoke(calls[direction?2:1],route,&f);
        assert(!f.status && f.result[0]==(uint32_t)expected && !f.result[1]);
        assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==(uint32_t)error);
        assert(contract_word(memory+slot)==(measure?input:next));
        assert(!memcmp(memory+state_at,&native,4));
        assert(!memcmp(memory+output,expected_output,64));
        assert(memory[output-1]==0xa5 && memory[output+64]==0xa5);++cases;
    }
    for(unsigned s=0;s<sizeof(wide_samples)/sizeof(*wide_samples);++s)
    for(unsigned route=0;route<3;++route) {
        memcpy(memory+input,wide_samples[s],sizeof(wide_samples[s]));
        memset(memory+output-1,0xa5,66);errno=EBUSY;
        struct sr_marshal_frame f={.context=context,.window=memory,.core={output,input,0,0},.guest_sp=0x1230};
        contract_invoke(calls[3],route,&f);
        size_t bytes=(wcslen(wide_samples[s])+1)*4;
        assert(!f.status && f.result[0]==output && !memcmp(memory+output,wide_samples[s],bytes));
        assert(memory[output-1]==0xa5 && memory[output+bytes]==0xa5 && errno==EBUSY);++cases;
    }
    /* Text over 1 MiB, and callers that declare more room than they own. */
    for(unsigned route=0;route<3;++route) {
        const uint32_t text=0x1c0000, wide=0x300000, units=0x110000;
        memset(memory+text,'t',units);memory[text+units]=0;
        contract_put(memory+slot,text);memset(memory+state_at,0,4);
        struct sr_marshal_frame f={.context=context,.window=memory,.core={wide,slot,0x7fffffff,state_at},.guest_sp=0x1230};
        contract_invoke(calls[1],route,&f);
        assert(!f.status && f.result[0]==units && !contract_word(memory+slot));
        assert(contract_word(memory+wide+(units-1)*4)=='t' && !contract_word(memory+wide+units*4));
        memset(memory+text,0,units+1);contract_put(memory+slot,wide);
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={text,slot,units+1,state_at},.guest_sp=0x1230};
        contract_invoke(calls[2],route,&f);
        assert(!f.status && f.result[0]==units && !contract_word(memory+slot) && strlen((char *)memory+text)==units);
        cases+=2;
    }
    /* Revoke state writes before invoking a counted provider. */
    strcpy((char *)memory+input,"A");memset(memory+state_at,0,4);
    sr_test_write_low=state_at;sr_test_write_high=state_at+4;
    struct sr_marshal_frame f={.context=context,.window=memory,.core={input,1,state_at,0}};
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_MBRLEN,(void *)counted_mbrlen);
    assert(f.status==SR_TRAP_WINDOW_RANGE && !provider_calls);++cases;
    sr_test_write_low=sr_test_write_high=0;
    f=(struct sr_marshal_frame){.context=context,.window=memory,.core={input,1,state_at,0}};
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_MBRLEN,(void *)oversized);
    assert(!f.status && f.result[0]==UINT32_MAX && contract_word(memory+context->errno_slot_address)==EOVERFLOW);++cases;
    contract_put(memory+slot,input);
    f=(struct sr_marshal_frame){.context=context,.window=memory,.core={output,slot,8,state_at}};
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_MBSRTOWCS,(void *)bad_pointer);
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && contract_word(memory+slot)==input);++cases;
    const uint32_t invalid[]={0,(uint32_t)capacity,UINT32_MAX};
    for(unsigned i=0;i<3;++i) {
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={output,invalid[i],0,0}};
        sr_rt_marshal_dispatch(&f,SR_MARSHAL_OP_WCSCPY);assert(f.status==SR_TRAP_WINDOW_RANGE);++cases;
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={output,invalid[i],8,0}};
        sr_rt_marshal_dispatch(&f,SR_MARSHAL_OP_MBSRTOWCS);assert(f.status==SR_TRAP_WINDOW_RANGE);++cases;
    }
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_wide_imports(memory,context);
#endif
    printf("WIDE_LIBC decision=PASS cases=%u bionic_state=PASS guest_pcs=PASS sentinels=PASS permissions=PASS\n",cases);
    return 0;
}
