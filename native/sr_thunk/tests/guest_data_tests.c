#include "sr_runtime_internal.h"
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "data-layout.h"

extern int sr_boundary_data_initialize(uint8_t *);
extern const uint8_t data_guest_begin[],data_guest_end[],data_guest_load[];
static uint8_t *memory;
static unsigned cases,guest_entries;
enum { MAIN=0x10001000, SPANS=sizeof(data_spans)/sizeof(data_spans[0]) };
_Static_assert(SR_WINDOW_GRANULE%4096==0 && SR_WINDOW_GRANULE%16384==0,"backing page geometry");
static uint32_t word(uint32_t address) { uint32_t value;memcpy(&value,memory+address,4);return value; }
static void load(const char *path,uint32_t base) {
    FILE *f=fopen(path,"rb");assert(f);assert(!fseek(f,0,SEEK_END));long size=ftell(f);
    assert(size>0 && size<65536);rewind(f);assert(fread(memory+base,1,(size_t)size,f)==(size_t)size);assert(!fclose(f));
}
static void preflight(void) {
    for(unsigned n=0;n<SPANS;++n) {
        for(unsigned i=0;i<SPANS;++i) memset(memory+data_spans[i][0],0xa5,data_spans[i][1]);
        uint32_t low=data_spans[n][0]&~(SR_WINDOW_GRANULE-1);
        assert(!sr_rt_window_commit(low,low+SR_WINDOW_GRANULE,SR_PROT_READ));errno=EDOM;
        assert(sr_boundary_data_initialize(memory)==ERANGE && errno==EDOM);
        assert(!sr_rt_window_commit(low,low+SR_WINDOW_GRANULE,SR_PROT_READ_WRITE));
        for(unsigned i=0;i<SPANS;++i) for(unsigned j=0;j<data_spans[i][1];++j) assert(memory[data_spans[i][0]+j]==0xa5);
        ++cases;
    }
    assert(sr_boundary_data_initialize(NULL)==EINVAL);++cases;
    assert(sr_boundary_data_initialize(memory+1)==EINVAL);++cases;
}
static void shared_data(const short *source_upper,uint32_t source_page) {
    errno=EBUSY;assert(!sr_boundary_data_initialize(memory) && errno==EBUSY);++cases;
    assert(word(DATA___page_size)==source_page && source_page==4096);
    assert(word(DATA___dso_handle)==0);assert(word(DATA___stack_chk_guard));
    assert(word(DATA__toupper_tab_)==BACKING__toupper_tab_);
    assert(word(DATA__ctype_)==BACKING__ctype_);++cases;
    for(unsigned i=0;i<1536;++i) assert(memory[BACKING__ctype_+i]==(uint8_t)i);
    for(unsigned importer=0;importer<2;++importer) {
        assert(word(got_slots[importer][0])==DATA___page_size);
        assert(word(got_slots[importer][1])==DATA__toupper_tab_);
        assert(word(got_slots[importer][2])==DATA___dso_handle);++cases;
        for(int c=-1;c<=255;++c) {
            int16_t value;memcpy(&value,memory+BACKING__toupper_tab_+2*(c+1),2);
            assert(value==source_upper[c+1]);++cases;
            for(unsigned isa=0;isa<2;++isa) {
                struct sr_guest_call call={.target=MAIN|isa,
                    .arguments={got_slots[importer][0],got_slots[importer][1],got_slots[importer][2],(uint32_t)c}};
                assert(sr_rt_call_guest(&call)==SR_CALL_OK && call.result[0]==source_page && (int32_t)call.result[1]==source_upper[c+1]);
                ++guest_entries;
            }
        }
    }
    // A guest pointer-object write is shared by both actual relocated importers.
    uint32_t alternate=BACKING__toupper_tab_+2;memcpy(memory+DATA__toupper_tab_,&alternate,4);
    for(unsigned importer=0;importer<2;++importer) {
        uint32_t object=word(got_slots[importer][1]);assert(word(object)==alternate);++cases;
    }
    assert(!sr_boundary_data_initialize(memory));assert(word(DATA__toupper_tab_)==BACKING__toupper_tab_);++cases;
    for(unsigned i=0;i<2;++i) {
        // The product-defined __sF lives in its image, never in the import cohort.
        // Entire loaded images stay untouched by boundary initialization.
        uint32_t base=0x14000000+i*0x20000;assert(sr_rt_window_readable(base,65536));
    }
}
int main(int argc,char **argv) {
    assert(argc==4);alarm(35);
    static const char *const names[]={"data-fixture.so"};
    static const struct sr_guest_range ranges[]={{0x10000000,0x10010000},{0x14000000,0x14010000},{0x14020000,0x14030000}};
    struct sr_dispatch_entry dispatch={.guest=MAIN,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,.kind=SR_DISPATCH_FUNCTION,
        .host_offset=(int32_t)(data_guest_load-data_guest_begin)};
    const struct sr_runtime_tables tables={.abi_version=SR_RUNTIME_ABI_VERSION,.library_name=names[0],
        .build_id="data-fixture",.contract_id="data-fixture",.expected_library_count=1,.expected_libraries=names,
        .guest_range_count=3,.guest_ranges=ranges,.dispatch_count=1,.dispatch=&dispatch,.host_anchor=data_guest_begin,
        .translated_text_size=(uint32_t)(data_guest_end-data_guest_begin)};
    assert(!sr_rt_register(&tables));memory=sr_rt_window_base();assert(memory);
    assert(!sr_rt_window_commit(0x10000,0x900000,SR_PROT_READ_WRITE));
    for(unsigned i=0;i<2;++i) assert(!sr_rt_window_commit(0x14000000+i*0x20000,0x14010000+i*0x20000,SR_PROT_READ_WRITE));
    load(argv[2],0x14000000);load(argv[3],0x14020000);
    uint8_t *image_snapshot=malloc(131072);assert(image_snapshot);
    memcpy(image_snapshot,memory+0x14000000,65536);memcpy(image_snapshot+65536,memory+0x14020000,65536);
    void *provider=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(provider);
    const short **upper=(const short **)dlsym(provider,"_toupper_tab_");assert(upper && *upper);
    void **dso=(void **)dlsym(provider,"sr_source_dso");assert(dso && !*dso);
    uint32_t *page=(uint32_t *)dlsym(provider,"sr_source_page_size");assert(page);
    preflight();shared_data(*upper,*page);
    assert(!memcmp(image_snapshot,memory+0x14000000,65536) && !memcmp(image_snapshot+65536,memory+0x14020000,65536));
    free(image_snapshot);assert(!dlclose(provider));
    struct sr_thread_context *context=sr_rt_thread_context_current();assert(context && !context->entry_depth && !context->shadow_stack_pointer);
    assert(!sr_thread_validate());assert(guest_entries==1028);alarm(0);
    printf("GUEST_DATA decision=PASS cases=%u guest_entries=%u source_table_entries=257 importers=2 slots=12 preflight_atomic=PASS dso_identity=PASS guest_page=4096 image_ownership=PASS\n",cases,guest_entries);
    return 0;
}
