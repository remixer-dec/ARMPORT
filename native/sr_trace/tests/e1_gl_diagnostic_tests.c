#define _GNU_SOURCE 1
#include "sr_e1_gl_diagnostic.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"gl-check line=%d\n",__LINE__); return 1; } } while (0)
static unsigned queries;
static uint32_t query(uint32_t target) { if(target!=0x8d40u)return 0; ++queries;errno=97;return 0x8cd5u; }
static void *context(void) { errno=98;return (void *)0x1234; }
int main(int argc, char **argv) {
    CHECK(argc==2);
    const char *names[]={"glBindFramebuffer","glFramebufferTexture2D","glFramebufferRenderbuffer","glBindRenderbuffer","glRenderbufferStorage","glTexImage2D","glCompressedTexImage2D","glBindTexture","glActiveTexture","glTexParameteri","glGenerateMipmap","eglMakeCurrent"};
    const unsigned counts[]={2,5,4,2,4,9,8,2,1,3,1,4};
    struct sr_e1_gl_api api={query,context};
    struct sr_e1_gl_capture capture={.fd=-1};uint8_t ledger[32]={0};errno=37;
    CHECK(sr_e1_gl_open(&capture,argv[1],ledger,api) && errno==37);
    CHECK(!sr_e1_gl_symbol("glGetError") && !sr_e1_gl_symbol("glTexImage2D_extra") && !sr_e1_gl_symbol(NULL));
    for(unsigned i=0;i<12;++i) {
        CHECK(sr_e1_gl_symbol(names[i])==i+1);
        struct sr_e1_gl_row row={.symbol=i+1,.thread=1,.sequence=i,.timestamp_ns=i+1,.word_count=counts[i],.result=42,.error_number=37};
        for(unsigned j=0;j<9;++j)row.words[j]=0x80000000u+j;
        CHECK(sr_e1_gl_append(&capture,&row) && errno==37);
        CHECK(row.context==0x1234 && row.error_number==37);
        CHECK(row.result==(i==11?42u:0u));
        CHECK(row.diagnostic==sr_e1_gl_query(i+1) && row.status==(row.diagnostic?0x8cd5u:0u));
        for(unsigned j=0;j<9;++j)CHECK(row.words[j]==(j<counts[i]?0x80000000u+j:0));
    }
    CHECK(queries==7 && capture.bytes==48+12*92);
    struct sr_e1_gl_row bad={.symbol=6,.word_count=8};unsigned before=queries;
    CHECK(!sr_e1_gl_fill(&bad,&api) && queries==before);
    bad.symbol=13;bad.word_count=1;CHECK(!sr_e1_gl_fill(&bad,&api) && queries==before);
    struct sr_e1_gl_api missing={query,NULL};CHECK(!sr_e1_gl_fill(&bad,&missing));
    CHECK(sr_e1_gl_finish(&capture) && capture.complete && errno==37);
    CHECK(!sr_e1_gl_append(&capture,&bad) && queries==before);
    CHECK(!close(capture.fd));
    struct sr_e1_gl_capture limit={.fd=-1};
    CHECK(sr_e1_gl_open(&limit,argv[1],ledger,api));limit.bytes=SR_E1_GL_LIMIT;
    bad.symbol=1;bad.word_count=2;
    CHECK(!sr_e1_gl_append(&limit,&bad) && limit.failed && queries==before);
    CHECK(!sr_e1_gl_finish(&limit));CHECK(!close(limit.fd));
    puts("original-GL-diagnostic=PASS calls=12 queries=7 errno=preserved void_result=masked invalid_layout=reject bound=reject finalized=reject");
    return 0;
}
