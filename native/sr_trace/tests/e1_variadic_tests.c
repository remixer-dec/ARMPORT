#define _GNU_SOURCE 1
#include "sr_e1_variadic.h"
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"variadic line=%d\n",__LINE__); return 1; } } while (0)
struct source { uint32_t words[24], available, read; };
static int read_word(void *opaque, unsigned word, uint32_t *value) {
    struct source *s = opaque;
    if (word >= 24 || !(s->available & (1u << word))) return 0;
    s->read |= 1u << word; *value = s->words[word]; return 1;
}
int main(void) {
    struct source s = {.available=0x7f8,.words={[3]=3,[4]=256,[6]=9,[7]=1,[8]=0,[9]=0x3ff40000,[10]=7}};
    uint32_t words[24] = {0}; struct sr_e1_variadic_layout layout;
    CHECK(sr_e1_format_layout("%.*s|%lld|%.2f|%u",1,3,read_word,&s,words,&layout));
    CHECK(s.read == 0x7d8 && layout.used_mask==s.read && layout.pointer_mask==(1u<<4));
    CHECK(!words[5] && words[6]==9 && words[7]==1 && layout.count==1 && layout.buffers[0].limit==3);
    uint32_t length;
    CHECK(sr_e1_variadic_extent(&layout.buffers[0],"abcdef",0,&length) && length==3);
    s=(struct source){.available=0xfc,.words={[2]=100,[3]=104,[4]=108,[5]=112,[6]=116,[7]=120}};
    CHECK(sr_e1_format_layout("%hhd %hu %lld %lf %3s %2c",2,2,read_word,&s,words,&layout));
    CHECK(layout.count==6 && s.read==0xfc && layout.pointer_mask==0xfc);
    CHECK(layout.buffers[0].limit==1 && layout.buffers[1].limit==2 && layout.buffers[2].limit==8 &&
          layout.buffers[3].limit==8 && layout.buffers[4].limit==3 && layout.buffers[5].limit==2);
    CHECK(sr_e1_variadic_extent(&layout.buffers[4],"abc",5,&length) && length==4);
    CHECK(!sr_e1_variadic_extent(&layout.buffers[5],NULL,5,&length) && length==0);
    CHECK(sr_e1_variadic_extent(&layout.buffers[5],"ab",6,&length) && length==2);
    CHECK(sr_e1_variadic_extent(&layout.buffers[0],NULL,-1,&length) && length==0);
    s=(struct source){.available=1u<<2,.words={[2]=256}};
    CHECK(sr_e1_format_layout("%*d %u",2,2,read_word,&s,words,&layout) && s.read==(1u<<2) && layout.count==1);
    CHECK(sr_e1_format_layout("%% text",1,24,read_word,&s,words,&layout) && !layout.count);
    const char *unsupported[]={"%2$d","%n","%ls","%Lf","%ms","%","%[abc","%9999999999d"};
    for(unsigned mode=1;mode<=2;++mode) for(unsigned i=0;i<sizeof(unsupported)/sizeof(*unsupported);++i)
        CHECK(!sr_e1_format_layout(unsupported[i],mode,2,read_word,&s,words,&layout));
    CHECK(!sr_e1_format_layout("%lld",1,23,read_word,&s,words,&layout));
    /* One needed stack word immediately before an unreadable page. Reading
       every possible tail word would fail; the declared shape must succeed. */
    long page=sysconf(_SC_PAGESIZE); CHECK(page>0);
    uint8_t *pages=mmap(NULL,page*2,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(pages!=MAP_FAILED && !mprotect(pages+page,page,PROT_NONE));
    uint32_t core[4]={0,0,0,7}, stack=11; memcpy(pages+page-4,&stack,4);
    struct sr_e1_frame_words frame={core,pages+page-4};
    CHECK(sr_e1_format_layout("%d %d",1,3,sr_e1_read_frame_word,&frame,words,&layout) && words[3]==7 && words[4]==11);
    CHECK(!sr_e1_format_layout("%d %d %d",1,3,sr_e1_read_frame_word,&frame,words,&layout));
    CHECK(!munmap(pages,page*2));
    puts("variadic-layout PASS aligned_words,pointees,assignment_extents,guarded_stack,unsupported_near_misses");
    return 0;
}
