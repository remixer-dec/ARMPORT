/* Host-only dependencies, not the line-parser oracle. */
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "local.h"
static struct { FILE *file; struct sr_ref_extension ext; char *line; size_t size; } states[128];
struct sr_ref_extension *sr_ref_extension(FILE *file) {
    for(unsigned i=0;i<128;++i) if(states[i].file==file || !states[i].file) {
        states[i].file=file; return &states[i].ext;
    }
    abort();
}
char *sr_ref_fgetstr(FILE *file,size_t *length,int delimiter) {
    struct sr_ref_extension *ext=sr_ref_extension(file);
    unsigned i=(unsigned)((char *)ext-(char *)&states[0].ext)/sizeof(states[0]);
    ssize_t n=getdelim(&states[i].line,&states[i].size,delimiter,file);
    if(n<0) { *length=0; return NULL; }
    *length=(size_t)n;return states[i].line;
}
void sr_ref_reset(void) {
    for(unsigned i=0;i<128;++i) {
        free(states[i].ext._fgetstr_buf);free(states[i].line);
        memset(&states[i],0,sizeof(states[i]));
    }
}

static int fail_allocation;
void sr_ref_fail_alloc(int fail) { fail_allocation=fail; }
void *sr_ref_realloc(void *old,size_t size) {
    if(fail_allocation) { errno=ENOMEM;return NULL; }
    return realloc(old,size);
}
