from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


class LiveMetricsTests(unittest.TestCase):
    def test_success_failure_multisurface_concurrency_errno_and_heap_high_water(self):
        cc=shutil.which('gcc')
        if not cc: self.skipTest('native compiler unavailable')
        source=r'''
#include "sr_runtime.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
static unsigned long committed=8192;
void sr_heap_get_stats(struct sr_heap_stats *s) { memset(s,0,sizeof(*s));s->committed_bytes=committed;s->usable_bytes=4000;s->live_allocations=10;errno=EDOM; }
void sr_log(int level,const char *fmt,...) { (void)level;va_list a;va_start(a,fmt);vprintf(fmt,a);puts("");va_end(a);errno=ERANGE; }
static void *count(void *arg) { (void)arg;errno=EAGAIN;for(int i=0;i<1000;++i)sr_live_swap(1,2,1);assert(errno==EAGAIN);return NULL; }
int main(void) {
 pthread_t threads[8];
 for(int i=0;i<8;++i)assert(pthread_create(&threads[i],NULL,count,NULL)==0);
 for(int i=0;i<8;++i)assert(pthread_join(threads[i],NULL)==0);
 errno=EBUSY;sr_live_swap(1,2,0);assert(errno==EBUSY);
 sr_live_swap(3,4,1);sr_live_sample();assert(errno==EBUSY);
 committed=4096;sr_live_sample();assert(errno==EBUSY);
 for(unsigned i=0;i<33;++i)sr_live_swap(10+i,100+i,1);
 sr_live_sample();assert(errno==EBUSY);return 0;
}
'''
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'test.c').write_text(source)
            subprocess.run([cc,'-D_GNU_SOURCE','-DSR_LIVE_TEST','-Wall','-Wextra','-Werror','-pthread','-I',str(ROOT/'native/sr_runtime'),str(p/'test.c'),str(ROOT/'native/sr_runtime/sr_live.c'),'-o',str(p/'test')],check=True,capture_output=True)
            lines=subprocess.check_output([str(p/'test')],text=True).splitlines()
        samples=[dict((k,int(v)) for k,v in re.findall(r'(\w+)=(\d+)',line)) for line in lines if 'sample' in line]
        self.assertEqual([s['seq'] for s in samples],[1,2,3])
        self.assertEqual(samples[0]['committed_high_water_bytes'],8192)
        self.assertEqual(samples[1]['committed_bytes'],4096)
        self.assertEqual(samples[1]['committed_high_water_bytes'],8192)
        self.assertEqual(samples[-1]['overflow'],1)
        self.assertIn('calls=8001 frames=8000 failed=1',lines[1])
        self.assertIn('display=3 surface=4 calls=1 frames=1 failed=0',lines[2])

