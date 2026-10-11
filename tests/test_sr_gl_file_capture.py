import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tools.sr_gl_file_capture import freeze, parse_status, prepare_script


class SrGlFileCaptureTests(unittest.TestCase):
    def test_freeze_separates_control_output_and_requires_success(self):
        class Client:
            def __init__(self, response):
                self.response = response
                self.commands = []
            def shell(self, command):
                self.commands.append(command)
                return self.response if len(self.commands) == 1 else status
        status = 'SR_GL_FILE_V1 state=COMPLETE reason=NONE pid=100 rows=5 attempted=5 bytes=100 budget=1000\n'
        client = Client('GL_FILE_FREEZE_REQUESTED\n')
        self.assertEqual(freeze(client, 's'), status)
        self.assertEqual(len(client.commands), 2)
        self.assertIn('freeze-control.log 2>&1', client.commands[0])
        self.assertTrue(client.commands[1].startswith('cat '))
        for response in ('permission denied', 'SELinux: Loaded file_contexts\nGL_FILE_FREEZE_REQUESTED\n'):
            client = Client(response)
            with self.assertRaisesRegex(ValueError, 'GL_FILE_FREEZE_FAILED'):
                freeze(client, 's')
            self.assertEqual(len(client.commands), 1)

    def test_framebuffer_file_writer_preserves_bursts_errno_and_rejects_failures(self):
        source = r'''
#include <errno.h>
#include <string.h>
#include <unistd.h>
static int mode, writes;
static int syncs;
static int injected_sync(int fd) {
 if (++syncs == 3 && mode == 3) { errno=EIO; return -1; }
 return fsync(fd);
}
static ssize_t injected(int fd, const void *p, size_t n) {
 ++writes;
 if (writes == 2) { errno = mode == 2 ? EIO : EINTR; return -1; }
 if (n > 11) n = 11;
 return write(fd, p, n);
}
#define SR_GL_CAPTURE_WRITE injected
#define SR_GL_CAPTURE_SYNC injected_sync
#define SR_GL_CAPTURE_IMAGE "test"
#define SR_GL_FILE_TEST
#include "sr_gl_capture.h"
static void *produce(void *unused) {
 (void)unused;
 for (unsigned n=1;n<=5000;++n) {
  errno=EDOM; sr_gl_capture_record("SR-GL call seq=%u test=1",n);
  if (errno != EDOM) _exit(9);
 }
 return 0;
}
int main(int argc,char **argv) {
 mode=argc>1 && !strcmp(argv[1],"io") ? 2 : argc>1 && !strcmp(argv[1],"sync") ? 3 : 1;
 pthread_t worker; if(pthread_create(&worker,0,produce,0))return 2;
 produce(0); pthread_join(worker,0);
 int stop=open(sr_gl_stop_path,O_WRONLY|O_CREAT|O_EXCL,0600); if(stop<0)return 3;
 close(stop);
 struct timespec wait={.tv_sec=0,.tv_nsec=300000000}; nanosleep(&wait,0);
 return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='sr-gl-file-') as temporary:
            root = Path(temporary); (root/'test.c').write_text(source)
            for case, budget, expected in [('short', 96*1024**2, 'COMPLETE'), ('io', 96*1024**2, 'FAILED'), ('cap', 256, 'FAILED'), ('sync', 96*1024**2, 'OPEN')]:
                directory = root/case; directory.mkdir(); (directory/'s').mkdir()
                (directory/'request').write_text('s\n')
                binary = root/('gate-'+case)
                result = subprocess.run(['gcc','-D_GNU_SOURCE','-std=c11','-pthread','-Wall','-Wextra','-Werror',
                    '-DSR_GL_CAPTURE_BUDGET='+str(budget),'-Inative/sr_marshal',str(root/'test.c'),'-o',str(binary)],capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
                env=dict(os.environ,SR_GL_TEST_ROOT=str(directory))
                subprocess.run([str(binary),case],env=env,check=True,capture_output=True)
                status=parse_status((directory/'s/test.status').read_text())
                data=(directory/'s/test.tsv').read_bytes()
                self.assertEqual(status['state'],expected)
                if case=='sync':
                    self.assertEqual(len(data.decode().splitlines()),10000)
                    self.assertEqual(status['rows'],0)
                    self.assertTrue((directory/'s/test.status.pending').exists())
                    continue
                self.assertEqual(status['bytes'],len(data)); self.assertLessEqual(len(data),budget)
                if case=='short':
                    self.assertEqual(status['reason'],'NONE'); self.assertEqual(status['rows'],10000)
                    self.assertEqual(status['rows'],status['attempted'])
                    sequences={}
                    for line in data.decode().splitlines():
                        tid=line.split()[3]; n=int(re.search(r'\bseq=(\d+)',line)[1])
                        self.assertEqual(n,sequences.get(tid,0)+1); sequences[tid]=n
                    self.assertEqual(sorted(sequences.values()),[5000,5000])
                else:
                    self.assertIn(status['reason'],('WRITE_FAILED','STORAGE_LIMIT'))
                    self.assertLess(status['rows'],status['attempted'])

    def test_framebuffer_request_and_status_reject_near_misses(self):
        with self.assertRaisesRegex(ValueError,'SESSION_INVALID'):prepare_script('../escape')
        with self.assertRaisesRegex(ValueError,'SESSION_INVALID'):prepare_script('x;touch x')
        valid='SR_GL_FILE_V1 state=COMPLETE reason=NONE pid=100 rows=5 attempted=5 bytes=100 budget=1000'
        self.assertEqual(parse_status(valid)['rows'],5)
        for text in (valid+' rows=6',valid.replace('pid=100','pid=x'),valid.replace(' rows=5','')):
            with self.assertRaisesRegex(ValueError,'MALFORMED'):parse_status(text)
