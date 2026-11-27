#!/usr/bin/env python3
"""Wait locally for a worker reconnect, then run the normal fail-fast pipeline."""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

from armport.io import write_json
from armport.locks import acquire_lock
from armport.progress_reporting import ProgressReporter
from armport.sr_pipeline import Pipeline


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pipeline',type=Path)
    parser.add_argument('--interval-seconds',type=int,default=540)
    args=parser.parse_args()
    if args.interval_seconds < 540:
        parser.error('worker checks must be at least nine minutes apart')
    pipeline=Pipeline(args.pipeline)
    try:
        lock = acquire_lock(pipeline.directory / 'worker-reconnect.lock', blocking=False)
    except BlockingIOError:
        raise SystemExit('another wait-worker is running') from None
    if pipeline.supervisor_running():
        raise RuntimeError('pipeline supervisor is already running')
    endpoint=pipeline.definition['vars']['ENDPOINT'].rstrip('/')
    environment=pipeline.env_file_values()
    token=os.environ.get('ARMPORT_TOKEN') or environment.get('ARMPORT_TOKEN')
    if not token:
        raise RuntimeError('worker token is missing')
    reporter=ProgressReporter(script_name='sr-pipeline-'+pipeline.id,
        server=pipeline.definition.get('progress_server'))
    marker=pipeline.directory/'worker-reconnect.json'
    next_check=0
    checks=0
    while True:
        now=time.monotonic()
        if now >= next_check:
            checks+=1
            request=urllib.request.Request(endpoint+'/v1/sr-function/capabilities',
                headers={'Authorization':'Bearer '+token})
            try:
                with urllib.request.urlopen(request,timeout=3) as response:
                    capabilities=json.load(response)
                if capabilities.get('provider_profile') != 'a32_function_batch_v1':
                    raise RuntimeError('unexpected worker provider; pipeline not started')
                write_json(marker,dict(status='starting',pid=os.getpid(),endpoint=endpoint,checks=checks))
                print('worker-reconnect=READY endpoint=%s checks=%d' % (endpoint,checks),flush=True)
                os.chdir(pipeline.repo)
                os.execv(sys.executable,[sys.executable,'-m','armport.sr_pipeline',
                                        'supervise',str(pipeline.directory)])
            except urllib.error.HTTPError:
                raise  # Authentication/protocol failures are not reconnect waits.
            except (urllib.error.URLError,TimeoutError,OSError) as error:
                reason=type(error).__name__
                print('worker-reconnect=WAITING endpoint=%s check=%d reason=%s' %
                      (endpoint,checks,reason),flush=True)
                next_check=time.monotonic()+args.interval_seconds
        write_json(marker,dict(status='waiting',pid=os.getpid(),endpoint=endpoint,checks=checks,
            next_check_seconds=max(0,round(next_check-time.monotonic()))))
        reporter.report(stage='worker-reconnect',phase='waiting for '+endpoint,
                        progress=0,cpus_active=0,cpus_total=4)
        time.sleep(min(30,max(0.1,next_check-time.monotonic())))


if __name__=='__main__':
    main()
