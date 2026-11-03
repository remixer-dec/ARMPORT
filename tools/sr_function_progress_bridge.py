#!/usr/bin/env python3
"""Attach diagnostic tracker reporting to active B3 runs using file events.

This bridge counts completed shards, never accepted evidence or PC promotion.
It does not change the running process, its cache policy, or any gate.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import select
import struct
import time

from armport.progress_reporting import ProgressReporter


def read_summary(path):
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return {key:data.get(key) for key in
            ('decision', 'functions_completed', 'functions_planned', 'elapsed_seconds')}


def snapshot(run, records, total):
    final = records.get(run/'pilot-summary.json')
    if final:
        return int(final.get('functions_completed') or 0), final['decision']
    completed = sum(row.get('decision')=='PASS' for path,row in records.items()
                    if path.is_relative_to(run/'shards'))
    return min(completed,total), None


def bridge(runs, total, reporter):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = [ctypes.c_int]
    libc.inotify_add_watch.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'inotify initialization failed')
    watches, watched, records = {}, set(), {}
    mask = 0x8 | 0x80 | 0x100  # close-write, moved-to, create
    try:
        def add_tree(path):
            if not path.is_dir() or path in watched:
                return
            wd = libc.inotify_add_watch(fd, os.fsencode(path), mask)
            if wd < 0:
                raise OSError(ctypes.get_errno(), 'inotify watch failed')
            watches[wd]=path; watched.add(path)
            for child in path.iterdir():
                if child.is_dir():
                    add_tree(child)
                elif child.name=='pilot-summary.json':
                    row=read_summary(child)
                    if row is not None: records[child]=row

        # Watch existing parents without scanning unrelated artifact trees.
        for parent in {run.parent for run in runs}:
            wd=libc.inotify_add_watch(fd,os.fsencode(parent),mask)
            if wd < 0: raise OSError(ctypes.get_errno(),'run parent watch failed')
            watches[wd]=parent; watched.add(parent)
        for run in runs: add_tree(run)
        started=time.monotonic(); last_sent=0.0; published=False
        while True:
            current = next((i for i,run in enumerate(runs)
                            if snapshot(run,records,total)[1]!='PASS'), len(runs)-1)
            done, decision = snapshot(runs[current],records,total)
            phase = ('run failed' if decision=='FAIL' else 'run complete; canonical gate pending'
                     if decision=='PASS' else 'completed shards; canonical merge pending')
            task_progress=100*(current*total+done)/(len(runs)*total)
            # Do not publish a permanently uninformative 0/total event while
            # the first shard is still starting. The first completed shard or
            # terminal result establishes a measured current-task bar.
            sent=False
            if task_progress > 0 or decision is not None:
                sent=reporter.report(stage='sr-b3-pilot',phase=phase,
                    stage_current=done,stage_total=total,progress=100*done/total,
                    task_progress=task_progress,
                    total_progress_all_tasks=task_progress,
                    uptime=time.monotonic()-started)
            if sent and not published:
                print(f'tracker_bridge=CONNECTED completed_shards={done}/{total}',flush=True)
                published=True
            if decision=='FAIL' or all(snapshot(run,records,total)[1]=='PASS' for run in runs):
                print(f'tracker_bridge=FINISHED decision={decision} canonical_gate=SEPARATE',flush=True)
                return
            last_sent=time.monotonic()
            # Heartbeats use the last observed state; no status or log polling.
            while True:
                ready,_,_=select.select([fd],[],[],max(0,15-(time.monotonic()-last_sent)))
                if not ready: break
                data=os.read(fd,256*1024)
                offset=0; changed=False
                while offset < len(data):
                    wd,event,_,length=struct.unpack_from('iIII',data,offset)
                    name=os.fsdecode(data[offset+16:offset+16+length].split(b'\0',1)[0])
                    offset+=16+length
                    if event & 0x4000:
                        raise RuntimeError('TRACKER_BRIDGE_EVENT_QUEUE_OVERFLOW')
                    parent=watches.get(wd)
                    if parent is None: continue
                    path=parent/name
                    relevant=path in runs or any(path.is_relative_to(run) for run in runs)
                    if not relevant: continue
                    if event & 0x40000000:
                        # A summary written before this directory's watch
                        # existed is found by the scan, not by an event.
                        known=len(records)
                        add_tree(path)
                        changed = changed or len(records) != known
                    elif name=='pilot-summary.json' and event & (0x8|0x80):
                        row=read_summary(path)
                        if row is not None:
                            records[path]=row; changed=True
                if changed: break
    finally:
        os.close(fd)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,action='append',required=True)
    parser.add_argument('--total',type=int,required=True)
    parser.add_argument('--server',default='http://192.168.64.1:8765')
    args=parser.parse_args()
    if args.total <= 0: parser.error('total must be positive')
    bridge([path.resolve() for path in args.run],args.total,
           ProgressReporter(script_name='sr-function-pilot',server=args.server))


if __name__=='__main__':
    main()
