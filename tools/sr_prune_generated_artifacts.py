#!/usr/bin/env python3
"""Preview/delete explicitly selected generated copies; never sweep a cache/root.

This is an operator-selected storage cleanup, not a campaign acceptance tool.
Targets and protected paths are resolved before any deletion. Small reports and
retained failure inputs should be protected or left outside the selected targets.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys


def within(path, parent):
    return path == parent or parent in path.parents


def fingerprint(path):
    s = path.stat()
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)


def validate(roots, targets, protected):
    roots = tuple(p.resolve(strict=True) for p in roots)
    protected = tuple(p.resolve(strict=True) for p in protected)
    resolved = []
    for p in targets:
        absolute = p.absolute()
        actual = p.resolve(strict=True)
        if absolute != actual or p.is_symlink():
            raise ValueError('target has a symlink component')
        if actual in roots or not any(within(actual, root) for root in roots):
            raise ValueError('target is not a strict child of an allowed artifact root')
        if any(within(keep,actual) or within(actual,keep) for keep in protected):
            raise ValueError('target overlaps protected artifacts')
        if any(within(actual,old) or within(old,actual) for old in resolved):
            raise ValueError('targets overlap or are duplicated')
        resolved.append(actual)
    if not resolved:
        raise ValueError('explicit nonempty target list required')
    return tuple(resolved), protected


def assert_not_in_use(targets):
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal():
            continue
        links = [process/'cwd',process/'exe']
        try:
            links.extend((process/'fd').iterdir())
        except (FileNotFoundError,PermissionError):
            pass
        for link in links:
            try:
                value = os.readlink(link).removesuffix(' (deleted)')
            except OSError:
                continue
            if value.startswith('/') and any(within(Path(value),p) for p in targets):
                raise ValueError('selected artifact is held by a live process')
        try:
            maps = (process/'maps').read_text().splitlines()
        except (FileNotFoundError,PermissionError,ProcessLookupError):
            maps = ()
        for line in maps:
            fields = line.split(None,5)
            if len(fields) == 6 and fields[5].startswith('/'):
                value = Path(fields[5].removesuffix(' (deleted)'))
                if any(within(value,p) for p in targets):
                    raise ValueError('selected artifact is mapped by a live process')


def allocated(targets):
    seen = set()
    size = files = hardlinks = 0
    for target in targets:
        paths = [target]
        if target.is_dir():
            paths = (Path(parent)/name for parent,dirs,names in os.walk(target,followlinks=False)
                     for name in names)
        for path in paths:
            s = path.lstat()
            key = (s.st_dev,s.st_ino)
            files += 1
            if s.st_nlink > 1:
                hardlinks += 1
            if key not in seen:
                seen.add(key)
                size += s.st_blocks*512
    return size,files,hardlinks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-root',type=Path,action='append',required=True)
    parser.add_argument('--target',type=Path,action='append',required=True)
    parser.add_argument('--protect',type=Path,action='append',default=[])
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--receipt',type=Path)
    args = parser.parse_args()
    targets,protected = validate(args.allow_root,args.target,args.protect)
    if args.receipt and any(within(args.receipt.absolute(),p) for p in targets):
        raise ValueError('receipt overlaps deletion targets')
    if args.receipt and args.receipt.exists():
        raise ValueError('new receipt path required')
    assert_not_in_use(targets)
    retained = {p:fingerprint(p) for p in protected}
    identities = {p:fingerprint(p) for p in targets}
    size,files,hardlinks = allocated(targets)
    before = shutil.disk_usage(targets[0]).free
    deleted = []
    report = dict(status='PREVIEW',targets=[str(p) for p in targets],
                  protected=[str(p) for p in protected],allocated_bytes=size,
                  files=files,hardlinked_files=hardlinks,free_before_bytes=before,deleted=deleted)
    try:
        if args.apply:
            assert_not_in_use(targets)
            for p in targets:
                if p.is_symlink() or fingerprint(p) != identities[p]:
                    raise ValueError('selected target changed since validation')
                if p.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()
                deleted.append(str(p))
            if any(fingerprint(p) != state for p,state in retained.items()):
                raise ValueError('protected artifact metadata changed')
            report['status'] = 'DELETED'
    except BaseException:
        report['status'] = 'PARTIAL_DELETE' if deleted else 'REFUSED'
        raise
    finally:
        report['free_after_bytes'] = shutil.disk_usage(args.allow_root[0]).free
        if args.receipt:
            args.receipt.parent.mkdir(parents=True,exist_ok=True)
            args.receipt.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('sr-cleanup=%s targets=%d deleted=%d allocated_GiB=%.3f hardlinked_files=%d free_GiB=%.3f protected=%d' % (
        report['status'],len(targets),len(deleted),size/1024**3,hardlinks,
        report['free_after_bytes']/1024**3,len(protected)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
