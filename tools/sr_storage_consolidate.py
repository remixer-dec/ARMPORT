#!/usr/bin/env python3
"""Merge SR result namespaces and share identical immutable artifact bytes.

Only explicitly frozen roots may be deduplicated. Artifact names and bytes
remain intact; mutable logs, database files, quota state and identities are
never rewritten. Content digests are transient artifact-boundary indexes,
never new cache keys or diagnostic output.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid


SUFFIXES = frozenset({'.o', '.so', '.a', '.apk', '.bin', '.gz', '.s', '.json', '.jsonl'})
KEY = re.compile(r'[0-9a-f]{64}')


def stamp(path: Path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode):
        raise ValueError('STORAGE_NOT_REGULAR')
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns,
            s.st_mode, s.st_uid, s.st_gid)


def same_bytes(left: Path, right: Path) -> bool:
    with left.open('rb') as a, right.open('rb') as b:
        while True:
            x, y = a.read(1024*1024), b.read(1024*1024)
            if x != y:
                return False
            if not x:
                return True


def settled_same_bytes(left: Path, right: Path, *, attempts: int = 3) -> bool:
    """Byte equality that tolerates a transiently inconsistent read.

    Under heavy linking the host mount has served a differing read for files
    whose digests and later reads match. Retrying never admits different bytes.
    """
    for attempt in range(attempts):
        if same_bytes(left, right):
            return True
        if attempt + 1 < attempts:
            time.sleep(0.5 * (attempt + 1))
    return False


def share_bytes(source: Path, target: Path) -> int:
    """Replace one identical frozen file atomically; reject changing writers."""
    before_source, before_target = stamp(source), stamp(target)
    if before_source[:2] == before_target[:2]:
        return 0
    if before_source[0] != before_target[0] or before_source[2] != before_target[2]:
        raise ValueError('STORAGE_INCOMPATIBLE_FILE')
    if before_source[5:] != before_target[5:]:
        raise ValueError('STORAGE_METADATA_DIFFERS')
    if not settled_same_bytes(source, target):
        raise ValueError('STORAGE_BYTES_DIFFER')
    if stamp(source) != before_source or stamp(target) != before_target:
        raise ValueError('STORAGE_FILE_CHANGED')
    target_stat = target.stat()
    # link() itself creates the name exclusively. Avoid creating then unlinking
    # it: shared host filesystems can retain that negative lookup transiently.
    temporary = target.parent/('.storage-link-'+uuid.uuid4().hex)
    try:
        try:
            os.link(source, temporary, follow_symlinks=False)
        except FileNotFoundError:
            # Some shared host mounts reject linkat's no-follow variant even
            # while both regular paths exist. The frozen inode checks below
            # also protect the ordinary link() fallback.
            if stamp(source) != before_source or stamp(target) != before_target:
                raise ValueError('STORAGE_FILE_CHANGED')
            try:
                os.link(source, temporary)
            except FileNotFoundError:
                raise ValueError('STORAGE_LINK_UNAVAILABLE') from None
        # Linking changes source ctime/link count; check the immutable fields.
        after_source = stamp(source)
        if (after_source[:4] != before_source[:4] or
                after_source[5:] != before_source[5:] or stamp(target) != before_target):
            raise ValueError('STORAGE_FILE_CHANGED')
        os.replace(temporary, target)
        # Count released blocks only when the final old inode link disappeared.
        return target_stat.st_blocks*512 if target_stat.st_nlink == 1 else 0
    finally:
        temporary.unlink(missing_ok=True)


def merge_function_cache(source: Path, destination: Path, *, apply: bool) -> Counter:
    from armport.sr_function_abi import SR_FUNCTION_OK
    from armport.sr_verify_fn import parse_function_output
    from armport.sr_work_cache import BoundedWorkCache, read_cache_bytes
    source, destination = source.resolve(strict=True), destination.resolve(strict=True)
    if source == destination:
        raise ValueError('STORAGE_SAME_CACHE')
    result = Counter()
    store = BoundedWorkCache(destination) if apply else None

    def retain_original(path):
        archive = destination/'historical-results'/source.name/path.relative_to(source)
        if not archive.exists():
            archive.parent.mkdir(parents=True, exist_ok=True)
            os.link(path, archive, follow_symlinks=False)
        elif not same_bytes(path, archive):
            raise ValueError('STORAGE_ARCHIVE_CONFLICT')
        else:
            result['released_bytes'] += share_bytes(archive, path)
        result['archived_originals'] += 1

    for path in sorted((source/'accepted').glob('*/*')):
        if path.is_symlink() or not KEY.fullmatch(path.name) or path.parent.name != path.name[:2]:
            raise ValueError('STORAGE_INVALID_CACHE_LAYOUT')
        raw = read_cache_bytes(path)
        record = parse_function_output(raw)
        if record.status != SR_FUNCTION_OK:
            raise ValueError('STORAGE_INCOMPLETE_ACCEPTED_RESULT')
        target = destination/'accepted'/path.parent.name/path.name
        result['complete_entries'] += 1
        if target.exists() and not same_bytes(path, target):
            # Accepted results with distinct elapsed times can share a key.
            # Retain both original byte artifacts rather than overwrite either.
            result['retained_distinct_bytes'] += 1
            if apply:
                retain_original(path)
            continue
        if not target.exists():
            result['merge_candidates'] += 1
            if apply:
                outcome = store.publish(target, raw)
                if outcome == 'budget':
                    result['budget_skips'] += 1
                    continue
                result['merged_entries'] += 1
        if apply:
            if not same_bytes(path, target):
                # Publication may compress a legacy raw result. Preserve that
                # original artifact; sharing requires exact storage bytes.
                retain_original(path)
                continue
            if stamp(target)[5:] == stamp(path)[5:]:
                result['released_bytes'] += share_bytes(target, path)
                result['shared_entries'] += 1
            else:
                result['retained_metadata'] += 1
    # Rejected records keep their names and category. They are not admitted.
    for path in sorted((source/'rejected').rglob('*')):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(source/'rejected')
        target = destination/'rejected'/relative
        result['rejected_records'] += 1
        if target.exists():
            if not same_bytes(path, target):
                result['retained_rejected_conflicts'] += 1
                if apply:
                    retain_original(path)
                continue
        elif apply:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(path, target, follow_symlinks=False)
        if apply:
            result['released_bytes'] += share_bytes(target, path)
    return result


def _inode_key(metadata):
    # Text preserves full unsigned filesystem identifiers on host mounts.
    return ":".join(map(str, metadata))


def _artifact_key(path, metadata, index, result):
    if index is not None:
        row = index.execute("SELECT digest FROM inode WHERE stamp=?", (_inode_key(metadata),)).fetchone()
        if row is not None:
            result['index_hits'] += 1
            return row[0]
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b''):
            digest.update(chunk)
    if stamp(path) != metadata:
        result['changed_files'] += 1
        return None
    key = digest.digest()
    if index is not None:
        index.execute("INSERT OR REPLACE INTO inode VALUES (?, ?)", (_inode_key(metadata), key))
    result['hashed_files'] += 1
    return key


def deduplicate(roots: list[Path], *, apply: bool, minimum_bytes: int = 4096,
                index_path: Path | None = None) -> Counter:
    if index_path is None:
        return _deduplicate(roots, apply=apply, minimum_bytes=minimum_bytes, index=None)
    from armport.locks import acquire_lock

    index_path.parent.mkdir(parents=True, exist_ok=True)
    with acquire_lock(index_path.with_suffix(".lock")), closing(sqlite3.connect(index_path)) as index:
        with index:
            index.execute("CREATE TABLE IF NOT EXISTS inode (stamp TEXT PRIMARY KEY, digest BLOB NOT NULL)")
            return _deduplicate(roots, apply=apply, minimum_bytes=minimum_bytes, index=index)


def _deduplicate(roots, *, apply, minimum_bytes, index):
    roots = [root.resolve(strict=True) for root in roots]
    if any(a == b or a in b.parents or b in a.parents
           for i, a in enumerate(roots) for b in roots[i+1:]):
        raise ValueError('STORAGE_OVERLAPPING_ROOTS')
    sizes = defaultdict(list)
    result = Counter()
    for root in roots:
        for directory, _, names in os.walk(root, followlinks=False):
            for name in names:
                path = Path(directory)/name
                if name.startswith('.') or path.suffix not in SUFFIXES or path.is_symlink():
                    continue
                info = path.stat()
                if info.st_size < minimum_bytes or not stat.S_ISREG(info.st_mode):
                    continue
                sizes[(info.st_dev, info.st_size, info.st_mode, info.st_uid, info.st_gid)].append(path)
                result['examined_files'] += 1
    for paths in sizes.values():
        if len(paths) < 2:
            continue
        contents, hashed_inodes = {}, set()
        for path in paths:
            before = stamp(path)
            # Another name of an inode already hashed here is shared already;
            # repeated consolidation then costs a walk, not a full re-read.
            if before[:2] in hashed_inodes:
                result['already_shared_files'] += 1
                continue
            hashed_inodes.add(before[:2])
            key = _artifact_key(path, before, index, result)
            if key is None:
                continue
            source = contents.get(key)
            if source is None:
                contents[key] = path
                continue
            if source.stat().st_ino == path.stat().st_ino:
                result['already_shared_files'] += 1
                continue
            if not settled_same_bytes(source, path):
                # Equal digests with unequal reads: the pair is left unshared.
                result['unverified_files'] += 1
                continue
            result['duplicate_files'] += 1
            if path.stat().st_nlink == 1:
                result['candidate_bytes'] += path.stat().st_blocks*512
            if apply:
                try:
                    result['released_bytes'] += share_bytes(source, path)
                    result['shared_files'] += 1
                    if index is not None:
                        index.execute("INSERT OR REPLACE INTO inode VALUES (?, ?)",
                                      (_inode_key(stamp(source)), key))
                except ValueError as error:
                    if str(error) == 'STORAGE_LINK_UNAVAILABLE':
                        result['hardlink_unavailable_files'] += 1
                    elif str(error) == 'STORAGE_BYTES_DIFFER':
                        result['unverified_files'] += 1
                    elif str(error) == 'STORAGE_FILE_CHANGED':
                        # Raised before the replace: both names are unchanged.
                        result['changed_files'] += 1
                    else:
                        raise
    return result



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--merge-function-cache', type=Path)
    parser.add_argument('--function-cache', type=Path)
    parser.add_argument('--frozen-root', type=Path, action='append', default=[])
    # Per-function objects are mostly below one 4 KiB block yet each still
    # allocates one; frozen emission trees can share them too.
    parser.add_argument('--minimum-bytes', type=int, default=4096)
    parser.add_argument('--index', type=Path)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if bool(args.merge_function_cache) != bool(args.function_cache):
        parser.error('cache merge needs both source and stable destination')
    if args.merge_function_cache:
        result = merge_function_cache(args.merge_function_cache, args.function_cache, apply=args.apply)
        print('cache-consolidation', ' '.join(f'{k}={v}' for k,v in sorted(result.items())))
    if args.frozen_root:
        if args.minimum_bytes < 1:
            parser.error('--minimum-bytes must be positive')
        result = deduplicate(args.frozen_root, apply=args.apply, minimum_bytes=args.minimum_bytes,
                             index_path=args.index)
        print('artifact-deduplication', ' '.join(f'{k}={v}' for k,v in sorted(result.items())))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
