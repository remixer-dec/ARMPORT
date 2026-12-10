#!/usr/bin/env python3
"""Summarize a diagnostic dispatch-profile build's log (plan §3 D0).

Input: logcat or stderr text from a build made with SR_DISPATCH_PROFILE=1
(native/sr_module/build-android.sh). Each dump is a block of
``sr-dispatch-site`` lines closed by one ``sr-dispatch-profile`` line; the
counters are cumulative, so only the last complete dump is read.

Prints one compact aggregate: cache hit rate, cold and conflict misses, call
sites, targets per site, and the call share of monomorphic sites (one target
takes at least --monomorphic of a site's calls). Those are the inputs of the
plan's D2/D3 decisions. Jumps have no site (site 0) and are reported apart.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

_SITE = re.compile(r'sr-dispatch-site dump=(\d+) site=0x([0-9a-f]+) target=0x([0-9a-f]+) count=(\d+)')
_SUMMARY = re.compile(r'sr-dispatch-profile dump=(\d+) calls=(\d+) hits=(\d+) cold=(\d+) '
                      r'conflict=(\d+) sites=(\d+) dropped=(\d+)')


def last_dump(text: str) -> tuple[dict, dict[tuple[int, int], int]]:
    """Return the last complete dump's summary and its (site, target) counts."""
    rows: dict[int, dict[tuple[int, int], int]] = defaultdict(dict)
    summary, last = None, {}
    for line in text.splitlines():
        if match := _SITE.search(line):
            dump, site, target, count = match.groups()
            rows[int(dump)][(int(site, 16), int(target, 16))] = int(count)
        elif match := _SUMMARY.search(line):
            values = list(map(int, match.groups()))
            summary = dict(zip(('dump', 'calls', 'hits', 'cold', 'conflict', 'sites', 'dropped'), values))
            closed = rows.pop(values[0], {})
            if len(closed) != summary['sites']:
                raise SystemExit('SR_DISPATCH_PROFILE: dump %d is incomplete (%d of %d sites)'
                                 % (values[0], len(closed), summary['sites']))
            last = closed
    if summary is None:
        raise SystemExit('SR_DISPATCH_PROFILE: no complete dump in the log')
    return summary, last


def report(text: str, *, monomorphic: float = 0.95, top: int = 10) -> list[str]:
    summary, counts = last_dump(text)
    calls = max(summary['calls'], 1)
    sites: dict[int, dict[int, int]] = defaultdict(dict)
    jumps = 0
    for (site, target), count in counts.items():
        if site == 0:
            jumps += count
        else:
            sites[site][target] = count
    site_calls = {site: sum(targets.values()) for site, targets in sites.items()}
    mono = {site for site, targets in sites.items()
            if max(targets.values()) >= monomorphic * site_calls[site]}
    histogram = defaultdict(int)
    for targets in sites.values():
        histogram[min(len(targets), 4)] += 1
    total_site_calls = max(sum(site_calls.values()), 1)
    lines = [
        'dispatch_profile calls=%d hit_rate=%.4f cold=%d conflict=%d dropped=%d'
        % (summary['calls'], summary['hits'] / calls, summary['cold'], summary['conflict'],
           summary['dropped']),
        'call_sites=%d jump_transfers=%d targets_per_site 1=%d 2=%d 3=%d 4+=%d'
        % (len(sites), jumps, histogram[1], histogram[2], histogram[3], histogram[4]),
        'monomorphic(>=%.0f%%) sites=%d call_share=%.4f'
        % (monomorphic * 100, len(mono), sum(site_calls[s] for s in mono) / total_site_calls),
    ]
    for site in sorted(site_calls, key=lambda s: (-site_calls[s], s))[:top]:
        targets = sites[site]
        lead = max(targets, key=lambda t: (targets[t], -t))
        lines.append('site=0x%08x calls=%d targets=%d lead=0x%08x lead_share=%.3f'
                     % (site, site_calls[site], len(targets), lead, targets[lead] / site_calls[site]))
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path, help='logcat/stderr text of a dispatch-profile build')
    parser.add_argument('--monomorphic', type=float, default=0.95)
    parser.add_argument('--top', type=int, default=10)
    args = parser.parse_args(argv)
    text = args.log.read_text(errors='replace')
    print('\n'.join(report(text, monomorphic=args.monomorphic, top=args.top)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
