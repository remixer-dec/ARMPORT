#!/usr/bin/env python3
"""Optional post-link stage: write a copy of a translated library with guest function names.

The default build path never runs this; the original keeps its sr_f_ names for
every build audit and binding. See armport/sr_guest_symbols.py for the rules.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from armport.sr_contract import get_sr_contract  # noqa: E402
from armport.sr_guest_symbols import write_named_library  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('library', type=Path, help='linked translated library (AArch64)')
    parser.add_argument('--source', type=Path, required=True, help='its ARM32 source library')
    parser.add_argument('--image-base', type=lambda value: int(value, 0),
                        help='guest image base (default: from the SR contract by library name)')
    parser.add_argument('-o', '--output', type=Path, required=True, help='new file for the named copy')
    args = parser.parse_args()
    base = args.image_base
    if base is None:
        images = {item['name']: item['base'] for item in get_sr_contract()['window']['guest_images']}
        if args.library.name not in images:
            parser.error(f'{args.library.name} has no contract image base; pass --image-base')
        base = int(images[args.library.name])
    counts = write_named_library(args.library, args.source, args.output, base)
    print(f"guest-symbols={args.library.name} entries={counts['entries']} "
          f"function_starts={counts['function_starts']} inner_entries={counts['inner_entries']} "
          f"hinted={counts['hinted']} unnamed={counts['unnamed']}")


if __name__ == '__main__':
    main()
