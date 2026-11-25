#!/usr/bin/env python3
"""Optional post-link stage: write a copy of a translated library with guest function names.

The default build path never runs this; the original keeps its sr_f_ names for
every build audit and binding. See armport/sr_guest_symbols.py for the rules.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from armport.sr_guest_symbols import write_named_library  # noqa: E402
from armport.sr_product import LEGACY_PROFILE, load_product_profile, product_image_bases  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('library', type=Path, help='linked translated library (AArch64)')
    parser.add_argument('--source', type=Path, required=True, help='its ARM32 source library')
    parser.add_argument('--image-base', type=lambda value: int(value, 0),
                        help='guest image base (default: selected by library name from the product)')
    parser.add_argument('--product-profile', type=Path, default=LEGACY_PROFILE)
    parser.add_argument('-o', '--output', type=Path, required=True, help='new file for the named copy')
    args = parser.parse_args()
    base = args.image_base
    if base is None:
        images = product_image_bases(load_product_profile(args.product_profile))
        if args.library.name not in images:
            parser.error(f'{args.library.name} has no product image base; pass --image-base')
        base = images[args.library.name]
    counts = write_named_library(args.library, args.source, args.output, base)
    print(f"guest-symbols={args.library.name} entries={counts['entries']} "
          f"function_starts={counts['function_starts']} inner_entries={counts['inner_entries']} "
          f"hinted={counts['hinted']} unnamed={counts['unnamed']}")


if __name__ == '__main__':
    main()
