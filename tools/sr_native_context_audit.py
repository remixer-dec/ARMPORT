#!/usr/bin/env python3
"""Audit bound exact instruction maps in original-name diagnostic DSOs."""
import argparse
from pathlib import Path
from armport.errors import InputError
from armport.sr_native_product import audit_native_context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("link-kit", "libraries", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = audit_native_context(args.link_kit, args.libraries, args.report)
        print("sr-native-context decision=%s libraries=%d rows=%d pointers=%s game_execution=NOT_RUN" %
              (result["decision"], result["libraries"], result["exact_instruction_rows"], result["runtime_pointer_bindings"]))
        return 0
    except (InputError, OSError, ValueError, KeyError) as error:
        print(str(error)); return 2


if __name__ == "__main__":
    raise SystemExit(main())
