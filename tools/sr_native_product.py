#!/usr/bin/env python3
"""Build a fresh native product boundary without running the guest."""
import argparse
from pathlib import Path
from armport.errors import InputError, ToolchainError
from armport.sr_native_product import integrate_native_product


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("link-kit", "thunk-kit", "ledger", "apk", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--module-config", type=Path, help="Exact accepted emission inputs for diagnostic PC/backtrace maps")
    p.add_argument("--framebuffer-trace", action="store_true", help="L2 diagnostic guest/host GL arguments and post-call completeness probes")
    p.add_argument("--configuration", choices=("product", "diagnostic"),
                   help="Explicit O1 mode; product omits the embedded instruction map")
    a = p.parse_args()
    try:
        r = integrate_native_product(a.link_kit, a.thunk_kit, a.ledger, a.apk, a.output,
                                     module_config=a.module_config, framebuffer_trace=a.framebuffer_trace,
                                     configuration=a.configuration)
        print("sr-native-product decision=%s marshal_slots=%d reverse_exports=%d jni_slots=%d "
              "translated_objects=PRESERVED execution=NOT_RUN" %
              (r["decision"], r["marshal_slots"], r["reverse_exports"], r["jni_slots"]))
        return 0
    except (InputError, ToolchainError, OSError, ValueError, KeyError) as e:
        print(str(e)); return 2


if __name__ == "__main__":
    raise SystemExit(main())
