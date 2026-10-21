#!/usr/bin/env python3
"""Build a fresh native product boundary without running the guest."""
import argparse
from pathlib import Path
from armport.errors import InputError, ToolchainError
from armport.sr_native_product import integrate_native_product


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("link-kit", "thunk-kit", "ledger", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--apk", type=Path, required=True,
                   help="Original ARM32 game APK used for the export boundary; the final mod launcher APK is a separate current-source build")
    p.add_argument("--module-config", type=Path, help="Exact accepted emission inputs for diagnostic PC/backtrace maps")
    p.add_argument("--framebuffer-trace", action="store_true", help="L2 diagnostic guest/host GL arguments and post-call completeness probes")
    p.add_argument("--libm-intrinsics", action="store_true",
                   help="Opt into exact-body guarded libm intrinsics and compact math bridges")
    p.add_argument("--fast-validation", action="store_true",
                   help="Opt into fresh inline permission checks, bounded string scans and stack preloads")
    p.add_argument("--configuration", choices=("product", "diagnostic"),
                   help="Explicit O1 mode; product omits the embedded instruction map")
    a = p.parse_args()
    try:
        r = integrate_native_product(a.link_kit, a.thunk_kit, a.ledger, a.apk, a.output,
                                     module_config=a.module_config, framebuffer_trace=a.framebuffer_trace,
                                     math_intrinsics=a.libm_intrinsics,
                                     fast_validation=a.fast_validation,
                                     configuration=a.configuration)
        print("sr-native-product decision=%s marshal_slots=%d reverse_exports=%d jni_slots=%d "
              "translated_objects=PRESERVED execution=NOT_RUN" %
              (r["decision"], r["marshal_slots"], r["reverse_exports"], r["jni_slots"]))
        return 0
    except (InputError, ToolchainError, OSError, ValueError, KeyError) as e:
        print(str(e)); return 2


if __name__ == "__main__":
    raise SystemExit(main())
