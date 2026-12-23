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
                   help="Original ARM32 game APK, or its armeabi-v7a library directory when the frontend has no original Java side; used for the export boundary. The final mod launcher APK is a separate current-source build")
    p.add_argument("--module-config", type=Path, help="Exact accepted emission inputs for diagnostic PC/backtrace maps")
    p.add_argument("--framebuffer-trace", action="store_true", help="L2 diagnostic guest/host GL arguments and post-call completeness probes")
    p.add_argument("--libm-intrinsics", action=argparse.BooleanOptionalAction, default=True,
                   help="Exact-body guarded libm intrinsics and compact math bridges (default: on)")
    p.add_argument("--fast-validation", action=argparse.BooleanOptionalAction, default=True,
                   help="Fresh inline permission checks, bounded string scans and stack preloads (default: on)")
    p.add_argument("--configuration", choices=("product", "diagnostic"),
                   help="Explicit O1 mode; product omits the embedded instruction map")
    p.add_argument("--jni-surface", choices=("universal", "legacy"), default="universal",
                   help="universal binds every DEX native and JNI function; legacy is the fixed Warband contract")
    p.add_argument("--product-profile", type=Path,
                   help="Current product profile; its device settings (CPU identity, hidden GL names, depth bits, start "
                        "screen) replace the linked ones without a new link")
    a = p.parse_args()
    try:
        r = integrate_native_product(a.link_kit, a.thunk_kit, a.ledger, a.apk, a.output,
                                     module_config=a.module_config, framebuffer_trace=a.framebuffer_trace,
                                     math_intrinsics=a.libm_intrinsics,
                                     fast_validation=a.fast_validation,
                                     configuration=a.configuration,
                                     jni_surface=a.jni_surface,
                                     product_profile=a.product_profile)
        for image, numbers in r.get("unsupported_syscalls", {}).items():
            print("%s makes system calls the runtime stops on: %s" % (image, ", ".join(
                f"{number} ({names[0]}{', ...' if len(names) > 1 else ''})" for number, names in numbers.items())))
        print("sr-native-product decision=%s marshal_slots=%d reverse_exports=%d jni_slots=%d "
              "jni_natives=%d translated_objects=PRESERVED execution=NOT_RUN" %
              (r["decision"], r["marshal_slots"], r["reverse_exports"], r["jni_slots"], r["jni_natives"]))
        return 0
    except (InputError, ToolchainError, OSError, ValueError, KeyError) as e:
        print(str(e)); return 2


if __name__ == "__main__":
    raise SystemExit(main())
