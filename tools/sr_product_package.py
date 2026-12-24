#!/usr/bin/env python3
"""Package a built SR product into its original APK on the remote builder.

The product's ARM64 libraries replace the original 32-bit ones, which a 64-bit
device never loads once an APK has ARM64 libraries; every other entry keeps its
bytes and only signatures change. The product setting ``egl_depth_bits`` also
raises the depth size the app's Java code asks EGL for, ``start_screen``
applies its start options, with a popup first if any choice has several,
``display`` sets up fullscreen and the refresh rate, and ``thread_booster`` adds
libthreadbooster.so. ``game_text`` adds the languages of a translations file to
the popup. Libraries are compressed unless the manifest has Android
map them from the APK. Without mod support they ship without
function names; the build's ``named-libraries`` resolve crash addresses, since
stripping changes no loaded byte. The signed APK is published into the
builder's handoff directory as ``<name>.apk``, replacing the product's previous
APK only once the new one is complete. It is never copied back: the result
names its builder path for installation.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import shlex
import sys
import tarfile
import tempfile
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, required_setting, sha256_file, write_json
from armport.progress_reporting import ProgressReporter
from armport.remote_builder import RemoteBuilder, android_tool_env, builder_work_dir
from armport.sr_guest_symbols import write_unnamed_library
from armport.sr_product import PACKAGE_SETTINGS, THREAD_BOOSTER, mod_support, start_options, validate_product_profile
from armport.text_languages import named as language_code


def _packaging_profile(built: dict, profile: dict) -> dict:
    """``profile``, which may differ from the built product only in packaging settings."""
    validate_product_profile(profile)

    def compiled(item: dict) -> dict:
        rest = {key: value for key, value in item.items() if key not in PACKAGE_SETTINGS}
        # The native build adds the runtime's own system libraries.
        libraries = [{**library, "android_libraries": None} for library in item["libraries"]]
        return {**rest, "libraries": libraries, "start_text": item.get("start_screen", {}).get("text")}

    if compiled(built) != compiled(profile):
        raise InputError("SR_PACKAGE: the profile has settings that need a new native build")
    return profile


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True,
                        help="sr_module_android_build output (libraries/ and audit)")
    parser.add_argument("--manifest", type=Path, required=True, help="native product manifest.json")
    parser.add_argument("--apk", type=Path, required=True, help="original APK")
    parser.add_argument("--product-profile", type=Path,
                        help="take the packaging settings (egl_depth_bits, start_screen choices, display, thread_booster, game_text) from this profile")
    parser.add_argument("--keep-arm32", action="store_true",
                        help="keep the original 32-bit libraries, so 32-bit-only devices can install the APK")
    parser.add_argument("--function-names", action="store_true",
                        help="ship the original function names, for on-device profilers and crash logs")
    parser.add_argument("--development", action="store_true",
                        help="let the installed game load newer libraries pushed with adb (PushedLibraries.java); not for release")
    parser.add_argument("--build-id", help="unique build name; defaults to the run directory name")
    parser.add_argument("--name", default="", help="fixed APK name, e.g. the product (default: the build id)")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new local result directory")
    parser.add_argument("--remote-host")
    parser.add_argument("--remote-port", type=int)
    parser.add_argument("--ssh-key", type=Path)
    parser.add_argument("--remote-root", help="builder directory for package work "
                        "(default: armport-sr-c5 in ARMPORT_WORKER_WORK_DIR)")
    parser.add_argument("--progress-server", default=None)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name="sr-product-package", server=args.progress_server)

    def progress(phase: str, value: float) -> None:
        reporter.report({"stage": "sr-product-package", "phase": phase, "progress": value,
                         "total_progress_all_tasks": value, "cpus_active": 1, "cpus_total": 1})

    args.build_id = (args.name + "-" if args.name else "") + (
        args.build_id or args.output.resolve().parent.name)
    try:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.build_id):
            raise InputError("SR_PACKAGE: unsafe build id")
        if args.output.exists():
            raise InputError(f"SR_PACKAGE: output namespace exists: {args.output}")
        summary = args.build / "audit" / "audit-summary.tsv"
        if not summary.is_file() or "decision\tPASS" not in summary.read_text().splitlines():
            raise InputError("SR_PACKAGE: Android link audit did not pass")
        manifest = read_json(args.manifest)
        product = manifest.get("product") or {}
        if args.product_profile:
            product = _packaging_profile(product, read_json(args.product_profile))
        start, popup = start_options(product)
        if args.development:
            start = {"choices": [], **(start or {}), "development": True}
        booster = product.get("thread_booster", False)
        ndk = required_setting("ARMPORT_WORKER_NDK_ROOT") if booster else ""
        names = sorted(manifest["libraries"])
        libraries = args.build / "libraries"
        if sorted(path.name for path in libraries.glob("*.so")) != names:
            raise InputError("SR_PACKAGE: built library set differs from the product")
        # Opt-in guest-symbol copies (same loaded bytes) replace the sr_f_-named originals.
        named = args.build / "named-libraries"
        sources = {name: (named / name if (named / name).is_file() else libraries / name)
                   for name in names}
        strip = not args.function_names and not mod_support(product)
        remote = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                        key=args.ssh_key, error_code="SR_PACKAGE_REMOTE")
        remote_root = args.remote_root or builder_work_dir("armport-sr-c5")
        remote_dir = f"{remote_root.rstrip('/')}/package-{args.build_id}"
        apk_name = f"{args.name or args.build_id}.apk"
        published = f"{required_setting('ARMPORT_WORKER_APK_DIR').rstrip('/')}/{apk_name}"
        progress("upload", 0.0)
        # The root overlay is small; stage beside the output on the workspace.
        with (tempfile.TemporaryDirectory(dir=args.output.resolve().parent) as stripped,
              tempfile.TemporaryFile(dir=args.output.resolve().parent) as buffer):
            shipped = dict(sources)
            if strip:
                for name in names:
                    shipped[name] = Path(stripped) / name
                    write_unnamed_library(libraries / name, shipped[name])
            text = None
            if "game_text" in product:
                from armport.unity_text import language_files
                source, folder = repo / product["game_text"]["file"], Path(stripped) / "languages"
                folder.mkdir()
                languages = language_files(args.apk, source, product["game_text"]["languages"], folder)
                text = {"file": product["game_text"]["file"], "sha256": sha256_file(source), "languages": languages}
                start["languages"] = [{"name": item["language"], "tag": language_code(str(item["language"])) or item["language"]}
                                      for item in languages]
                start["language_prefs"] = product["game_text"].get("player_prefs", {})
            library_bytes = {name: path.stat().st_size for name, path in shipped.items()}
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                archive.add(args.apk, arcname="original.apk")
                for name in names:
                    archive.add(shipped[name], arcname=f"libraries/{name}")
                for name in ("package-android.sh", "SrApkPackage.java"):
                    archive.add(repo / "native/sr_module" / name, arcname=f"tools/{name}")
                if booster:
                    for name in ("sr_tls/build-android.sh", "sr_tls/sr_tls29.c", "sr_runtime/sr_tls29.h"):
                        archive.add(repo / "native" / name, arcname=f"tools/native/{name}")
                if start:
                    archive.add(repo / "native/sr_module/start", arcname="tools/start")
                    if text:
                        archive.add(folder, arcname="tools/languages")
                    options = json.dumps(start).encode()
                    record = tarfile.TarInfo("tools/start-screen.json")
                    record.size = len(options)
                    archive.addfile(record, io.BytesIO(options))
            buffer.seek(0)
            quoted = shlex.quote(remote_dir)
            remote.run(f"test ! -e {quoted} && mkdir -p {quoted} && tar -C {quoted} -xf -",
                       stdin=buffer)
        progress("package", 40.0)
        result = remote.run(f"cd {quoted} && {android_tool_env()}"
                            f"SR_KEEP_ARM32={int(args.keep_arm32)} "
                            f"SR_START_POPUP={int(popup)} "
                            f"SR_FULL_ASPECT={int('immersive' in product.get('display', {}))} "
                            f"SR_THREAD_BOOSTER_NDK={shlex.quote(ndk)} "
                            f"SR_EGL_DEPTH_BITS={product.get('egl_depth_bits', 0)} bash tools/package-android.sh original.apk libraries work "
                            f"packaged.apk {shlex.quote(' '.join(names))}")
        lines = result.decode("utf-8", "replace").strip().splitlines()
        if not lines:
            raise InputError("SR_PACKAGE_REMOTE: package result is empty")
        line = lines[-1].strip()
        remote.run(f"mv -f {quoted}/packaged.apk {shlex.quote(published)}")
        progress("complete", 100.0)
    except (InputError, OSError, KeyError, ValueError) as failure:
        print(f"sr-product-package=FAIL reason={failure}", file=sys.stderr)
        return 2
    args.output.mkdir(parents=True)
    write_json(args.output / "package.json", {
        "schema": "armport_sr_product_package_v1", "decision": "PASS", "build_id": args.build_id,
        "libraries": names + [THREAD_BOOSTER] * booster, "library_bytes": library_bytes,
        "guest_symbols": [] if strip else sorted(name for name, path in sources.items()
                                                 if path.parent == named),
        "original_apk": args.apk.name, "game_text": text, "builder_apk": published,
        "remote_work": remote_dir, "development": args.development, "installation": "NOT_RUN", "detail": line})
    print(f"sr-product-package=PASS libraries={len(names)} builder_apk={published}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
