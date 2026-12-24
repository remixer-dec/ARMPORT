#!/usr/bin/env python3
"""Compile a Unity game's C# to ARM code with the game's own Mono, as one library.

Mono's compiler only runs as a 32-bit ARM process, so it runs on the phone, as
an ordinary program started over ADB; nothing is installed. The library is kept
by the content of everything that went into it, so an unchanged game is
compiled once.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import re
import shutil
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

from armport import csharp_strip, mono_aot
from armport.apk_libraries import armv7_library_entries
from armport.errors import InputError
from armport.io import write_json
from armport.remote_builder import RemoteBuilder, android_tool_env, builder_work_dir
from armport.unity_games import csharp_assemblies
from armport.workflow_progress import WorkflowProgress
from sr_adb_mcp_pull import AdbMcp

LAUNCHER = Path(__file__).resolve().parents[1] / "native/sr_mono_aot/launch.c"
DEVICE_ROOT = "/data/local/tmp/armport-mono-aot-"
PUSH_BYTES, PULL_BYTES = 45_000, 1024 * 1024
POLL_SECONDS, COMPILE_SECONDS = 5, 3600
# A method Mono refuses stays without code, and the game stops if it is called.
_COMPILED = re.compile(r"^Compiled (\d+) out of (\d+) methods", re.M)
# Mono hands these out as the game runs and aborts when none are left.
TRAMPOLINES = "ntrampolines=8192,nrgctx-trampolines=4096,nimt-trampolines=2048"
_ASSEMBLY = re.compile(r"[A-Za-z0-9_.\-]+")


def game_files(apk: Path, mono: str) -> tuple[bytes, dict[str, bytes]]:
    """The game's Mono library and its C# assemblies by name."""

    with zipfile.ZipFile(apk) as archive:
        libraries = armv7_library_entries(archive)
        if mono not in libraries:
            raise InputError(f"SR_MONO_AOT: the APK has no {mono}")
        assemblies = {PurePosixPath(entry).stem: archive.read(entry) for entry in csharp_assemblies(archive)}
        for name in assemblies:
            if not _ASSEMBLY.fullmatch(name):
                raise InputError(f"SR_MONO_AOT: unsupported assembly name {name!r}")
        if not assemblies:
            raise InputError("SR_MONO_AOT: the APK has no C# assemblies")
        return archive.read(libraries[mono]), assemblies


def native_callers(apk: Path, mono: bytes) -> list[bytes]:
    """The libraries that call C# by name: Mono and, when the APK has it, the engine."""

    with zipfile.ZipFile(apk) as archive:
        libraries = armv7_library_entries(archive)
        return [mono, *([archive.read(libraries["libunity.so"])] if "libunity.so" in libraries else [])]


def content_key(mono: bytes, assemblies: dict[str, bytes], *, stripped: bool = False) -> str:
    digest = hashlib.sha256()
    parts = [("launcher", LAUNCHER.read_bytes()), ("builder", Path(mono_aot.__file__).read_bytes()), ("mono", mono),
             ("script", compile_script("libmono.so").encode()), *sorted(assemblies.items()),
             *([("strip", Path(csharp_strip.__file__).read_bytes())] if stripped else [])]
    for name, data in parts:
        digest.update(f"{name}\0{len(data)}\0".encode() + hashlib.sha256(data).digest())
    return digest.hexdigest()


def build_launcher(remote: RemoteBuilder, key: str) -> bytes:
    directory = builder_work_dir(f"armport-mono-aot-{key[:16]}")
    script = (
        f"mkdir -p {directory}/tmp && cd {directory} && cat > launch.c && {android_tool_env()}"
        f"TMPDIR={directory}/tmp sh -c '\"$ANDROID_NDK_ROOT\"/toolchains/llvm/prebuilt/linux-aarch64/bin/clang "
        "--target=armv7a-linux-androideabi21 -fuse-ld=lld -fPIE -pie -O2 -Wall -Wextra -Werror launch.c -o launch -ldl' "
        "1>&2 && cat launch"
    )
    return remote.run(script, stdin=LAUNCHER.read_bytes())


def compile_script(mono: str) -> str:
    return f"""cd "$(dirname "$0")" || exit 1
echo $$ > pid
export MONO_PATH=$PWD/m TMPDIR=$PWD HOME=$PWD
# Otherwise a null reference is a memory fault that Mono turns into a C#
# exception from its signal handler, which translated code cannot resume from.
export MONO_DEBUG=explicit-null-checks
chmod 700 launch
mkdir -p s
for file in m/*.dll; do
  name=${{file#m/}}; name=${{name%.dll}}
  ./launch ./{mono} $PWD/m --aot=full,asmonly,{TRAMPOLINES},outfile=$PWD/s/$name.s "$file" > s/$name.log 2>&1
  echo "launch exit $?" >> s/$name.log
  echo "$name" >> finished
done
tar czf listings.tgz s && mv listings.tgz result.tgz
echo end >> finished
"""


class Phone:
    def __init__(self, adb: AdbMcp, key: str):
        self.adb = adb
        self.root = DEVICE_ROOT + key[:16]

    def shell(self, command: str) -> str:
        for attempt in range(4):
            try:
                return self.adb.shell(command)
            except (OSError, ValueError):
                if attempt == 3:
                    raise
                time.sleep(3)
                self.adb = AdbMcp(self.adb.url)
        raise AssertionError

    def push(self, data: bytes, name: str, report) -> None:
        target = f"{self.root}/{name}"
        digest = hashlib.sha256(data).hexdigest()
        self.shell(f"mkdir -p {self.root}; : > {target}")
        for offset in range(0, len(data), PUSH_BYTES):
            part = base64.b64encode(data[offset:offset + PUSH_BYTES]).decode()
            answer = self.shell(f"echo {part} | base64 -d | dd of={target} bs={PUSH_BYTES} seek={offset // PUSH_BYTES} "
                                "conv=notrunc 2>/dev/null; echo stored")
            if answer.strip() != "stored":
                raise InputError(f"SR_MONO_AOT: the phone did not store {name}: {answer.strip()[:200]}")
            report(100 * offset / len(data))
        if self.shell(f"sha256sum {target}").split()[:1] != [digest]:
            raise InputError(f"SR_MONO_AOT: {name} arrived damaged")

    def pull(self, name: str, report) -> bytes:
        target, data = f"{self.root}/{name}", bytearray()
        size = int(self.shell(f"stat -c %s {target}"))
        while len(data) < size:
            data += self.adb.pull_chunk(target, len(data), min(PULL_BYTES, size - len(data)))
            report(100 * len(data) / size)
        if self.shell(f"sha256sum {target}").split()[:1] != [hashlib.sha256(data).hexdigest()]:
            raise InputError(f"SR_MONO_AOT: {name} arrived damaged")
        return bytes(data)


def compile_on_phone(phone: Phone, launcher: bytes, mono_name: str, mono: bytes, assemblies: dict[str, bytes],
                     workflow: WorkflowProgress) -> bytes:
    if "armeabi-v7a" not in phone.shell("getprop ro.product.cpu.abilist32"):
        raise InputError("SR_MONO_AOT: the connected phone cannot run 32-bit ARM programs")
    names = {"launch": launcher, mono_name: mono, "compile.sh": compile_script(mono_name).encode(),
             **{f"m/{name}.dll": data for name, data in assemblies.items()}}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in names.items():
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o644
            archive.addfile(item, io.BytesIO(data))

    def report(phase):
        return lambda progress: workflow.reporter.report(phase=phase, progress=progress)

    with workflow.stage("send"):
        phone.push(buffer.getvalue(), "input.tgz", report("sending the game's Mono and C# to the phone"))
    with workflow.stage("compile"):
        phone.shell(f"cd {phone.root} && rm -f finished pid result.tgz && tar xzf input.tgz && "
                    "{ nohup setsid sh ./compile.sh < /dev/null > compile.log 2>&1 & } ; sleep 2")
        deadline = time.monotonic() + COMPILE_SECONDS
        while True:
            # Asked in this order, a compile that ends in between still reads as finished.
            alive, _, done = phone.shell(f"cd {phone.root}; kill -0 $(cat pid) 2>/dev/null && echo yes || echo no; "
                                         "cat finished 2>/dev/null").partition("\n")
            done = done.split()
            report(f"compiled {min(len(done), len(assemblies))} of {len(assemblies)} assemblies")(
                100 * min(len(done), len(assemblies)) / len(assemblies))
            if done[-1:] == ["end"]:
                break
            if alive.strip() != "yes":
                log = phone.shell(f"tail -c 400 {phone.root}/compile.log").strip()
                raise InputError(f"SR_MONO_AOT: the compile stopped on the phone after {len(done)} assemblies: {log}")
            if time.monotonic() > deadline:
                raise InputError("SR_MONO_AOT: the phone did not finish compiling in time")
            time.sleep(POLL_SECONDS)
    with workflow.stage("receive"):
        return phone.pull("result.tgz", report("fetching the compiled code"))


def compiled_methods(folder: Path, assemblies: dict[str, bytes]) -> dict[str, dict[str, int]]:
    result = {}
    for name in sorted(assemblies):
        log = (folder / "s" / f"{name}.log").read_text(errors="replace")
        counts = _COMPILED.search(log)
        if counts is None or not (folder / "s" / f"{name}.s").is_file():
            raise InputError(f"SR_MONO_AOT: Mono could not compile {name}: {log.strip()[-400:]}")
        result[name] = {"compiled": int(counts[1]), "methods": int(counts[2])}
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--mono", required=True, help="the APK's Mono library")
    parser.add_argument("--remote-host")
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--strip-framework", choices=("on", "off"), default="off",
                        help="empty the framework methods the game cannot reach before compiling")
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    mono, assemblies = game_files(args.apk, args.mono)
    strip = args.strip_framework == "on"
    key = content_key(mono, assemblies, stripped=strip)
    kept = args.cache_root.resolve() / key
    reused = (kept / "report.json").is_file()
    if not reused:
        workflow = WorkflowProgress(output / "progress.json", campaign="C# to ARM code",
                                    stages=(*(("strip",) if strip else ()), "launcher", "send", "compile", "receive",
                                            "link"))
        emptied = {}
        if strip:
            with workflow.stage("strip"):
                assemblies, emptied = csharp_strip.strip_framework(assemblies, native_callers(args.apk, mono))
        with workflow.stage("launcher"):
            launcher = build_launcher(RemoteBuilder.from_env(host=args.remote_host, error_code="SR_MONO_AOT_REMOTE"), key)
        phone = Phone(AdbMcp(), key)
        listings = compile_on_phone(phone, launcher, args.mono, mono, assemblies, workflow)
        with workflow.stage("link"), tempfile.TemporaryDirectory(dir=output) as folder:
            with tarfile.open(fileobj=io.BytesIO(listings)) as archive:
                archive.extractall(folder, filter="data")
            methods = compiled_methods(Path(folder), assemblies)
            mono_file = Path(folder, args.mono)
            mono_file.write_bytes(mono)
            building = args.cache_root.resolve() / f"{key}.building"
            shutil.rmtree(building, ignore_errors=True)
            building.mkdir(parents=True)
            summary = mono_aot.build_library({name: Path(folder, "s", f"{name}.s") for name in methods}, mono_file,
                                             building / mono_aot.LIBRARY)
            write_json(building / "report.json", {
                "decision": "PASS", "key": key, "mono_library": args.mono, "assemblies": methods, **summary,
                "methods_without_code": sum(item["methods"] - item["compiled"] for item in methods.values()),
                **({"framework_methods_emptied": emptied} if strip else {}),
            })
            building.rename(kept)
        phone.shell(f"rm -rf {phone.root}")
    for name in (mono_aot.LIBRARY, "report.json"):
        shutil.copyfile(kept / name, output / name)
    print(f"mono-aot=PASS assemblies={len(assemblies)} reused={int(reused)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
