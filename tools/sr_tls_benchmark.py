#!/usr/bin/env python3
"""Measure TLS alternatives on Linux AArch64 without building an APK.

Reuse the provisioned remote NDK Clang for header-free probe objects, and its
Linux (not Android) compiler-rt emutls object. Link/run locally with glibc.
No toolchain installation, production interposition or cache changes.
"""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path

from armport.machine_paths import worker_ndk_root
from armport.remote_builder import RemoteBuilder
import platform
import re
import shlex
import shutil
import statistics
import subprocess
import threading

from armport.progress_reporting import ProgressReporter

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "native/sr_tls"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=5000000)
    parser.add_argument("--passes", type=int, default=11)
    parser.add_argument("--cpu", type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument("--remote-host", help="default: ARMPORT_WORKER_HOST")
    parser.add_argument("--ssh-key", type=Path, help="default: ARMPORT_WORKER_SSH_KEY")
    parser.add_argument("--remote-port", type=int, help="default: ARMPORT_WORKER_PORT or 2222")
    args = parser.parse_args()
    if platform.machine() != "aarch64":
        parser.error("requires native Linux AArch64")
    if args.rounds < 1000 or args.passes < 3 or args.cpu not in os.sched_getaffinity(0):
        parser.error("invalid rounds, passes or CPU affinity")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = output / "sources"
    source.mkdir()
    for name in ("sr_tls_probe.c", "sr_tls_cache_probe.c", "sr_tls_array_probe.c", "sr_tls29.c", "sr_tls_host_bench.c"):
        shutil.copyfile(SOURCE / name, source / name)
    shutil.copyfile(ROOT / "native/sr_runtime/sr_tls29.h", source / "sr_tls29.h")
    builder = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port, key=args.ssh_key)
    reporter = ProgressReporter(script_name="TLS host benchmark", server=None)
    state = {"stage": "TLS benchmark", "phase": "probe construction"}
    stopped = threading.Event()

    def heartbeat():
        while not stopped.is_set():
            reporter.report(dict(state))
            stopped.wait(10)

    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    commands = []

    def run(command, *, data=None):
        commands.append(shlex.join(command))
        result = subprocess.run(command, input=data, capture_output=True, check=False)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace")[-2000:])
        return result.stdout

    def remote(command, *, data=None):
        script = shlex.join(command)
        commands.append(shlex.join([*builder.command, script]))
        return builder.run(script, stdin=data)

    try:
        toolchain = worker_ndk_root() + "/toolchains/llvm/prebuilt/linux-aarch64"
        # The non-Android builtins object calls glibc; Android's mutex/key ABI
        # must never be linked into the host harness.
        archive = toolchain + "/lib64/clang/14.0.0/lib/linux/libclang_rt.builtins-aarch64.a"
        runtime = remote([toolchain + "/bin/llvm-ar", "p", archive, "emutls.c.o"])
        (output / "emutls-host.o").write_bytes(runtime)
        compiler = remote([toolchain + "/bin/clang", "--version"]).decode()
        for name, flag in (("emulated", "-femulated-tls"), ("native", "-fno-emulated-tls")):
            command = [toolchain + "/bin/clang", "--target=aarch64-linux-gnu", "-std=c11", "-O2",
                       "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
                       flag, "-x", "c", "-c", "-", "-o", "-"]
            (output / (name + ".o")).write_bytes(remote(command, data=(source / "sr_tls_probe.c").read_bytes()))
        common = ["gcc", "-std=c11", "-O2", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror"]
        run([*common, "-c", str(source / "sr_tls_cache_probe.c"), "-o", str(output / "cache.o")])
        run([*common, "-c", str(source / "sr_tls_array_probe.c"), "-o", str(output / "array.o")])
        for name, inputs, flags in (
            ("emulated", ["emulated.o", "emutls-host.o"], []),
            ("native", ["native.o"], []),
            ("automatic", ["emulated.o", "cache.o", "emutls-host.o"], ["-Wl,--wrap=__emutls_get_address"]),
            ("array", ["emulated.o", "array.o", "emutls-host.o"], ["-Wl,--wrap=pthread_getspecific", "-Wl,--wrap=pthread_setspecific"]),
        ):
            run(["gcc", "-shared", "-Wl,-Bsymbolic", "-Wl,-z,now", *flags,
                 *(str(output / name) for name in inputs), "-pthread", "-o", str(output / (name + ".so"))])
        run([*common, "-mtls-dialect=desc", "-shared", "-Wl,-z,now", "-I" + str(source),
             str(source / "sr_tls29.c"), "-o", str(output / "libthreadbooster.so")])
        run([*common, "-I" + str(source), str(source / "sr_tls_host_bench.c"),
             "-pthread", "-ldl", "-o", str(output / "sr_tls_host_bench")])
        audit = {}
        for name in ("emulated.so", "automatic.so", "array.so", "native.so", "libthreadbooster.so"):
            path = output / name
            segments = run(["readelf", "-lW", str(path)]).decode()
            relocations = Counter(re.findall(r"R_AARCH64_[A-Z0-9_]+", run(["readelf", "-rW", str(path)]).decode()))
            native = name in ("native.so", "libthreadbooster.so")
            has_tls = bool(re.search(r"^\s*TLS\s", segments, re.M))
            if has_tls != native or (native and not relocations["R_AARCH64_TLSDESC"]):
                raise RuntimeError("TLS model construction gate failed: " + name)
            if any("TLS" in key and key != "R_AARCH64_TLSDESC" for key in relocations):
                raise RuntimeError("unexpected TLS relocation: " + name)
            audit[name] = {"native_tls": has_tls, "tlsdesc": relocations["R_AARCH64_TLSDESC"]}
        for name in ("emulated.so", "native.so", "automatic.so", "array.so"):
            (output / (name + ".disassembly.txt")).write_bytes(run(["objdump", "-d", str(output / name)]))
        (output / "build-commands.txt").write_text("\n".join(commands) + "\n")
        state["phase"] = "correctness and timing"
        environment = dict(os.environ)
        # glibc can silently optimize a dlopened TLSDESC into static-surplus TLS.
        # Disable this Linux-only advantage: Bionic has no static TLS surplus.
        tunables = [v for v in environment.get("GLIBC_TUNABLES", "").split(":")
                    if v and not v.startswith("glibc.rtld.optional_static_tls=")]
        environment["GLIBC_TUNABLES"] = ":".join([*tunables, "glibc.rtld.optional_static_tls=0"])
        command = [str(output / "sr_tls_host_bench"), str(args.rounds), str(args.passes), str(args.cpu)]
        result = subprocess.run(command, cwd=output, env=environment, capture_output=True, text=True)
        (output / "measurements.txt").write_text(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("correctness/timing gate failed: " + result.stderr[-1000:])
        samples = defaultdict(list)
        for shape, method, value in re.findall(r"sample pass=\d+ shape=(\w+) method=(\w+) ns=([0-9.]+)", result.stdout):
            samples[(shape, method)].append(float(value))
        if len(samples) != 22 or any(len(v) != args.passes for v in samples.values()):
            raise RuntimeError("incomplete sample matrix")
        summary = []
        for (shape, method), values in sorted(samples.items()):
            summary.append(dict(shape=shape, method=method, median_ns=statistics.median(values),
                                min_ns=min(values), max_ns=max(values), samples=len(values)))
        report = dict(environment="Linux AArch64/glibc; not Android", compiler=compiler.strip(),
                      libc=platform.libc_ver(), cpu=args.cpu, rounds=args.rounds, passes=args.passes,
                      optional_static_tls=0, correctness="PASS", elf_audit=audit, measurements=summary)
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("tls-benchmark PASS correctness=4_threads/8_variables cleanup=PASS ELF_models=PASS")
        print("method                 single_ns   eight_ns (median; glibc dynamic TLSDESC)")
        for method in ("call_control", "emutls", "pthread_key", "helper", "runtime_helper", "runtime_fallback",
                       "native_rebuild", "auto_cache", "auto_fallback", "auto_array", "array_fallback"):
            medians = [statistics.median(samples[(shape, method)]) for shape in ("single", "eight")]
            print(f"{method:22s} {medians[0]:9.3f} {medians[1]:10.3f}")
        state.update(phase="complete", progress=100)
        reporter.report(dict(state))
    except Exception as failure:
        state["phase"] = "STOP: " + str(failure).splitlines()[0][:180]
        reporter.report(dict(state))
        (output / "failure.txt").write_text(str(failure) + "\n")
        raise
    finally:
        stopped.set()
        thread.join(timeout=2)


if __name__ == "__main__":
    main()
