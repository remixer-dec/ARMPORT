#!/usr/bin/env python3
"""Compact, read-only TLS inventory for ELF images, objects and staged packages.

Full symbol tables and note data stay inside this process. No hashes are read
or reported. Remote inspection uses the already provisioned NDK readelf.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from armport.machine_paths import worker_toolchain_bin
from armport.remote_builder import RemoteBuilder
import shlex
import struct

from elftools.elf.elffile import ELFFile



def summarize(label, symbols, native=False, api=None, symbol_table=False, needs_helper=False):
    controls = {name for kind, binding, visibility, index, name in symbols if name.startswith("__emutls_v.")}
    tls = {name for kind, binding, visibility, index, name in symbols if kind == "TLS"}
    implementation = sorted({binding + "/" + visibility for kind, binding, visibility, index, name in symbols
                             if name == "__emutls_get_address" and index != "UND"})
    return dict(label=label, api=api, native_tls=native or bool(tls), tls_symbols=len(tls),
                emulated_variables=len(controls), emutls_implementation=implementation,
                full_symbol_table=symbol_table,
                needs_helper=needs_helper,
                pthread_getspecific=any(name.split("@")[0] == "pthread_getspecific"
                                        for kind, binding, visibility, index, name in symbols))


def local(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = set()
        api = None
        for section in elf.iter_sections():
            if section["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for s in section.iter_symbols():
                    symbols.add((s["st_info"]["type"].removeprefix("STT_"), s["st_info"]["bind"].removeprefix("STB_"),
                                 s["st_other"]["visibility"].removeprefix("STV_"), "UND" if s["st_shndx"] == "SHN_UNDEF" else "DEF", s.name))
            if section.name == ".note.android.ident":
                for note in section.iter_notes():
                    if note["n_name"] == "Android":
                        api = struct.unpack_from("<I", note["n_desc"])[0]
        dynamic = elf.get_section_by_name(".dynamic")
        needs_helper = dynamic is not None and any(tag.entry.d_tag == "DT_NEEDED" and tag.needed == "libthreadbooster.so"
                                                   for tag in dynamic.iter_tags())
        return summarize(str(path), symbols, any(s["p_type"] == "PT_TLS" for s in elf.iter_segments()), api,
                         elf.get_section_by_name(".symtab") is not None, needs_helper)


def remote(args):
    q = shlex.quote
    readelf = worker_toolchain_bin() + "llvm-readelf"
    patterns = []
    if args.remote_images:
        patterns.append(q(args.remote_images) + "/*.so")
    if args.remote_packages:
        patterns.append(q(args.remote_packages) + "/*/mod.arm*.o")
    script = "\n".join([
        "set -euo pipefail", "for path in " + " ".join(patterns) + "; do", "test -f \"$path\" || continue",
        "printf 'FILE %s\\n' \"$path\"",
        q(readelf) + " -sW \"$path\" | awk '$4 == \"TLS\" || $8 ~ /^(__emutls_|__tls_get_addr|pthread_getspecific|pthread_setspecific)/ {print \"SYM\",$4,$5,$6,$7,$8}'",
        q(readelf) + " -lW \"$path\" | awk '$1 == \"TLS\" {print \"SEG_TLS\"}'",
        q(readelf) + " -SW \"$path\" | awk '/[ ]\\.symtab[ ]/ {print \"SYMTAB\"}'",
        q(readelf) + " -dW \"$path\" | awk '/NEEDED/ && /libthreadbooster.so/ {print \"NEEDS_HELPER\"}'",
        "case \"$path\" in *.so) " + q(readelf) + " -x .note.android.ident \"$path\" 2>/dev/null | awk '$1 ~ /^0x/ {print \"NOTE\",$2,$3,$4,$5}' ;; esac",
        "done",
    ])
    result = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                    key=args.ssh_key).execute(
        script, capture_output=True, text=True, check=True)
    rows = []
    label, symbols, native, note, symbol_table, needs_helper = None, set(), False, bytearray(), False, False

    def finish():
        if label is not None:
            api = struct.unpack_from("<I", note, 20)[0] if len(note) >= 24 and note[12:20] == b"Android\0" else None
            rows.append(summarize(label, symbols, native, api, symbol_table, needs_helper))

    for line in result.stdout.splitlines():
        fields = line.split()
        if line.startswith("FILE "):
            finish()
            label, symbols, native, note, symbol_table, needs_helper = line[5:], set(), False, bytearray(), False, False
        elif fields and fields[0] == "SYM" and len(fields) == 6:
            symbols.add(tuple(fields[1:]))
        elif line == "SEG_TLS":
            native = True
        elif line == "SYMTAB":
            symbol_table = True
        elif line == "NEEDS_HELPER":
            needs_helper = True
        elif fields and fields[0] == "NOTE":
            for word in fields[1:]:
                if len(word) == 8 and all(c in "0123456789abcdefABCDEF" for c in word):
                    note.extend(bytes.fromhex(word))
    finish()
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--objects", type=Path, help="scan compatible.o under one frozen cohort")
    parser.add_argument("--remote-images")
    parser.add_argument("--remote-packages")
    parser.add_argument("--remote-host", help="default: ARMPORT_WORKER_HOST")
    parser.add_argument("--remote-port", type=int, help="default: ARMPORT_WORKER_PORT or 2222")
    parser.add_argument("--ssh-key", type=Path, help="default: ARMPORT_WORKER_SSH_KEY")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = [local(path) for path in args.paths]
    objects = [local(path) for path in sorted(args.objects.rglob("compatible.o"))] if args.objects else []
    if args.remote_images or args.remote_packages:
        rows.extend(remote(args))
    args.output.write_text(json.dumps(dict(images=rows, cohort_objects=objects), indent=2) + "\n")
    for row in rows:
        name = Path(row["label"]).name
        if name.endswith(".o"):
            name = Path(row["label"]).parent.name + "/" + name
        print(f"{name:35s} api={str(row['api']):4s} native={int(row['native_tls'])} emutls_vars={row['emulated_variables']:3d} symtab={int(row['full_symbol_table'])} impl={','.join(row['emutls_implementation']) or '-'}")
    if objects:
        owners = [row for row in objects if row["emulated_variables"] or row["native_tls"]]
        print(f"cohort objects={len(objects)} TLS_owners={len(owners)} emutls_vars={sum(r['emulated_variables'] for r in objects)} native_TLS_objects={sum(r['native_tls'] for r in objects)}")
        for row in sorted(owners, key=lambda r: (-r["emulated_variables"], r["label"]))[:12]:
            print(f"  {Path(row['label']).parent.name}: emutls_vars={row['emulated_variables']}")
    print("API totals " + " ".join(f"{api}={count}" for api, count in sorted(Counter(str(r['api']) for r in rows).items())))
    print(f"DT_NEEDED_on_helper={sum(r['needs_helper'] for r in rows)}")


if __name__ == "__main__":
    main()
