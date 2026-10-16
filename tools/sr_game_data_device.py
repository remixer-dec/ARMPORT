#!/usr/bin/env python3
"""Generate bounded, on-device FTP stages for a frozen shared-texture dataset.

Run the emitted shell batches through ADB MCP. This utility uses no ADB client,
stores no base64, and never copies the asset dataset into the build workspace.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
from pathlib import Path, PurePosixPath
import shlex
import re
from urllib.parse import quote

if __package__:
    from .sr_game_data_ftp import TEXTURE_SUFFIXES, audio_root
else:
    from sr_game_data_ftp import TEXTURE_SUFFIXES, audio_root


def read_manifest(path, phase="shared_textures"):
    if phase not in ("shared_textures", "audio"):
        raise ValueError("Unsupported dataset phase")
    with Path(path).open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    if not rows:
        raise ValueError("Empty shared texture manifest")
    names = set()
    for row in rows:
        name = row["path"]
        if phase == "audio":
            audio_root(name)
            if row["category"] != "audio" or name in names or int(row["bytes"]) < 0:
                raise ValueError("Invalid or duplicate audio manifest row")
            names.add(name)
            continue
        parts = PurePosixPath(name).parts
        if (len(parts) != 3 or parts[:2] not in (("main", "Textures"), ("patch", "Textures"))
                or name != "/".join(parts) or any(c in name for c in "\\\r\n\t\0")
                or PurePosixPath(name).suffix.lower() not in TEXTURE_SUFFIXES
                or row["category"] != "shared_textures" or name in names):
            raise ValueError("Unsafe or duplicate shared texture manifest path")
        if int(row["bytes"]) <= 0:
            raise ValueError("Invalid shared texture manifest size")
        names.add(name)
    if [r["path"] for r in rows] != sorted(names):
        raise ValueError("Shared texture manifest is not canonically ordered")
    return rows


def generate_batches(rows, host, port, device_stage, batch_size=20):
    ipaddress.ip_address(host)
    if not 1 <= port <= 65535 or not 1 <= batch_size <= 40:
        raise ValueError("Invalid endpoint or batch size")
    stage = PurePosixPath(device_stage)
    if not stage.is_absolute() or len(stage.parts) < 5 or stage.parts[:4] != ("/", "data", "local", "tmp") or ".." in stage.parts:
        raise ValueError("Stage must be a private namespace under /data/local/tmp")
    q = shlex.quote
    for batch_index, start in enumerate(range(0, len(rows), batch_size), 1):
        batch = rows[start:start + batch_size]
        lines = ["set -eu", "stage=" + q(str(stage)), "mkdir -p \"$stage\"",
                 'available=$(df -k /data/local/tmp | tail -1 | awk \'{print $4}\')',
                 f'test "$available" -gt {(sum(int(r["bytes"]) for r in batch) + 1024**3 + 1023) // 1024}',
                 f'test ! -e "$stage/batch-{batch_index:03d}.done"']
        for row in batch:
            name, size = row["path"], int(row["bytes"])
            lines += ["relative=" + q(name), 'file="$stage/$relative"',
                      'mkdir -p "${file%/*}"', 'test ! -e "$file"',
                      f'wget -q -T 15 -O "$file.ftp-partial" {q(f"ftp://{host}:{port}/{quote(name, safe='/')}")}',
                      f'test "$(stat -c %s "$file.ftp-partial")" -eq {size}',
                      'mv "$file.ftp-partial" "$file"']
        lines += [f'touch "$stage/batch-{batch_index:03d}.done"',
                  f'echo texture_stage=STAGED batch={batch_index} files={start + len(batch)}/{len(rows)}']
        yield f"batch-{batch_index:03d}.sh", "\n".join(lines) + "\n"


def generate_publication(rows, device_stage, identity, phase="shared_textures"):
    # Reuse the generator's fail-closed stage-path validation.
    next(generate_batches(rows, "127.0.0.1", 2121, device_stage))
    if not re.fullmatch("[a-f0-9]{64}", identity):
        raise ValueError("Complete source dataset identity is missing")
    if phase == "audio":
        roots = sorted({audio_root(r["path"]) for r in rows})
        domain, label, module_policy = "armport-audio-dataset-v1", "audio", "modules=Native,N_ative_only"
    elif phase == "shared_textures":
        roots = ["main/Textures", "patch/Textures"]
        domain, label, module_policy = "armport-shared-texture-dataset-v1", "texture", "modules_visited=0"
    else:
        raise ValueError("Unsupported dataset phase")
    quoted_roots = " ".join(shlex.quote(r) for r in roots)
    count = len(rows)
    size = sum(int(r["bytes"]) for r in rows)
    stage = shlex.quote(device_stage)
    return f'''set -eu
stage={stage}
media=/data/media/0/mnb
expected={identity}
test ! -e "$stage/published.txt"
test "$(stat -c %d "$stage")" = "$(stat -c %d "$media")"
dataset_paths() {{
 for root in {quoted_roots}; do
  if test -d "$1/$root"; then find "$1/$root" -type f; fi
 done
}}
hash_dataset() {{
 base=$1
 printf '{domain}\\000'
 dataset_paths "$base" | LC_ALL=C sort | while IFS= read -r file; do
  relative=${{file#"$base/"}}
  bytes=$(stat -c %s "$file")
  printf '%s\\000%s\\000' "$relative" "$bytes"
  cat "$file"
 done
}}
test "$(dataset_paths "$stage" | wc -l)" -eq {count}
actual=$(hash_dataset "$stage" | sha256sum | cut -d ' ' -f 1)
printf '%s\\n' "$actual" > "$stage/target-dataset-identity.txt"
test "$actual" = "$expected"
echo {label}_dataset=VERIFIED files={count} bytes={size}
for root in {quoted_roots}; do
 test ! -e "$media/${{root%/*}}/.${{root##*/}}-before-${{stage##*/}}"
done
# Root on the emulator can rename within the backing filesystem of /sdcard.
# Fail if that contract is unavailable; never fall back to another 2 GiB copy.
for root in {quoted_roots}; do
 if test -d "$stage/$root"; then
  chown -R 1023:1023 "$stage/$root"
  find "$stage/$root" -type d -exec chmod 2775 {{}} +
  find "$stage/$root" -type f -exec chmod 0664 {{}} +
 fi
done
for root in {quoted_roots}; do
 if test -d "$stage/$root"; then
  destination=$media/$root
  backup=$media/${{root%/*}}/.${{root##*/}}-before-${{stage##*/}}
  mkdir -p "${{destination%/*}}"
  if test -e "$destination"; then mv "$destination" "$backup"; fi
  if ! mv "$stage/$root" "$destination"; then
   if test -e "$backup"; then mv "$backup" "$destination"; fi
   exit 1
  fi
  restorecon -RF "$destination"
 fi
done
test "$(dataset_paths "$media" | wc -l)" -eq {count}
test "$(hash_dataset "$media" | sha256sum | cut -d ' ' -f 1)" = "$expected"
printf '{label}_dataset=PUBLISHED files={count} bytes={size} {module_policy} originals=PRESERVED\\n' > "$stage/published.txt"
cat "$stage/published.txt"
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--phase", choices=("shared_textures", "audio"), default="shared_textures")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=2121)
    p.add_argument("--device-stage", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--publication-script", type=Path)
    p.add_argument("--source-identity", type=Path)
    args = p.parse_args()
    rows = read_manifest(args.manifest, args.phase)
    if bool(args.publication_script) != bool(args.source_identity):
        p.error("publication requires both --publication-script and --source-identity")
    if args.publication_script:
        script = generate_publication(rows, args.device_stage, args.source_identity.read_text().strip(), args.phase)
        with args.publication_script.open("x") as stream: stream.write(script)
        print(f"{args.phase}_publication=READY files={len(rows)} originals=PRESERVED")
        return
    args.output.mkdir(parents=True, exist_ok=False)
    batches = list(generate_batches(rows, args.host, args.port, args.device_stage))
    for name, script in batches:
        (args.output / name).write_text(script)
    print(f"{args.phase}_plan=READY files={len(rows)} bytes={sum(int(r['bytes']) for r in rows)} batches={len(batches)}")


if __name__ == "__main__":
    main()
