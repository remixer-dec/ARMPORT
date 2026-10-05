# SR-E1 ARM32 reference trace shim

`tools/sr_reference_trace.py generate` turns the accepted SR-D1 ledger into
335 hidden ARM32 assembly veneers and their metadata.  The veneers preserve the
complete soft-float AAPCS argument/return state, including variadic calls.  The
runtime patches all 399 expected MBExp/fmod `JUMP_SLOT` and `GLOB_DAT`
symbol/image memberships and aborts before entering the game if any is absent.

The original `libMBExpMobile.so` remains byte-for-byte at its original filename
and with its original ELF identity. NativeActivity loads the distinctly named
`libsr_e1_trace.so` host, which opens the original image, patches it and the
already-loaded `libfmodex.so`, then forwards
`ANativeActivity_onCreate`.  RELRO pages are writable only around each pointer
store and are restored to their original protection.

Instrumentation is opt-in per launch. A normal launcher-icon start forwards
directly to the original image without opening a trace or patching relocations;
only the worker's valid per-session token enables capture. This supplies an
exact-package baseline and prevents accidental background trace growth.

`package-reference-android.sh` uses the provisioned Android `aapt2` resource
compiler/linker, zipalign, and apksigner.  The canonical source manifest keeps
the legacy manifest's semantics and public resource IDs; the package path does
not copy or rewrite binary XML with a general ZIP library.  Packaging audits
the original classes and both original native images separately.

### Game-data preservation

The reference packages a separate same-UID `DataBackupActivity` in `classes2.dex`;
the original dex and native game images remain unchanged. Its entry point is
signature protected, and loopback requests also require an ephemeral worker
token. It never loads the game. Before reading, it closes this package's other
tasks/processes and verifies their absence; it never terminates the worker.

Roots are app-private/device-private data, this package's external data and OBB
directories, plus shared directories selected by activity metadata
`com.armport.backup.SHARED_ROOTS`. The reusable archive/cursor code contains no
game names or device paths; this product's metadata selects `mnb`. OS-managed
cache/code-cache/native-library directories are explicit exclusions. Missing
optional roots are recorded as absent, not silently treated as copied.

ZIP bytes stream through a bounded pipe and authenticated worker chunks directly
to the host: no manual transfer or second large copy on the phone. Symlinks,
unreadable/nonregular sources and changed inventories reject. Lost replies
retry the same cursor; only the last bounded chunk is retained. The host requires
exact final length, one whole-archive SHA-256 match, independent ZIP CRC validation
and matching manifest counts before publishing a saved copy. Rejected prefixes
are retained and never reported as backups.

After manual installation of both canonical remote updates and reopening the
ARM32 worker:

```sh
PYTHONPATH=src python3 tools/sr_game_data_backup.py \
  --package com.taleworlds.mbwarband \
  --output armport-workspace/runs/NEW/game-data
```

Do not clear/uninstall until `SAVED_VERIFIED` and root coverage have been reviewed.
This saves **currently present** bytes; it cannot recreate private data already
removed by an earlier uninstall. It is not capture/replay admission or SR-E2
closure evidence.

SR packaging matches the paired signed game's version code/name and signer;
it never raises the game's version or imposes the legacy input's version floor.
`ARMPORT_REFERENCE_VERSION_CODE` / `ARMPORT_REFERENCE_VERSION_NAME` can explicitly
bind the user's declared release when an existing APK build is stale. The game
project and its build workflow are independent and must not be edited for SR.
There is no separate replacement-game APK handoff. An already-installed older
SR with a higher version code remains an Android downgrade restriction; matching
metadata cannot itself bypass that restriction or recover previously cleared data.

Records are binary and plan-bound.  They contain thread ordinal, per-thread
sequence, raw typed argument words, semantically bounded buffer SHA-256 and
length values, raw result, and errno.  `eglSwapBuffers` also carries a monotonic
timestamp.  The gate parses strictly, checks both M1-M4 capture sets, derives
the nondeterminism set, and reports M4 reference FPS.  EGL and Android input
imports are recorded completely. Proprietary GLES driver entries are checked
against the ledger and executable target ranges but left as direct passthroughs
after two distinct Adreno entry points proved unsafe to interpose. Other imports
with non-local control flow (`setjmp`/`longjmp`, exit, abort, and assertion
failure) are validated passthroughs as well because an ordinary call/return
wrapper cannot preserve their control contract. Other imports keep eight
deterministic samples so startup traffic cannot dominate the trace. The on-phone
controller inserts a phase marker before every replayed gesture and resets
those sample windows, preserving the next eight calls after each menu or scene
transition without restoring unbounded logging. The shim also
enforces a 512 MiB ceiling; an unexpected overflow emits a `capture.error`
record and stops appending, so it cannot consume the device's storage.  Such a
trace is intentionally rejected by the gate.

The checked-in scenario file is deliberately simple.  Coordinates describe
the fixed test device and must be updated from an observed scripted route if
the installed save/menu state differs; changing actions does not change the
trace schema or shim. Validate a proposed route without touching the device:

```sh
PYTHONPATH=src python3 tools/sr_reference_trace.py validate \
  armport-workspace/configs/sr-e1-scenarios-v1.json
```

Capture accepts `--serial` when the ADB host has more than one device. The
capture runner validates the complete route before force-stopping the game and
rejects an empty or non-SR-E1 trace immediately after pulling it.
