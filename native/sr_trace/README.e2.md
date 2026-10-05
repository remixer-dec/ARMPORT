# SR-E2 trace/replay checkpoints

The local diagnostics need neither an emulator nor ADB; the Android diagnostics
use the arm64 emulator. Neither closes SR-E2: game M1 replay remains required.

Shared controller/offline adapter families now support explicit observations,
complete output payloads, typed logical handle lifetimes, and supplied semantic
effects. See [README.e2.adapters.md](README.e2.adapters.md) for the implementation
boundary, wiring, tests, and fail-closed limits. A separate checked native
adapter ABI, memory providers and fresh diagnostic product link integration
are now implemented. The shared native cursor now supports explicit thread maps,
sampling/phase parity and whole-table admission. Fresh diagnostic kits enforce
binding before guest execution. Immutable non-scalar reference preparation and
bounded string/regular-file write components are now implemented and checked;
they do not supply production admission. The reusable production recorder
bridge now writes E1, post payloads and trace-bound native context. Shared
operation-based native byte/file API bindings and first-call divergence reports
are integrated in fresh diagnostic products. Shared live verification now
handles nested/blocking operations, current resource correspondence and typed
output fields. One softfp math effect covers seven M1 functions. Final-source
checks pass 188 focused tests and 12 predeclared Android API controls, with
fresh product link/ELF audit success. Complete M1 API/resource bindings,
remaining capture extents and real game PC/backtrace evidence remain incomplete;
whole-M1 admission still stops BLOCKED at 40/40. Typed signed-return/overflow
length repairs and asynchronous game-only exit passed device qualification.
The v6 reference APK includes fresh output/list extents and awaits manual
installation at the canonical remote handoff. No game data was accessed or
cleared; the user-required step-5 pause remains.

## Concrete scalar backend and Android diagnostic kit

`sr_e2_scalar_backend.c` now supplies an E1-wire binary recorder and native
reference replay cursor behind the existing callback ABI. It supports the
**complete all-calls scalar contract**, including ABI padding, stack/wide
arguments, wide/void results, guest errno, nested calls, and explicit thread
ordinals. It verifies every live result and call order; only statically admitted
observers may skip the live helper. Native reference tables are prepared from
the validated complete trace and plan, with one contract identity, not hashes
per call. The compiler checks that the prepared table still matches those inputs.

Output is exclusive-create. Resource limits, metadata mismatches, ordinal reuse,
sequence/depth errors, and missing/extra calls fail closed. Finish requires
quiescent threads and zero pending calls; failed sessions append `capture.error`
when possible and cannot resume. The controller's successful final process
status is also required: an abruptly killed process must never be accepted
merely because its on-disk prefix parses. Session callbacks are process-lived.

The native-table preparer rejects the **whole** plan if any import needs pointer,
buffer, output, object, sampling, or structural-event adapters. It does not
turn the existing M1 cohort into a passing scalar subset. This is a bounded
implementation, not yet the complete game recorder/replayer or product wiring.

```sh
PYTHONPATH=src python3 tools/sr_e2_native_gate.py prepare --output-dir NEW/kit
PYTHONPATH=src python3 tools/sr_e2_native_gate.py compile --kit NEW/kit
PYTHONPATH=src python3 tools/sr_e2_native_gate.py local-run --kit NEW/kit --capture NEW/linux
PYTHONPATH=src python3 tools/sr_e2_native_gate.py status --capture NEW/linux
```

For Android, compile a fresh copied kit using the provisioned NDK r23
`aarch64-linux-android24-clang` as `--compiler` and `--linker lld`, or use
`native/sr_trace/tests/build-e2-android.sh KIT NDK`. The script requires the
provisioned `ld.lld` and explicitly selects it; the remote has no system `ld`.
Shell-only ADB MCP can transport
the resulting two executables and retrieve the small traces via base64;
`ingest --output NEW/file --base64 PAYLOAD` preserves binary bytes exclusively.
Run the six predeclared cases from `armport.sr_e2_native.CASES`, preserve each
process exit/stdout/stderr in `NAME-status.json`, then invoke `analyze --kit KIT
--capture NEW/android`. Stop on the first unexpected outcome, before later
cases or comparison. The kit needs no APK, external storage, or game data.

`device-runner --output NEW/run-device.sh` emits a shell-only runner directly
from the same predeclared case list. It refuses an existing capture directory,
saves per-case trace/stdout/stderr/exit code, and stops on the first unexpected
exit. Retrieve a `tar -czf - capture` archive through MCP, then use
`ingest-device --capture NEW/android --archive-base64 PAYLOAD` and `analyze`.
Ingestion rejects archive traversal, duplicate members, links, malformed exits,
oversize payloads, incomplete process artifacts, and existing captures. Failed
transport/process bytes are retained separately from successful gate reports.

The synthetic fixture provides controlled observational values, not a real
game getpid implementation. Its native thunk preserves registers/SIMD; the
generated AArch64 arithmetic comes from an actual integer template and a single
semantic ADD-to-SUB mutation. Independent reference addition is checked across
six vectors. Expected negative controls cover injected argument faults, live
result faults, and missing calls. This is not an exact-PC promotion campaign.

Historical run `armport-workspace/runs/sr-e2-native-20261003-v1/` stopped at the
`live-fault` harness control: the assembly thunk correctly BRKd (SIGTRAP), while
the harness expected an error return. Record/replay processes completed; the
injected replay control was rejected. The remaining case and comparisons did
not run. The fixture was corrected to run the result-fault control through the
C entry after the successful assembly check, allowing error finalization.
Fresh rerun `armport-workspace/runs/sr-e2-native-20261003-v2/` now passes the
complete local gate: 14/14 recording and replay records, two threads, six
vectors, four expected negative controls, one injected instruction detected.
The corrected result-fault control exits 2 and finalizes a rejected trace;
missing-call rejection also passes. The remote Android link then stopped
because the compiler selected unavailable system `ld`. Source plumbing is
corrected to require/select NDK `lld`. These historical failures remain intact.

Fresh `armport-workspace/runs/sr-e2-native-20261003-v3/` passes the local gate,
the remote NDK r23/API-24 build, and the complete arm64/API-32 Android gate.
All six cases produce their predeclared exits; retrieved recording/replay
traces each match 14/14 records, with four negative controls and one injected
instruction detected. Raw binary/capture archives and per-process artifacts
are retained. The checkpoint passes 93 focused tests. Device files remain at
`/data/local/tmp/armport-sr-e2-20261003-v3`; no game/APK/assets were changed.

The next required gate stops at full M1 admission: 40/40 unsupported imports
(6 object-result, 22 output/buffer, 12 side-effect contracts), plus three
structural events kept separate from import returns. No M1 execution followed
the failed admission. See `checkpoint.json` and `m1-replay-plan.json` in v3.
This Android scalar diagnostic success does not close the card.

## Available now

`armport sr trace-compare` strictly reads the existing E1 binary schema and
reports the first divergence per thread, both records, and optional guest
PC/backtrace context. Capture failures, sequence gaps/duplicates, malformed
buffer coordinates, and incompatible plans fail closed. Capture timestamps
are diagnostic, not guest semantic values; clock results and output buffers
are still compared. Buffer contents compare by their existing digest contract,
but reports omit digests. Pointer matching is injective across arguments and
returns, preserving alias relationships rather than dropping pointer fields.
No nondeterminism whitelist masks differences.

```sh
PYTHONPATH=src python3 -m armport sr trace-compare \
  --plan REF/trace-plan.json --reference REF/M1.trace \
  --candidate SR/M1.trace --report NEW/m1-compare.json
```

The default thread mapping is identical ordinals. Different ordinals require
an explicit complete bijection, e.g. `--thread-map 1:7 --thread-map 2:3`.
There is no heuristic nearest-match resynchronization. Cross-thread execution
order is ignored; per-thread call order is not. “First” across different
threads is ordered by reference ordinal/sequence, not claimed wall-clock order.

`--context FILE` optionally supplies `armport_sr_e2_context_v1` with one
`trace_sha256` binding and `records` containing `thread`, `sequence`,
`guest_pc`, and `guest_backtrace` (32-bit guest PCs). Unknown context remains
explicitly unknown. The synthetic gate demonstrates a bound sidecar. Native
hooks expose the real host call instruction address, caller frame pointer, and
guest interworking return target. The recorder now collects canonical mapped
call PCs and bounded saved host frames; its finalized context stream can be
materialized with `tools/sr_trace_replay.py context`. Unknown context rejects
strict production comparison. Full guest unwind/runtime-fault integration and
actual game evidence remain required. A guest return is not itself an exact
fault PC or an invented complete backtrace.

The offline replay cursor returns reference result words and errno only for
admitted observational APIs, while verifying all live calls and their order.
It supports per-thread nested call stacks, rejects missing/extra calls, and
cannot resume after a divergence. It does not fabricate output memory or
opaque handles. Observer signatures are checked; scalar signatures alone
do not establish safe replay (`close`, for example, has effects).

## Reproducible offline gate

```sh
PYTHONPATH=src python3 tools/sr_trace_replay.py synthetic-gate \
  --output-dir armport-workspace/runs/sr-e2-offline-NEW/synthetic
```

The gate executes an actual emitted AArch64 integer template through the
native executor, checks independent source addition over six vectors, mutates
one emitted `add` into `sub`, and requires a divergence at its diagnostic guest
PC. The baseline and bounded scalar replay must match all 12 trace records.
This is fault-detector evidence, **not** exact-PC promotion or M1 evidence.

## Opt-in thunk overlay and implementation seam

```sh
PYTHONPATH=src python3 tools/sr_trace_replay.py generate \
  --plan REF/trace-plan.json --thunk-kit ACCEPTED-D2 \
  --output-dir NEW/e2-thunks
PYTHONPATH=src python3 tools/sr_trace_replay.py compile \
  --overlay NEW/e2-thunks --output-dir NEW/compile
```

Generation checks the immutable plan/ledger binding and exact importer macro
census. It preserves the original kit and plan identities, leaves unsupported
stubs and E1 passthroughs untouched, and adds hidden per-importer C adapters
around the original direct/marshal/native helpers. There are no target library
names, product counts, guest-PC exceptions, or newly promoted guest semantics.

If trace and thunk ledger identities differ, provide both `--trace-ledger`
and `--thunk-ledger`. A general compatibility proof requires identical source
identities and ABI contracts, full entry equality for every traced symbol,
matching parameter/result/buffer metadata, and compatible importer slots.
Untraced classification changes do not migrate either identity. Traced semantic
changes, changed source images, or missing ledger artifacts fail closed. This
allows the existing E1 v2 reference and D2 v1 kits without a named-symbol bypass.

`sr_e2_trace.h` exposes an immutable, once-bound backend through the declared
runtime owner: `sr_rt_trace_bind` and `sr_rt_trace_invoke`. No backend means the
original live helper is called. The native hook preserves the 48-byte frame,
one/two-word guest results, host/guest errno, and checked stack arguments; the
assembly adapter preserves guest registers and q4–q7. Legacy scalar replay
skips only statically safe observers; the separate adapter ABI requires explicit
whole-table semantic admission and checked replacements. Native tests exercise record and
replay callbacks, argument capture, SIMD clobbers, errno, and unsafe near misses.

The overlay now integrates into a fresh diagnostic C5 product through
`integrate-product`, without changing accepted kits. Build scripts compile the
trace/cursor/recorder/providers once in the runtime owner and `sr_e2_calls.c`
in each importer. Fresh NDK r23/API-24 product build and ELF audit pass. The
loader/controller must still supply complete semantic/resource bindings and
install a backend before guest execution; fresh kits enforce that boundary.
The shared cursor/recorder implements sampling/marks, capture buffering,
typed extent rules and per-thread replay. It is not a complete M1 controller.
Failed helpers must never publish reusable successful trace records. See the
adapter README for the qualified component boundary and remaining contracts.

## Why existing M1 captures cannot yet fully replay

```sh
PYTHONPATH=src python3 tools/sr_trace_replay.py replay-plan \
  --plan REF/trace-plan.json --reference RUN1/M1.trace \
  --reference-gate REF/device-gate.json --scenario M1 \
  --output NEW/m1-replay-plan.json
```

The report admits the predeclared E1 nondeterminism set, not a subset selected
after successful execution. `BLOCKED` stops at admission. The existing E1
traces sample most imports, have no output payloads for `clock_gettime`,
`gettimeofday`, or `ALooper_pollAll`, and have no opaque object reconstruction
contract. A digest proves contents but cannot recreate them. Full output/object
adapters and replay-complete reference captures remain required; existing
accepted captures are retained unchanged. Lifecycle/mark events are structural
records, not import return values, and remain subject to trace comparison.

Next work: wire the shared controller families into native non-scalar
recording/replay, supply independently tested API contracts/effect providers,
and qualify production recording/context wiring. Then capture replay-complete
reference inputs and run the M1 zero-divergence gate on the device. SR-E3/E4 are
separate work; none are started by these commands.
