# SR-E2 replay adapters

Current production components use one contract-driven native binding in
`sr_e2_api.c`, explicit immutable ABI/resource/buffer data, and small real effect
functions in `sr_e2_api_effects.c`. Real regular-file fread and the shared native
two-resource integer-output query (including EGL config/surface queries) pass
component checks. No separate FILE/EGL facade is required. Controller-owned
resource state/lifetimes and the remaining whole-M1 semantics are still needed.

The same binding now supports qualified live operations. Set `verify_live`,
provide mandatory `admit_effect`/`verify_effect`, and leave `apply` NULL. Prepare
checks reference payloads, input extents and typed resources before the existing
thunk runs outside the cursor lock. Complete checks actual result/errno, output
bytes and state. Real nested callbacks and a concurrent semaphore wait/post
pass local and arm64 controls; no callback-specific facade is added.

`sr_rt_trace_recorder_bind` qualifies the whole table before creating files,
configures the recorder/context/cursor, and binds before guest entry. The
application still supplies all contracts, initial resources, thread maps and
the actual Android M1 bootstrap. This helper does not supply missing semantics.
`sr_rt_trace_resource_map_*` stores explicit typed reference/guest correspondence
and checks the supplied CURRENT object lookup on every use. It does not own
host objects or replace the runtime registry. Declared u32 resource fields in
post buffers compare through that lookup while all other bytes remain exact;
actual guest tokens are never overwritten.

One actual f64 effect supports unary, binary and f64-plus-int shapes with guest
softfp alignment, exact result bits and errno. Seven M1 math functions pass
70 host/Android vectors. These checks do not prove ARM32/arm64 libm equivalence.
Fresh v3 policy adds complete formatted output extents (including the NUL and
zero-count snprintf), a pthread_create output token, and bounded EGL key/value
lists including EGL_NONE. A sentinel in a value slot is not an end.
Uninitialized thread-token storage is not compared as an input. Failure paths,
typed lifetimes, dynamic varargs/pointees and opaque structures still need
semantic contracts; these extents alone never admit those APIs.

Evidence: `sr-e2-live-api-20261004-v1` has 188 focused tests, all 12 predeclared
arm64 controls, independently decoded actual E1/payloads, and fresh product
link/ELF audit success. The v6 reference APK is built at the canonical remote
handoff, but manual installation and fresh capture are pending. Items 2/3 and
SR-E2 remain incomplete. No whole-M1 admission or execution was attempted.

Reference control now uses asynchronous START/STOP and predeclared session IDs.
The controller waits for operation completion instead of putting the entire
launch/retention operation inside one short HTTP request. After FREEZE, the
worker streams both artifacts into exclusive private files, syncs them, then
uses authenticated EXIT to end only the game process. Subsequent retrieval uses
the retained files. A successful observation also requires game_process_ended.
The asynchronous lifecycle passed device qualification in
`sr-e2-arm32-capture-20261004-v5`: both streams were retained and retrieved after
the GAME exited, while the worker stayed alive. Failed/rejected prefixes
remain evidence, not reusable successes. Existing trace/payload identities,
capture budgets and the entire original 40-import policy are unchanged.

Native support now includes a separate adapter ABI in `sr_e2_trace.h`, checked
batch commits, explicit admission and per-thread terminal rejection. The legacy
scalar ABI/frame are unchanged. `sr_e2_memory_effects` and controller
`sr_replay_effects.py` provide independently checked copy/move/set semantics;
controller writes require an explicit actual sink. `sr_e2_cursor` now supplies
shared native per-thread reference cursors and explicit thread maps.
`sr_e2_recorder` now connects those hooks to real E1 records and post-call
payload bytes. Explicit shared native byte/file bindings are available;
whole-M1 object/structure/callback/GL contracts and loader-owned bindings are
still required. Component success is not full production replay admission.

`sr_replay_effects.py` now includes independently checked bounded `strncpy`,
first-match `memchr` and actual regular-file write providers. The first two
use shared declared byte/alias relations, never target names or PCs. The file
provider requires explicit controller-owned guest-to-host descriptor bindings;
it checks actual OS errors rather than suppressing failures. Native string and
file-write implementations pass local and NDK r23/API-24 arm64 controls. Blocking
pipes/devices are rejected, and the controller must preserve descriptor lifetime
and isolation. A mismatching external write cannot be rolled back. None of
these component checks supplies the production M1 object/FILE/GL bindings.

`tools/sr_trace_replay.py integrate-product` creates a fresh diagnostic C5 link
kit without changing accepted objects or identities. NDK builds and nine arm64
adapter controls pass. `tools/sr_reference_trace.py replay-capture-kit` declares
complete-call capture, and `payloads` validates finalized native post-call bytes
against unchanged E1 digests. Retrieval uses reference-control `pull --payloads`.
The typed signed-result/overflow repair is preserved in the fresh v3 capture
kit. V3 also declares fixed two-byte Android language/country outputs and
bounded `strncpy` input/full-count output rather than guessing NUL termination.
The observer reads its own process through checked `process_vm_readv` copies:
unreadable/partial/unterminated buffers reject capture without direct pointer
dereferences or replacement signal handlers. Old accepted plans/bytes are not
rewritten. These repairs do not supply the remaining object/API providers.

The installed ARM32 worker advertises accessibility and post-payload collection.
After both repaired APKs were installed, fresh M1 startup passed. Capture then
failed at the aggregate 32 MiB payload budget during `fread` at 9.366 seconds;
the separately scheduled stop missed the declared five-second observation.
That rejected trace and checkpoint are preserved in
`sr-e2-arm32-capture-20261004-v2`. Use reference-control `diagnose`
with a `.rejected.trace` output to inspect failed stopped sessions without
weakening normal retrieval gates. The repaired controller's fresh five-second
run at `sr-e2-arm32-capture-20261004-v3` finalized with zero errors and exact
post-buffer coverage/integrity: 1,096 buffers, 193,719 bytes. It retained the
40-import complete policy; 29 were observed, so this short diagnostic does NOT
prove full M1 scenario coverage or replay admission. No budget was increased.

For bounded diagnostics, predeclare the scenario, window and whole capture
profile in a fresh run, then use:

```sh
PYTHONPATH=src python3 tools/sr_reference_control.py observe \
  --scenario M1 --seconds 5 --max-stop-lateness 0.1 --report RUN/observation.json
```

The report is exclusively reserved before launch. One process uses a monotonic
deadline and attempts STOP in `finally`, including Python interruptions. START
gate failure freezes an identified session; ambiguous/missing session identity
is never replaced with a guessed ID. Host dispatch lateness is reported and
exceeding the configured tolerance rejects the window. Network/device freeze
latency is separately reported: this is not a device-side hard real-time timer
and cannot guarantee cleanup on forced process termination or network loss.
Only a successful report may proceed to normal stopped/error-free retrieval
and strict payload materialization. Any larger budget must be consistent across
all layers; neither prefixes nor successful subsets are admissible.
Build worker updates with
`bash android-remote-worker/deploy-build.sh --debug` and install only the canonical remote handoff:
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`.
Do not create a separate per-run worker APK location.
The rebuilt v3 reference handoff is alongside it as `sr-e2-reference.apk`.
The newly rebuilt worker adds read-only installed activity/native-library and
storage-permission diagnostics, plus startup-stage/failure-reason labels.
It neither grants permissions nor reads game data. Both updates were manually
installed and startup passed on this attempt; sustained game operation and the
precise cause of the earlier crash remain unproven.

## Native cursor and entry wiring

`sr_rt_trace_cursor_open` validates the complete supplied import table and
sorted reference rows before binding. Semantic admission is required for every
table entry, not a successful subset. Thread mapping is an explicit bijection.
`sr_rt_trace_cursor_bind` publishes the backend before guest execution. The
fresh diagnostic integration guards guest initializers, reverse calls and
unbound instrumented imports; normal accepted kits are unchanged.

The cursor owns nested completion order, E1 sequence numbers (including
lifecycle/mark events), global per-import sample limits and mark resets.
Non-scalar enter/prepare/complete hooks capture/validate semantic state and
perform recording. The recorder must finalize both streams only on successful
finish. All reference rows must be consumed, all calls completed, and callback
reentry/provider failure rejects the session. No marker or missing call is
manufactured to align a divergent run. The explicit thread-map resource bound
is not a product-specific thread count.

Thirteen independent cursor controls pass locally and with NDK r23/API-24 on
arm64, including real copy effect validation and destination-address remapping.
Those original cursor controls use test hooks. The separate recorder bridge
and Android backend controls below exercise actual E1/payload writers and
explicit byte/file bindings. Complete API contracts and loader/session
orchestration remain required for M1.

## Recorder bridge and native bindings

`sr_e2_recorder.h` exposes an explicit session setup sequence:

1. Prepare immutable reference rows and recording metadata for the ENTIRE
   statically selected cohort. Supply a semantic `sr_e2_api_binding` for every
   selected import, plus a typed result/extent capture contract.
2. Open exclusive E1 and payload files with `sr_rt_trace_recorder_open`.
   Configure an exclusive context stream with `sr_rt_trace_recorder_context`
   before creating the cursor when production context evidence is required.
3. Create the recorder cursor with the complete import table, reference rows
   and explicit thread bijection. Bind with `sr_rt_trace_cursor_bind` BEFORE
   initializers, reverse calls or any other guest execution.
4. Insert real lifecycle/phase events, quiesce guest threads, and call
   `sr_rt_trace_cursor_finish`. The controller must also confirm successful
   process/session completion before accepting artifacts.

Contracts, reference tables, provider objects and backend storage are immutable
and process-lived. Failed prefixes remain on disk with a capture-error record
where possible; successful payload/context final markers are not published.
Pre-call snapshots are retained by thread/sequence for nested live calls.
Post-call bytes are copied once and used for both the existing E1 digest and
payload. This does not promise atomic snapshots of concurrently mutated guest
memory; the controller owns isolation.

`sr_e2_api_bytes` supplies explicit operation-based COPY, MOVE, SET, STRNCPY,
MEMCHR and WRITE bindings, not symbol-name or product-name switches. They check
the declared ABI, buffer layout, independent semantic effect and actual
results/errno. Pointer correspondence is injective and controller-owned;
MEMCHR verifies the first matching byte, and WRITE resolves a guest descriptor
to an explicitly bound real regular-file descriptor. Never use reference
addresses or guest integers directly as host resources. These bindings are
not heap/FILE, EGL/GL, pthread, variadic, callback or input providers.

`verify_live` is a whole-table static policy installed before binding. A
qualified callback/blocking API can execute the original helper outside the
cursor lock; prepare/complete must still verify inputs, actual results and
effects. No policy bit is inferred from names, observed calls or passing units.
It never narrows the required admission cohort or suppresses an effect.

Fresh final-source checks in `sr-e2-production-20261004-v2` pass 169/169 focused
tests, all 11 Android recorder controls and 102 independent byte/file vectors.
`build-backend-android.sh` and `run-backend-check.sh` enforce exclusive output
and stop on the first unexpected outcome; `tools/sr_e2_backend_check.py`
independently decodes the retrieved bounded archive. Missing context, malformed
metadata, failed prefixes and first-divergence controls must be rejected as
predeclared. These are host API fixtures, not guest exact-PC promotion.
The fresh diagnostic product also builds with NDK r23/API-24 and passes its
local ELF audit: two original-name DSOs, 8,278 translated exports, 63 runtime
exports, zero violations. Accepted C5 v15 artifacts remain unchanged.

Native reference preparation is now available without changing E1 bytes:

```sh
PYTHONPATH=src python3 tools/sr_trace_replay.py prepare-reference \
  --plan PLAN --reference TRACE --payloads PAYLOADS \
  --symbol API_A --symbol API_B --output-dir NEW/native-reference
```

Supply EVERY predeclared replay import, not the successful or observed subset.
`sr_replay_reference.py` checks whole-artifact bindings and exact output-byte
coverage, then generates immutable sorted cursor rows, argument masks, events
and typed buffer descriptors for `sr_e2_reference.h`. No missing bytes, output
objects or thread mappings are invented. Unobserved imports remain selected
and are reported. Generated tables require real hooks, complete scenario
coverage and whole-table admission before binding; PREPARED_NOT_ADMITTED is
not replay readiness. Fresh v3 evidence prepares/compiles 3,476 rows and 1,096
post buffers with the entire 40-import cohort, 11 unobserved. It also generates
explicit recording metadata and typed result classes for the bridge. The
fresh final-source table compiles locally and with NDK r23/API-24; this does
not fill missing capture extents or supply semantic providers. Existing scalar
table preparation keeps its stricter legacy contract.

Production comparison can use `armport sr trace-compare --require-context` to
reject absent guest PC/backtrace evidence on any candidate call. Native hooks
now resolve the actual call instruction and bounded saved host frames through
the existing canonical `sr_rt_host_to_guest` map. A guest return is never
substituted for an exact call PC. Checked self-process reads avoid untrusted
frame-pointer dereferences. Unknown locations stay unknown; invalid/deep chains
are marked truncated. This is a mapped host frame chain, not a claimed complete
guest-register/EHABI unwind or proven game stack.

Materialize the finalized context stream independently:

```sh
PYTHONPATH=src python3 tools/sr_trace_replay.py context \
  --raw RUN/M1.context.bin --plan PLAN --trace RUN/M1.trace \
  --output NEW/M1.context.json
```

The complete E1 artifact binds the context stream using the existing digest;
there are no nested per-record identities. Exact call coverage, finalization,
coordinates, mapped PCs, depth and padding are checked before output. Unknown
PCs fail production materialization. `sr_rt_trace_cursor_write_divergence`
exclusively reports the first latched call mismatch with both records, mapped
PC and backtrace; unavailable context is `CONTEXT_INCOMPLETE`. Later errors
cannot overwrite the first call mismatch. Guest runtime faults that bypass
cursor completion and full guest unwinding still require integration evidence.

The required whole-M1 gate remains BLOCKED: 40/40 lack supplied production
bindings (six object, 22 output/buffer, 12 side-effect contracts). The latest
ARM32 v3 artifact is a finalized short diagnostic, not a complete M1 route.
No game execution or later campaign follows that failed admission. Complete
the remaining contracts/extents and full capture before requesting game data
at the user-required step-5 pause. Existing comparison defaults, accepted kits
and cache identities are unchanged.

The reusable controller/offline implementation lives in two focused modules:

- `src/armport/sr_replay_adapters.py`: contracts, bounded guest-memory writes,
  typed handle lifetimes, and explicit semantic effect providers.
- `src/armport/sr_replay_payloads.py`: exclusive, bounded, reference-bound byte
  sidecars. The original E1 trace format stays unchanged.

`ReplaySession` owns ordering, thread mapping, nested live calls, divergence,
and terminal failure. Adapters do not duplicate its cursor or comparator.
Validated reference records and buffer rules are indexed once per adapter
session rather than rescanned for each call. Test fixtures are shared in
`tests/fixtures/sr_replay_fixture.py`; regressions have their own component
suite, `tests/test_sr_replay_adapters.py`.

## Families, not per-library implementations

| Family | Shared behavior | Supplied semantic contract |
| --- | --- | --- |
| `observe` | Replay scalar/softfp result words and guest errno | Exact ABI and a declaration that the API is observational |
| `outputs` | Restore complete bounded guest bytes | Exact ABI and pre/post buffer extents declared by the trace plan |
| `handle` | Bind/create/look up/release typed logical identities | Ownership, return behavior, release argument and success result |
| `effect` | Invoke a semantic implementation before returning reference values | Exact ABI, explicit provider key and implementation revision |

An import selects one family. Common byte handling and typed handle-argument
validation also apply to effect calls. Contracts are immutable data, supplied
by the API implementation. No product names, PCs, import counts, guessed
layouts, default side-effect suppression, or dynamic plugin loading are used.
An ABI prototype alone does not establish whether replay is safe.

## Wiring a controller

For an observational API whose plan declares an output pointer and a byte
count, setup is small:

```python
from armport.sr_replay import ReplaySession
from armport.sr_replay_adapters import GuestMemory, ReplayAdapters, ReplayContract

contracts = {
    "read_observation": ReplayContract(
        parameters=("gptr(out,bytes)", "int32"),
        return_class="int32",
        family="outputs",
    ),
}
adapters = ReplayAdapters(
    plan_path, reference_trace, contracts,
    payloads=payload_sidecar,
    memory=GuestMemory(guest_window, base=guest_window_base),
)
session = ReplaySession(plan_path, reference_trace, selected_imports, adapters=adapters)
```

`guest_window` is a bytearray representing the writable guest range, not host
ABI structures. The plan must declare the complete output extent using a
supported rule: argument count, product of counts, bounded return length, or
return count times element size, or a fixed declared byte extent. Replay verifies the recorded extent and
existing buffer digest. Bounds and overlapping-output consistency are checked
before writes. Zero extents do not dereference null pointers. Input bytes are
checked against capture evidence when memory is supplied.
Bounded narrow input strings use `cstring_arg`: a short capture requires the
actual NUL immediately afterward, while a full-count capture never reads past
the count. Unknown numeric rules/types and extents exceeding the capture bound
fail closed. `return_buffer_argument` is an explicit effect-family relation for
NULL or a pointer strictly inside a captured input buffer; providers still
verify the API's exact result, such as the FIRST byte match for memchr.

`write_payloads(path, plan, trace, bytes_by_coordinate)` creates a sidecar from
actual captured bytes. Finalize capture and require its successful controller
process status first: parsing an on-disk prefix does not prove completeness.
Coordinates are `(reference_thread, sequence, argument,
phase)`. The writer rejects bytes that differ from E1's existing digest or
length; missing bytes are not inferred. The loader binds the sidecar to the
complete trace/plan, rejects duplicate coordinates/fields and oversized data,
and produces an immutable byte index. Explicit thread mapping does not change
reference-side payload coordinates. There are no new per-record hashes.

External handles must be explicitly bound with `HandleTable.bind`. A logical
handle allocator is supplied by the controller for `handle_result="create"`;
`"lookup"` never invents a host object. Release uses an explicit argument and
optional successful result value. Bindings are typed and injective, use after
release fails, and a fresh lifetime may reuse an old reference address. A
created virtual handle cannot be admitted if the plan contains an unselected
live host consumer. This family does not allocate guest heap objects or rebuild
EGL/JNI/native host resources.

Effect providers are passed as `ReplayEffect(revision, apply)` in the
`effects` mapping. They receive an immutable `EffectCall` containing the actual
call identity/arguments, verified input bytes, validated output writes, and
reference result/errno words. They must implement or validate the specific
side effect and return `None`, or raise. They cannot reenter guest replay.
Missing implementations and provider failures are terminal, never silently
ignored. Arbitrary external effects cannot be rolled back by this layer;
controllers must treat a failed replay as failed, preserving its evidence.
Each provider needs independent semantic tests. A revision label is not proof
that its implementation correctly models an API.

Contracts and provider revision declarations are included in the existing
replay-plan identity. The default scalar path and old replay identities stay
unchanged when adapters are absent. One adapter instance belongs to one
session; execute controller calls serially and do not mutate its guest window
concurrently with a replay operation.

## Explicit remaining limits

Controller families, the native adapter ABI and shared cursor are tested, but
the complete production non-scalar backend is **not yet qualified**. No legacy
scalar safety flag was widened. Production native E1/payload recording,
callback/context wiring, real provider contracts, replay-complete reference
capture, and M1 execution still need implementation and their own gates.

Sampled/passthrough reference imports remain blocked. Callback/variadic APIs,
pointer-bearing structures, guest heap allocation/reallocation, unimplemented
effects, and unknown extents remain blocked. E1 omits string terminators from
buffer digests: those old post-string captures cannot restore complete strings
and are rejected, rather than adding guessed bytes. New capture policies must
be defined and recorded as new artifacts; accepted plans/traces are not rewritten.

The 40-import M1 cohort has not been given speculative contracts or a passing
subset. Do not infer M1 readiness from these component tests.
