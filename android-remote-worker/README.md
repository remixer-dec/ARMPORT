# ARMport Android remote worker

This is an isolated, explicitly installed test app for TASK 7CD. It exposes the
existing 7C protocol on loopback and qualifies one frozen direct-rule source
case through a trusted ARM32 fixture. That qualified profile remains
little-endian ARM mode in an `armeabi-v7a` 32-bit process. FASTPATH adds a
separate, fail-closed SR oracle capability namespace without changing the
qualified scalar capability identity.

The control process owns the capability snapshot, artifact store, durable job
ledger, scheduler, authentication, and the six protocol operations:

```text
GET  /v1/capabilities
GET  /v1/readiness
GET  /v1/sr-environment
GET  /v1/sr-oracle/capabilities
GET  /v1/sr-oracle/readiness
POST /v1/sr-oracle/jobs
GET  /v1/sr-oracle/jobs/{id}
GET  /v1/sr-oracle/jobs/{id}/result
POST /v1/sr-oracle/jobs/{id}/cancel
POST /v1/artifacts
POST /v1/jobs
GET  /v1/jobs/{id}
GET  /v1/jobs/{id}/result
POST /v1/jobs/{id}/cancel
```

The SR oracle endpoints report the independent `a32_instance_batch_v1`
native-child probe. Once that probe is `READY`, the worker exposes the separate
`/v1/sr-oracle/jobs` route. Admission requires the frozen fmodex accepted-only
census binding (`fallback_pc_count=0`); fallback-lookup words remain held out
until a later execution qualification. The oracle child and JNI launcher are
packaged separately, and the existing scalar routes, capability snapshot,
ledger, and cache bindings are unchanged.

`GET /v1/readiness` is an authenticated diagnostic endpoint. It reports the
fail-closed native readiness code without exposing fixture hashes or changing
the capability snapshot schema; `READY` is required before execution can be
advertised.
For a failed fresh-capture probe, it also returns a bounded
`probe_reason_code` (for example, `BASELINE_TIMEOUT`); otherwise that field is
`null`. The launcher shows the same reason beside the readiness code. This
diagnostic does not change admission or turn a failed probe into `READY`.
The same authenticated response includes aggregate child lifecycle counts for
started, active, reaped, cancellation-reaped, timeout-reaped, crash-reaped,
controlled-failure-reaped, isolation-audited, and isolation-rejected execution
helpers. They expose no job identity or native address and are used to prove
terminal ordering and fresh-process isolation.

`GET /v1/sr-environment` is a separate authenticated FASTPATH diagnostic. It
execs a fresh ARM32 helper once, captures its initial FPSCR and CPU facts, and
attempts every 64 KiB region in the contract's device-reproducible range with
`MAP_FIXED_NOREPLACE`. The required map is segmented around the unused host-PIE
gap: `[0x00010000,0x01000000)` and `[0x10000000,0x2c000000)`. Older kernels
that ignore `MAP_FIXED_NOREPLACE` use a non-destructive hint in the fresh
single-thread child and require the exact requested address. The response is
compact aggregate evidence: checked and unmappable region counts plus at most
eight failed starts and errno values. This route does not change the worker
capability snapshot, admit a broader execution case, or publish semantic
execution evidence.

The server binds to `127.0.0.1:49321` and requires a bearer token. Forward a
private host port with `adb forward tcp:49321 tcp:49321` or an explicitly
configured private tunnel. It never discovers or opens a public listener.
For a tethered interface, provision one interface name in the app-private file
`files/network-interface` before starting the app. The worker accepts exactly
one RFC1918, link-local, or carrier-grade private IPv4 address from that
interface. Public addresses, IPv6 addresses, multiple candidate addresses, and
interfaces marked down, loopback, or virtual are rejected. The socket is
created as IPv4-only, so an enabled IPv6 stack does not create another listener.

The fixed native ABI now executes the exact trusted ARM span and captures its
architectural state in a fresh exec helper. Startup verifies the installed
fixture, runs native capture, then proves fresh-process recovery after a
controlled helper failure, abnormal termination, and timeout before execution
can be advertised. Every abnormal probe is followed by another complete
load/binding/capture probe. Failure leaves the control server available while
execution remains unsupported. The source image artifact remains protocol data
and is never loaded as a library. On Android 11 ARM32, the currently advertised
scalar return-only fixture profile passed the six-case independent source
qualification and strict completed-result recovery after a control-process
restart. The completed Task 7CD evidence is in
[`qualification/cd3-0922-01/`](qualification/cd3-0922-01/) and
[FIXTURE.md](FIXTURE.md). This qualification covers the exact frozen
`add r0, r0, #1; bx lr` fixture; memory before/after, fault, FP, and broader
ARM32 cases are not advertised.

The CD2 isolation gate also passed on the ARM32 device. The fresh
`cd2-0922-01` cohort ran forward and reverse A/B matrices covering A success,
controlled failure, cancellation, and crash. All 18 children were started and
reaped, all eight B results matched their fresh-process baselines, 12 native
isolation audits passed, no audit was rejected, and no partial result was
published. CD3 fresh qualification and recovery also passed.

The final CD3 source qualification used six fresh predeclared cases. All six
matched the independent ARM32 reference with zero disagreements; eight protocol
probes, artifact binding, duplicate submission, result immutability, and
terminal lifecycle checks passed. After a manual control-process restart, all
six completed results recovered unchanged and the reserved sentinel matched in
a newer generation. See
`qualification/cd3-0922-01/source-qualification.json` and
`qualification/cd3-0922-01/source-recovery.json`.

## Build on the provided ARM64 container

The checked-in configuration follows the provisioned toolchain in the remote
container described by `/workspace/android-mod-starter/BUILD_.md`:

| Tool | Value |
| --- | --- |
| JDK | 21 |
| Gradle wrapper | 8.10.2, already cached |
| compile/target SDK | 35 |
| build-tools | 35.0.2 |
| NDK | `/workspace/android-ndk-r23` |
| ARM32 API | 24 |

From this directory in the local workspace, deploy the source and build it in
the dedicated remote directory with one command:

```bash
bash ./deploy-build.sh --debug
```

The script copies only this worker's sources to
`/workspace/armport-android-remote-worker` over the configured SSH connection,
then builds there. It excludes generated build output and never touches other
remote projects. Set `ARMPORT_WORKER_HOST`, `ARMPORT_WORKER_PORT`, or
`ARMPORT_WORKER_SSH_KEY` if the connection changes. `--release` selects the
release build. The build uses the preinstalled NDK and Gradle offline; it does
not install dependencies. The remote APK is written under
`/workspace/armport-android-remote-worker/src/app/build/outputs/`.
Each build also runs dependency-free fixture admission vectors, verifies the
native export/PIE/stack contract, and checks that APK packaging preserved the
exact native bytes. The remote container is build-only CI; it does not provide
an Android device or emulator.

## Connect and qualify

Install the debug APK, launch it once, then forward the loopback port:

```bash
adb install -r src/app/build/outputs/apk/debug/app-debug.apk
adb forward tcp:49321 tcp:49321
adb shell run-as com.armport.remote.worker cat files/auth-token
```

The app also lists eligible interfaces in a spinner. Select one and tap
**Apply network interface**; the worker restarts its listener on that private
IPv4 address. The loopback choice keeps ADB forwarding as the default. For
headless provisioning, set the same app-private file before launching, for
example:

```bash
adb shell run-as com.armport.remote.worker sh -c \
  'printf "%s" wlan0 > files/network-interface'
```

The app screen continuously reports the selected interface/address, IPv6
listener state, request count, queue/running count, and terminal job counts.
The worker is also a sticky foreground service with a low-priority ongoing
notification, so dismissing the activity or turning the screen off does not
stop the listener. Android may still stop the process under device-wide force
stop or resource policies; a service restart marks recovered nonterminal jobs
failed instead of rerunning them.

On a separately configured ARM32 Android endpoint, pass that token through an
environment variable. First fetch only the immutable capability snapshot and
freeze the six deterministic fixture cases plus one reserved post-restart
sentinel. The freezer validates every case with the independent local ARM32
reference before writing any request; it does not submit endpoint jobs:

```bash
ARMPORT_TOKEN="$(adb shell run-as com.armport.remote.worker cat files/auth-token)" \
  PYTHONPATH=src python3 tools/armport_android_fixture_cases.py \
  --endpoint http://127.0.0.1:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --output-dir arm32-fixture-cases
```

Then qualify that exact endpoint-bound manifest:

```bash
ARMPORT_TOKEN="$(adb shell run-as com.armport.remote.worker cat files/auth-token)" \
  PYTHONPATH=src python3 tools/armport_execution_endpoint_check.py \
  --endpoint http://127.0.0.1:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --qualification-side source \
  --qualification-manifest arm32-fixture-cases/qualification-manifest.json \
  --output source-qualification.json
```

Run the CD0 negative-admission gate against the same manifest. It rebuilds 32
independent source/permission/stack/state/ABI near-misses, including the two
standalone target ABI-state mismatches that are intentionally unavailable
through the typed host boundary, and requires every request to fail before a
job acknowledgement:

```bash
ARMPORT_TOKEN="$(adb shell run-as com.armport.remote.worker cat files/auth-token)" \
  PYTHONPATH=src python3 tools/armport_android_cd0_admission_check.py \
  --endpoint http://127.0.0.1:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --qualification-manifest arm32-fixture-cases/qualification-manifest.json
```

The cohort varies all GPRs, NZCV, stack bytes, and arithmetic wraparound, and
uses distinct request identities for baseline-after-varied and reverse-order
isolation checks. The checker preflights the complete local cohort before the
first endpoint invocation. It also checks missing/invalid authentication,
fixed routes and methods, malformed/noncanonical/oversized requests, artifact
corruption, duplicate submission, completed-result immutability, idempotent
terminal cancellation, unique jobs, and independent observation comparison.

Run the cancellation-race gate with a fresh predeclared cohort tag. Its default
authenticated remote mode submits one bounded concurrent cohort, then verifies
through aggregate child counts that queued cancellations never start, running
cancellations reach `CANCELLED` only after every started child is reaped, a
committed completion wins a later cancel, and no non-completed state publishes
a result. It needs only the endpoint and token; `--control adb` remains an
optional deterministic local-device mode.

```bash
ARMPORT_TOKEN="$(adb shell run-as com.armport.remote.worker cat files/auth-token)" \
  PYTHONPATH=src python3 tools/armport_android_cd1_cancellation_check.py \
  --endpoint http://192.168.250.93:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --cohort-tag cd1-cancel-20260921 \
  --output android-remote-worker/qualification/cd1-cancellation-20260921.json
```

The output path must be new. The live `cd1-remote-20260921-04` cohort passed
with nine queued cancellations, two running cancellations, ten started and ten
reaped children, seven burst completions plus one dedicated completion, 15
nonterminal/cancelled result checks, and zero partial results. Evidence is in
`qualification/cd1-cancellation-20260921-04.json`.

Run the timeout/crash recovery gate against a debug APK with a fresh cohort
tag. It predeclares two controlled failed jobs and two ordinary follow-up jobs.
The reserved qualification labels are accepted only by a debuggable build;
release builds reject them without invoking a helper. The checker requires each
abnormal helper to be reaped before `FAILED`, validates the bounded reason, and
requires the independent job after each failure to complete with a bound result.

```bash
set -a; . .env; set +a
PYTHONPATH=src:tools python3 tools/armport_android_cd1_failure_recovery_check.py \
  --endpoint http://192.168.250.93:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --cohort-tag cd1-failure-20260921-01 \
  --output android-remote-worker/qualification/cd1-failure-recovery-20260921-01.json
```

The live gate passed with one timeout-classified reap, one crash-classified
reap, two validated follow-up completions, four starts and four reaps overall,
zero active children at the final observation, and zero partial results.
Evidence is in `qualification/cd1-failure-recovery-20260921-01.json`.

Run the nonterminal restart-recovery gate with a fresh cohort tag and the same
state/output paths for all three invocations. The first invocation stages real
`RUNNING` and `QUEUED` jobs and prints `RESTART_REQUIRED`; manually restart
the app, then run it again. The second invocation verifies those recoveries and
stages a real `CANCEL_REQUESTED` job; manually restart the app a second time,
then run the command a third time.

```bash
set -a; . .env; set +a
PYTHONPATH=src:tools python3 tools/armport_android_cd1_nonterminal_restart_check.py \
  --endpoint http://192.168.250.93:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --cohort-tag cd1-nonterminal-20260921-02 \
  --state android-remote-worker/qualification/cd1-nonterminal-restart-20260921-02.state.json \
  --output android-remote-worker/qualification/cd1-nonterminal-restart-20260921-02.json
```

The live gate passed with three recovered nonterminal jobs, three preserved
request lookups, three rejected altered-byte conflicts, zero duplicate child
starts, and zero partial results. The post-restart sentinel completed and the
final readiness check reported `READY` with zero active children. Evidence is
in `qualification/cd1-nonterminal-restart-20260921-02.json`.

Run the remaining CD1 lifecycle gate twice with the same fresh cohort and
state/output paths. The first invocation completes a short-retention job,
holds one execution child, proves repeated polling leaves a second job queued,
then prints `RESTART_MONITOR_REQUIRED`. Start the second invocation before
manually force-stopping and relaunching the app. It observes endpoint loss and
recovery directly, waits for consecutive readiness successes, and then checks
durable expiry, monotonic job IDs, restart lookup/conflict behavior, terminal
polling, and a post-restart sentinel.

```bash
set -a; . .env; set +a
PYTHONPATH=src:tools python3 tools/armport_android_cd1_lifecycle_remaining_check.py \
  --endpoint http://192.168.244.103:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --cohort-tag cd1-life-20260922-04 \
  --state android-remote-worker/qualification/cd1-lifecycle-remaining-20260922-04.state.json \
  --output android-remote-worker/qualification/cd1-lifecycle-remaining-20260922-04.json
```

The live gate observed endpoint loss and recovery, rejected one expired
request without rerunning it, proved four job IDs strictly monotonic with no
reuse, and observed no state or child mutation across 20 queued and 20
terminal polling rounds. Two retained post-restart lookups and altered-byte
conflicts behaved correctly, the sentinel completed, and final readiness was
`READY` with zero active children. Evidence is in
`qualification/cd1-lifecycle-remaining-20260922-04.json`.

Expired request identities are retained as bounded durable tombstones. A
byte-identical submission after expiry returns `REQUEST_RETENTION_EXPIRED`
instead of silently creating another execution. Existing ledgers without the
tombstone field are loaded compatibly and rewritten under the current bounded
ledger contract.

Run the CD2 isolation gate against a freshly installed debug APK. It freezes
two B baselines and eight B-after-A cases before the first submission. Forward
order is success, controlled failure, cancellation, crash; reverse order is the
inverse. Every B must reproduce its direction's raw fresh-process observation,
and the native audit must independently report clean helper globals, TLS,
constructor state, private memory, fixture-owned mutable state, and descriptors.

```bash
set -a; . .env; set +a
PYTHONPATH=src:tools python3 tools/armport_android_cd2_isolation_check.py \
  --endpoint http://<device-ip>:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --cohort-tag cd2-isolation-01 \
  --output android-remote-worker/qualification/cd2-isolation-01.json
```

Task 7CD is explicitly scoped to the advertised scalar return-only profile.
Named data regions and general memory read/write observations are not claimed:
`memory_before_after` remains false and admission rejects nonempty named-memory
state. The 4-KB stack is still captured and compared, while the exact two-
instruction fixture declares and returns an empty ordered memory-effect list.
Adding general memory support is a separate capability expansion requiring new
frozen fixtures, mappings, snapshots, effects, and independent qualification.

To collect durable completed-job recovery evidence, preserve both the generated
case directory and `source-qualification.json`, force-stop the app, confirm the
forwarded endpoint is unavailable, relaunch the activity, and wait for the
worker status to become ready. Then run the reserved sentinel check:

```bash
adb shell am force-stop com.armport.remote.worker
# Confirm http://127.0.0.1:49321 is unavailable before relaunching.
adb shell am start -n com.armport.remote.worker/.MainActivity

ARMPORT_TOKEN="$(adb shell run-as com.armport.remote.worker cat files/auth-token)" \
  PYTHONPATH=src python3 tools/armport_execution_endpoint_check.py \
  --endpoint http://127.0.0.1:49321 \
  --profile android-arm32-source \
  --auth-token-env ARMPORT_TOKEN \
  --qualification-side source \
  --qualification-manifest arm32-fixture-cases/qualification-manifest.json \
  --recovery-report source-qualification.json \
  --output source-recovery.json
```

Recovery succeeds only if every original completed job and result remains
bound to the same identity, duplicate submissions reuse those job IDs, and the
previously unused sentinel completes in a strictly newer restart generation.
Jobs are retained for at most one hour. Use a fresh cohort tag and a new output
directory for each qualification/recovery pair; do not reuse expired jobs after
a longer break.
A missing or incompatible device remains unavailable or unverified; it does
not qualify an AArch64 target or 16-KB Android behavior.
