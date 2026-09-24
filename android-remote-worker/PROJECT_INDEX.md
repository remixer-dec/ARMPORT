# ARMport remote worker index

| Path | Purpose |
| --- | --- |
| `src/app/src/main/kotlin/com/armport/remote/worker/Json.kt` | Strict canonical JSON parser and bounded protocol values |
| `src/app/src/main/kotlin/com/armport/remote/worker/WorkerConfig.kt` | ARM32 capability snapshot and frozen fixture manifest |
| `src/app/src/main/kotlin/com/armport/remote/worker/ExecutionWorkerServer.kt` | Authenticated loopback HTTP server, durable ledger, lifecycle, and admission |
| `src/app/src/main/kotlin/com/armport/remote/worker/WorkerLifecycleRules.kt` | Production-shared fail-closed lifecycle transition decisions |
| `src/app/src/main/kotlin/com/armport/remote/worker/Arm32Adapter.kt` | Architecture-neutral JNI adapter boundary |
| `src/app/src/main/kotlin/com/armport/remote/worker/FixtureAdmissionRules.kt` | Production-shared semantic allowlist for the fixed fixture |
| `src/app/src/test/kotlin/com/armport/remote/worker/FixtureContractCheck.kt` | Dependency-free positive and near-miss CD0 vectors |
| `src/app/src/main/cpp/native_worker.cpp` | Fresh-helper launcher, timeout/cancellation, abnormal-process recovery probes, and raw observation conversion |
| `src/app/src/main/cpp/worker_child.cpp` | FD-bound fixture loader, capture readiness/isolation modes, and one-job invocation |
| `src/app/src/main/cpp/fixture.c` | Guarded stack, alternate-signal-stack capture, and fixed ARM32 entry |
| `src/app/src/main/cpp/fixture_trampoline.S` | Exact ARM launch, source span, and return sentinel |
| `build-native.sh` | Offline NDK r23 ARMv7 build |
| `build.sh` | Offline native/APK build plus contract and packaged-byte checks |
| `../src/armport/android_cd0_admission.py` | Canonically rebound source/permission/state/ABI CD0 near-miss construction |
| `../tools/armport_android_fixture_cases.py` | Host-side deterministic six-case freezer plus reserved restart sentinel |
| `../tools/armport_android_cd0_admission_check.py` | Real-endpoint CD0 rejection-before-acknowledgement gate |
| `../tools/armport_android_cd1_cancellation_check.py` | Authenticated remote queued/running cancellation, reap-order, completion-precedence, and result-publication gate; optional ADB-controlled helper pause |
| `../tools/armport_android_cd1_failure_recovery_check.py` | Authenticated remote timeout/crash failure, reap-order, follow-up completion, and result-publication gate |
| `../tools/armport_android_cd1_nonterminal_restart_check.py` | Three-run authenticated remote recovery gate for RUNNING, QUEUED, and CANCEL_REQUESTED jobs, preserved lookup/conflict handling, duplicate-execution prevention, and sentinel completion |
| `../tools/armport_android_cd1_lifecycle_remaining_check.py` | Two-run monitored endpoint-loss, durable-expiry, monotonic-job-ID, read-only-polling, restart lookup/conflict, and sentinel gate |
| `../tools/armport_android_cd2_isolation_check.py` | Predeclared forward/reverse B-after-A gate for success, controlled failure, cancellation, crash, fresh-baseline equality, and native state audits |
| `../tools/armport_execution_endpoint_check.py` | Protocol/lifecycle probes, independent comparison, and durable restart recovery report |

The app intentionally has no Python runtime, AndroidX dependency, CMake
dependency, public listener, target-side executor, or uploaded native-code
path.
