# ARMport

Turn an ARMv7 Android library into an AArch64 library you can inspect, test,
and ship with confidence.

ARMport works from the `.so` file alone. It does not need source code, headers,
or debug information.

```text
ARMv7 .so  →  understand it  →  translate it  →  check it  →  AArch64 .so
```

## Where the project is today

The pre-release pipeline is working end to end for a small, clearly defined
set of libraries. It can:

- find ARM and Thumb code without guessing;
- rebuild supported data, exports, imports, and constructors;
- translate simple scalar leaf functions with exact rules;
- send harder functions through a normal or focused LLM adapter;
- assemble and link with the Android NDK;
- load the result and compare its behavior with the original;
- stop with a useful report when a library is not safe to convert yet; and
- resume work it has already completed.

This is a real pre-release, not a promise that every ARMv7 library will work.
If ARMport cannot explain an important part of the input, it stops.

## Try it

You need Python 3.11 or newer.

```sh
python3 -m pip install -e .
```

The easiest repeatable run uses one config file. Set your
provider, toolchain, and test-runner paths in it:

```sh
armport run libfoo.so --config armport-release.json
```

For a quick development run, connect an adapter that reads one JSON request
from standard input and returns one JSON response:

```sh
armport run libfoo.so \
  --provider-command "python3 model_adapter.py" \
  --output-dir out/libfoo
```

Try rules first, the normal translator next, and the focused solver last:

```sh
armport run libfoo.so \
  --translation-route rules,llm,edge \
  --provider-command "python3 model_adapter.py" \
  --output-dir out/libfoo
```

For a small rules-only library, `--translation-route rules` needs no model
provider. The current rule set covers common scalar work, local branches,
proven pointers, narrow stack frames and calls, relocation-backed globals, and
several compiler helpers. Anything outside a proven shape gets a reason code.

An HTTP adapter works too:

```sh
export ARMPORT_API_KEY=...
armport run libfoo.so \
  --provider-url http://127.0.0.1:8080/armport \
  --output-dir out/libfoo
```

Use Android NDK Clang for results meant for Android. GNU AArch64 tools are
handy for local experiments, but a host link does not prove Android support.

## Reading a run

Start with these files in the output directory:

- `summary.json` — did the run finish, and which checks passed?
- `compatibility-report.json` — what worked, what did not, and why?
- `run-state.json` — where can an interrupted run continue?
- `run-manifest.json` — which input, settings, tools, and artifacts made this
  result?

`--allow-partial` is for investigation. A partial library is never marked as a
release result.

## The next chapter

Rules, the LLM route, and the focused edge solver remain available today, but
their earlier aspirational percentage split is no longer the primary coverage
strategy. The near-term compatibility path is Mproj-first:

```text
validated Mproj cache -> generic fragment semantics -> evidence tier
                      -> cached execution / dynamic resolver
                      -> differential emulation / device validation
```

The target is at least 95% of required ARMv7 source instructions with an actual
Mproj-backed executable path. Cache parsing or source-PC attribution alone does
not count. Certainty is reported as E0 rejected, E1 structurally interpreted,
E2 statically closed, E3 differentially validated, and E4 device validated.
Static instruction mass and controlled-workload frequency guide work order but
do not lower the 95% target.

The Mproj-backed profile requires a validated cache. ARMport validates MX64/v15
caches and now attributes source instructions across independent binding-profile
fragment spans. This source-PC attribution covers 226,258 of 228,462
instructions (**99.0353%**) across all 15 paired samples; it does not assume
one-to-one instruction representation or semantic equivalence. The earlier
77.4658% expanded-corpus result came from allowing an alternate binding marker
to replace all other binding states globally. Native admission remains
binding-0-only.
Standalone native admission remains intentionally much narrower: 529 source
instructions (**0.2315%**) currently reach verified linked output. See
[MPROJ_CACHE_COVERAGE.md](MPROJ_CACHE_COVERAGE.md). Q-S now expand beyond that
narrow lane with a generic cached-fragment execution contract, explicit Mproj
runtime state, dynamic Future resolution, and ARM-versus-AArch64 differential
emulation. A future Mproj-free ARM lifter will emit the same contract instead of
requiring the rest of the system to be rewritten.

Before admission, the bridge now resolves reachable exits to exact cache,
Future, runtime-prefix, indirect, or native-return classes and classifies
cache-relative/fixed guest-address dependencies against the paired ELF layout.
The L/M bridge composes exact linear binding-0 chains, admits a paired 32-bit
exclusive-atomic loop as native `LDXR`/`STXR`, and has profile-approved native
plans for bounded callback calls, guarded jump-table veneers, TLS reads,
reviewed syscall/helper mappings, a selected AAPCS frame, and DWARF CFI.
Unapproved variants remain closed. Milestone M's target resolver now walks the
direct/transitive dependency graph, resolves Android/NDK and EGL/GLES libraries,
rejects ARMv7 or otherwise wrong-architecture candidates, checks reviewed
calling contracts, and binds selected link/runtime hashes into the release
artifacts and loader evidence. An optional paired AArch64 consumer audit now
confirms dependency mappings without using that consumer as a provider. Both
graphics pairs confirm exact `libEGL.so -> libEGL.so` mapping; resolution still
requires the actual AArch64 NDK stub and runtime EGL library. The same strict
path now classifies the stable NDK system-library family, including GLES 1/2/3,
EGL, Android, bitmap, media, audio, camera, Vulkan, and Bionic libraries, with
library-level API gates and API-stub symbol checks. The paired SDL 1.2 sample
proves all 30 observed `gl*` imports against its selected AArch64 GLES 1 stub.

The longer
[README.md](README.md) remains the engineering reference for the current
pipeline and file formats.

Milestone N expands that baseline to 24 hash-bound ARMv7/AArch64 pairs and 850,761
decoded source instructions. The paired corpus is explicitly local-use with
redistribution review required, and it declares the absence of a real TLS
sample rather than hiding it. Rules currently object-verify 351 complete
functions (672 instructions, 0.0790% of all decoded instructions); that is an
honest rules-only result, not the 70% target. Normal compatibility reports now
group evidence by instruction family, engine, failure reason, source ABI,
target profile, and validation level. `tools/compatibility_corpus.py` compares
routing time, reported cost, output size, and behavior only across identical
input/profile pairs.

The Milestone O dashboard is also available:

```sh
armport ui
```

If `--workspace` is omitted, the UI uses `./armport-workspace`. It creates
managed `inputs/`, `configs/`, `runs/`, and `keys/` directories and the browser
launcher uploads an `.apk` or `.so` instead of asking for internal paths.
It seeds a rules-only local analysis config; upload a release profile to replace
that default when full toolchain, provider, target, or validation settings are
available.
It is loopback-only. It reconstructs runs from their existing artifacts,
replays live events after reconnect, and serves a vendored Vue 3 interface
without an internet dependency. It shows exact problematic code spans and
engine declines, and its start/resume/cancel controls accept only
workspace-contained paths backed by on-disk lifecycle events.

An APK workflow now inventories an Android package, preserves valid existing
ARM64 peers, translates every missing `armeabi-v7a` library through the normal
release pipeline, rebuilds the package, and automatically discovers Android SDK
build-tools for alignment and signing:

```sh
python3 -m pip install -e '.[apk]'
armport apk app.apk --config armport-release.json -o app-arm64.apk \
  --keystore release.jks --key-alias release --ks-pass-env APK_KEYSTORE_PASS
```

The localhost dashboard uses the same fixed command and reads APK policy from
the hash-bound release config, so keys and passwords never enter browser state:

```json
{
  "schema_version": 1,
  "apk": {
    "keystore": "release.jks",
    "key_alias": "release",
    "keystore_password_env": "APK_KEYSTORE_PASS",
    "validation_command": "python3 device_apk_runner.py"
  }
}
```

Set `apk.allow_unsigned` to `true` only for a structural diagnostic run.

For local device testing, UI startup downloads the public AOSP `testkey.pk8`
and `testkey.x509.pem` from a pinned Android source revision, verifies their
SHA-256 identities, and uses them when the config does not name another signing
identity. This public key pair is development-only and can never satisfy the
release-ready gate. A config may instead provide `apk.keystore`, or
`apk.private_key` plus `apk.certificate`.

Androguard supplies package, manifest, SDK, and signing-certificate metadata.
`zipalign` and `apksigner` are found from the Android SDK or `PATH`; command
options are overrides. `--allow-unsigned` exists only for structural diagnosis
and never produces a release-ready report. A real signed-device APK gate remains
the next open item.

## A small promise

ARMport would rather give you a clear “not yet” than a library that quietly
does the wrong thing.
