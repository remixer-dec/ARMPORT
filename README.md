# ARMport

<img src="logo.jpg" alt="ARMport logo" width="240" align="right">

> Short tour: [README.lite.md](README.lite.md).

ARMport converts ARMv7 Android native libraries into AArch64 libraries without
source code. It works from the `.so` files alone and is deliberately strict:
every translated function must be proven equal to the original on real ARM32
hardware, and anything ARMport cannot explain stops the run instead of being
guessed.

> **Pre-release:** ARMport is still early and only covers a handful of titles
> for now. Wider support is coming, and easy-to-use guides will follow, so
> stay tuned.

There are two translation paths in this repository:

- **Static recompilation (SR)** is the main path. It recompiles whole libraries
  of a game or app image into AArch64 and packages them for Android.
- **Rule and model translation** (`armport run`) is the original per-library
  harness: deterministic rules first, then an optional LLM adapter, with
  deterministic assembly, ABI checks and linking.

## How SR works

```text
ARMv7 libraries
  -> funnel: survey imports, extracted code and SR forms
  -> decode gate, boundary and support-library checks
  -> emit AArch64 code for every admitted function
  -> verify on an ARM32 device: canary, then full campaign per function class
  -> exact-PC coverage and admission gates
  -> link inputs, native build, Android package
  -> optional optimization passes, re-verified against the same gates
```

Verification is the center of the design. Functions run on a real ARM32 device
through the Android remote worker (`android-remote-worker/`), and the AArch64
output must match exactly. Results are cached by content hash, and coverage is
measured as exact program counters, not as function or unit counts. A failed
gate blocks every stage that depends on it; gates are never relaxed to make a
run pass.

The stage chain is defined in `src/armport/sr_pipeline_graphs/sr-product.json`.
A product only supplies its libraries, target profile, worker endpoint and
options.

## Layout

| Path | Contents |
|---|---|
| `src/armport/` | Python package: extraction, rule engine, SR stages, pipeline supervisor, CLI, dashboard |
| `src/armport/webui/` | Dashboard served by `armport ui` (plain JS, vendored Vue) |
| `native/sr_*/` | Native SR pieces: runtime, thunks, hooks, TLS, image and module builds, trace shim, oracle |
| `android-remote-worker/` | Android app that executes functions on the ARM32 device and serves the verification API |
| `tools/` | Stage tools, audits, probes and the test runner |
| `docker/` | Optional x86_64 host route: amd64 supervisor container, AArch64 stages in an emulated arm64 container |
| `tests/` | Unit and integration tests |
| `PROGRESS.md` | Prepend-only work log |

## Install

Python 3.11 or newer.

```sh
python3 -m pip install -e '.[dev]'
```

The `apk` extra adds APK inspection (`androguard`). Provider keys and the
compiler path are read from the environment; `.env.example` lists the names.

### Host

The default host is AArch64 Linux, because verification executes translated
code natively. On x86_64, use `docker/`: the supervisor and host-neutral stages
run in an amd64 container, and stages that execute or compile AArch64 code run
one by one in an arm64 container under QEMU. See [docker/README.md](docker/README.md).

### Requirements

Measured on the MBExp/Warband product:

| Resource | Need |
|---|---|
| Disk, checkout | about 0.8 GB |
| Disk, one full pipeline | about 1.2 GB of run directories; every restart adds a new versioned run |
| Disk, shared cache | 2.3 GB after many runs, plus 2 GiB kept free (the cache stops storing below that) |
| Disk, x86_64 images | about 1 GB for both (estimated from package sizes) |
| RAM / CPU | tested in a 16 GiB, 10-CPU container with 8 local workers; smaller budgets are unmeasured |

Runs are kept as evidence, so plan for growth: this workspace holds 13 GB of
runs. Under QEMU, routed stages also need memory for the emulator.

## Run the SR pipeline

Each pipeline is a directory with a `pipeline.json`. One detached supervisor
runs ready stages into fresh versioned run directories, checks gates and
advances.

```sh
python3 -m armport.sr_pipeline plan PIPELINE_DIR
python3 -m armport.sr_pipeline start PIPELINE_DIR --through emit
python3 -m armport.sr_pipeline status PIPELINE_DIR
python3 -m armport.sr_pipeline restart PIPELINE_DIR STAGE
```

`restart` re-queues a stage and its dependents into new versions; earlier
attempts and their evidence are kept. `stop`, `adopt` and `approve` cover
stopping the supervisor, reusing an existing passed run, and confirming manual
stages. Run directories share identical files through hard links
(`tools/sr_storage_consolidate.py`).

Single stages are also available as `armport sr ...` subcommands (`funnel`,
`census`, `emit`, `build`, `image`, `qualify`, `boundary`, `hook-map`,
`trace-compare`, `project`) and as scripts in `tools/`.

## Dashboard

```sh
armport ui
```

Pages, all under one header:

- **SR runs** (`/`): every pipeline stage with its attempts and the runs in the
  pipeline's runs root, each run's gate decision, result summaries drawn as
  figures, and log tails.
- **Pipelines**: stage status with start, stop, restart and approve controls.
- **Opcode coverage**: census exact PCs per instruction family against the
  device-qualified, waived and fallback PCs of the pipeline's form ledger.
- **Artifacts**: a pipeline's ARMv7 input libraries against the ARM64
  libraries its stages built (size, sections, symbols, needed libraries), and
  its local APKs entry by entry; packaged APKs are shown from their record.
- **New pipeline**: inspect an APK's ARMv7 libraries, review the proposed
  product profile, device endpoint, stage groups and guest optimizations, and
  create (optionally start) the pipeline.
- **Rule translation**: `armport run` jobs, their functions, problems and
  events. Jobs need Android Clang (`ARMPORT_CLANG`); the page says when it is
  missing.

Pipelines are read from `WORKSPACE/pipelines` unless `--pipelines DIR` is given.

## Rule and model translation

```sh
armport run libfoo.so
```

The one-command pipeline inventories the ELF, extracts code with evidence,
plans a shared layout, translates through the configured route
(`--translation-route rules,llm,edge`), assembles, checks objects for CFG, ABI
and relocation problems, allows at most one repair, rebuilds supported module
state, links, audits the result and validates it. The stages are also available
separately: `scan`, `analyze`, `translate`, `verify`, `link`, `validate`, and
`apk` for APK inputs.

The LLM adapter is any command that reads one JSON request on standard input
and writes one JSON response (`--provider-command`). Unsupported input,
unproven stack data, uncertain widths and unresolved branches are declined with
a reason code and never translated by guesswork.

## Development

```sh
python3 tools/run_tests.py
```

Run one test with
`PYTHONPATH=src python3 -m unittest tests.MODULE.CLASS.METHOD`. Policy for
contributors and agents, including progress reporting and cache rules, is in
`AGENTS.md`.
