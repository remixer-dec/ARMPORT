# ARMport

Turn ARMv7 Android native libraries into AArch64 libraries that behave the same,
without needing source code.

```text
ARMv7 .so  ->  understand it  ->  recompile it  ->  prove it  ->  AArch64 .so
```

## What it does

- Recompiles whole libraries of a game or app image to AArch64 (static
  recompilation), and packages them for Android.
- Proves each function against the original running on a real ARM32 device,
  using an Android worker app. Coverage is counted in exact program counters.
- Stops with a clear report when something cannot be explained, instead of
  guessing. A failed check blocks everything that depends on it.
- Resumes finished work. Results are cached by content hash and earlier runs are
  kept.
- Also includes a per-library path (`armport run`) that tries exact rules first
  and an optional LLM adapter for harder functions.

This is a pre-release. Not every library converts yet.

## Try it

You need Python 3.11 or newer.

```sh
python3 -m pip install -e .
armport --help
```

Per-library run:

```sh
armport run libfoo.so --config armport-release.json
```

Whole-image pipeline:

```sh
python3 -m armport.sr_pipeline plan PIPELINE_DIR
python3 -m armport.sr_pipeline start PIPELINE_DIR
```

Dashboard:

```sh
armport ui --workspace armport-workspace
```

## Learn more

[README.md](README.md) describes the pipeline, repository layout and commands
in more detail. Contributor and agent rules are in `AGENTS.md`, and the work log
is `PROGRESS.md`.
