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

## Translation backends

The active routes are `rules`, `llm`, `edge`, and the optional
`dynarmic_a32` qualification route. Dynarmic requires an explicit helper,
source ELF, and approved build metadata. The retired Mproj translator and its
standalone integration workflow are no longer available in the CLI or pipeline.

Use `--translation-route rules` for local rule translation, or add `llm` and
`edge` when a configured provider is available. Every route stops on unsupported
semantics and reports the reason in the run artifacts.
