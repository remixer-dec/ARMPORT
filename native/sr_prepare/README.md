# Native function preparation

The function pilot builds `intercepts.cpp` once into its run directory, before
forking its function workers. `src/armport/sr_function_prepare.py` owns the C ABI,
handles and Python lifetimes. No Android APK change is needed for this component.
The same library now prepares exact transport patches and compares shared image
suffixes without copying them. `NativeArtifactPreparer` configures this path on
the pilot's parent HTTP client, so broker threads also release the GIL. A compact
offset index, bounded probing and reusable per-thread buffers replace Python
anchor objects. Every borrowed image suffix is compared exactly; duplicate
anchors remain literals. Unhelpful or pathological patches use prefix-copy
transport. Native buffer errors still fail closed.
The C++ backend is the default. If its source, compiler, build, library or ABI is
unavailable, setup retains the Python reference index and reports a stable reason
code. The selected backend and fallback reason are recorded in `pilot-summary.json`.

## Data and ownership

* The sorted 16-byte intercept records live in an anonymous `MAP_SHARED` mapping.
  The mapping is made read-only before workers fork. All children read the same
  physical table; C++ objects owning mappings are noncopyable.
* Python indexes resolve `(canonical address, ISA)` to dense IDs and keep role
  multiplicities. They are built once in the parent. Multiplicity matters when
  several intercepts implement the same role and only one is excluded.
* Each calling thread owns a reusable one-bit-per-ID exclusion map, a list of
  touched words, small edit vectors and an output buffer. Clearing touches only
  previously modified words. The existing process pool controls concurrency;
  native code creates no threads and uses no shared mutable workspace.
* A selection copies retained contiguous spans and inserts sorted extra rows.
  The returned packed table owns immutable bytes; subsequent workspace reuse
  cannot change queued inputs. Python materializes only rows actually requested
  by target binding. Role membership uses the global counts plus small deltas.
* `ctypes.CDLL` releases the GIL around native calls. Linux fork workers inherit
  the shared mapping and independent scratch state. Spawn-based workers are not
  supported by this handle-based interface.

ID and role lookup are expected O(1); bitmap access is O(1). Sorting E exclusions
costs O(E log E); each extra insertion requires O(log N) lookup. Output copying
is O(output bytes), with no full-table Python predicate scan or revalidation.
The one-time bitmap initialization is O(N/64). Page layout and image preparation
remain Python work; final wire assembly uses one join allocation.

## Contracts and failure handling

The native boundary checks row kinds, ISA, alignment, unique canonical keys,
sorted extras, conflicting replacements, ID bounds and output capacity before
publishing output. Invalid inputs and native allocation/selection failures raise
`InputError`; fallback is limited to backend availability during setup. Scratch
remains reusable after rejection. The Python
batch still checks scalar fields, pages, returns and the exact return sentinel.

The wire ABI, artifact bytes, SHA-256 algorithm, result-cache schema and shared
cache paths are unchanged. The pilot binds the new Python/C++ source and built
library at its existing implementation boundary when native preparation is active.
Python fallback binds the Python implementation without a missing native file;
its work environment differs from the native backend. Earlier cached evidence is
retained; implementation-bound work is revalidated under the new environment.

## Checks and measurements

```
PYTHONPATH=src python3 -m unittest tests.test_sr_function_prepare
PYTHONPATH=src python3 tools/sr_function_prepare_benchmark.py --output NEW_DIRECTORY
```

Use a writable workspace `TMPDIR` when the container overlay is full. The
benchmark publishes progress and compares complete wire bytes against Python.
It is diagnostic and promotes no PCs. It covers a configurable synthetic table
and image, including transport deltas, not full campaign timing. Native tests also cover mixed ISA, SVC,
continuations, alias roles, malformed C ABI inputs, concurrent callers, fork
inheritance, and the pilot's forward/reverse success and failure paths.
