# Mproj cache coverage

Measured on 2026-07-31 with the bundled native AArch64 Linux pretranslator.

## Milestone T paired ISA-state import result (2026-08-09)

The later FMOD/MBExp Milestone T run uses Mproj as a hash-bound guest-PC
ARM/Thumb-state source for the rules-only standalone pipeline; it is distinct
from the native cached-body experiment measured below. All 16,782 FMOD and
48,358 MBExp active fragment records are accounted for. Futures are excluded,
and MBExp's two opposite-mode records remain an explicit conflict.

| Library | Cache | Unique planned instructions | Verified instructions | Native coverage |
| --- | --- | ---: | ---: | ---: |
| `libfmodex.so` | without | 44,164 | 179 | 0.405307% |
| `libfmodex.so` | with | 44,191 | 179 | 0.405060% |
| `libMBExpMobile.so` | without | 520,977 | 84 | 0.016124% |
| `libMBExpMobile.so` | with | 521,461 | 84 | 0.016109% |

Cache state recovers one FMOD and 15 MBExp extraction entries, but zero
verified native instructions. This means the observed cache format is very
nearly fully parsed/accounted while this importer deliberately uses only a
small semantic subset: source ISA-state evidence. It does not import or execute
general cached AArch64 fragments and does not resolve Futures. Full cache-based
compatibility therefore requires the runtime/DBT lane now planned in Q-S. Mproj
is the required near-term producer and the target is at least 95% actual
executable source-instruction coverage, validated by generic fragment semantics,
dynamic Future resolution, and differential emulation. A future Mproj-free ARM
lifter will use the same producer-neutral execution contract. Parsing more
fields or adding isolated opcode subcases alone will not close the gap.

## Result

All 15 paired sample libraries produced valid MX64/v15 caches. ARMport parsed
42,493 fragments and 1,495 Futures, and disassembled 977,718 cached AArch64
instructions. Of the fragment code ranges, 41,965 of 42,493 decode completely.
The expanded set includes 32-bit ELFs without GNU build IDs (bounded CRC cache
signatures) and a cache with a superseded duplicate guest/binding fragment.

The bridge attributes 226,258 of 228,462 extracted ARMv7 source instructions to
validated, independent binding-profile fragment spans: **99.0353% source-PC
span attribution**. Futures are never mapping candidates. Native admission is
still binding-0-only, so this correction increases evidence coverage without
widening the standalone AAPCS64 path.

The earlier expanded-corpus report fell from the original five-library
**97.1544%** baseline to **77.4658%** for two distinct reasons. Adding ten
libraries changed the denominator, especially through `libjetcarstunts.so`,
but the larger issue was an attribution-model bug: a marker for one alternate
register-binding profile globally replaced the active marker for every other
profile. That incorrectly skipped 48,738 instructions as nondefault-binding
spans, including 46,886 in `libjetcarstunts.so`. Binding profiles represent
alternate control-flow register states, so the corrected walker advances each
profile independently and records all exact fragment candidates and profile
hashes. On the original five-library subset with the current extractor, the
result is 34,253 of 34,667 (**98.8058%**); on all 15 it is **99.0353%**.

This is not a claim that one source instruction equals one cached instruction.
Mproj can fuse, expand, reorder, or remove source operations. The attribution is
useful for locating cache evidence and giving later engines stable instruction
IDs; it is explicitly marked as neither semantic equivalence nor native
acceptance.

Standalone native coverage is measured separately. The conservative importer
admits 680 source instructions in 369 functions. 270 functions covering 529
source instructions pass object verification and linking: **0.2315% linked
native coverage**. Seven AArch64 output libraries are produced; no complete
input library is translated through Mproj alone.

The native leaves also pass a paired canonical-semantics check. This comparison
does not require instruction-for-instruction identity: for example, an ARM
`MOVS` may correspond to a cached `MOV`, a compare, and Mproj NZCV bookkeeping.
A portable-looking cache leaf with a deliberately changed result is rejected by
the negative fixture.

Milestone K also classifies reachable cache exits and address dependencies
before native admission. Across the expanded corpus, exits are resolved as
native returns, local instructions, exact fragment entries or interiors,
Future entries, Mproj runtime-prefix targets, or indirect-register targets.
The audit separately classifies cache-relative references and materialized
guest-address candidates against the paired ELF layout, including code,
read-only data, the ARM helper page, and Mproj's guest-stack range.
Materialized constants are treated conservatively as address candidates when
they land in one of those ranges; that classification is not a type or semantic
claim.

Of 42,493 fragments, 41,965 are fully decoded and receive exact edge/address
classification. The other 528 are explicitly marked undecodable and remain
ineligible. Non-linear fragment joins, calling, native-stack, guest-stack,
Mproj RAS, cache-trampoline, fixed-address, Future, and indirect-exit cases
remain fail-closed. L now admits one exact linear two-fragment atomic body: the
paired ARM `LDREX`/`STREX` loop becomes native `LDXR`/`STXR` with matching
barriers, and the result assembles, links, and runs without Mproj.

The controlled K fixture is separate from this corpus number. Its one cache
fragment maps two ARMv7 instructions to a native leaf, passes object checks,
links as an AArch64 `.so`, and runs without Mproj or a `.mproj` file nearby.
That proves the bridge path works; it does not inflate real coverage.

| Library | ARMv7 instructions | Span-attributed | Mproj fragments | Futures | Native admitted | Linked native |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `libTransform.so` | 603 | 603 | 230 | 23 | 0 | 0 |
| `libandroidx.graphics.path.so` | 128 | 128 | 86 | 4 | 0 | 0 |
| `libapms_ndk_anr.so` | 2,417 | 2,395 | 674 | 40 | 0 | 0 |
| `libavcodec.so` | 9,419 | 9,342 | 7,826 | 46 | 27 | 17 |
| `libavutil.so` | 23,589 | 23,153 | 3,204 | 50 | 34 | 9 |
| `libdatastore_shared_counter.so` | 156 | 156 | 32 | 1 | 12 | 9 |
| `libffmpeg.so` | 129 | 129 | 218 | 4 | 0 | 0 |
| `libimage_processing_util_jni.so` | 3,066 | 3,066 | 365 | 10 | 0 | 0 |
| `libjetcarstunts.so` | 137,850 | 136,940 | 18,973 | 824 | 188 | 84 |
| `libjnidispatch.so` | 8,269 | 8,048 | 1,432 | 28 | 4 | 2 |
| `libnative-file-access.so` | 80 | 80 | 9 | 1 | 0 | 0 |
| `libsodium.so` | 11,222 | 11,102 | 1,632 | 137 | 393 | 391 |
| `libsurface_util_jni.so` | 50 | 50 | 11 | 1 | 0 | 0 |
| `libtensorflowlite_jni_gms_client.so` | 31,267 | 30,853 | 7,146 | 262 | 22 | 17 |
| `libucs-credential.so` | 217 | 213 | 655 | 64 | 0 | 0 |
| **Total** | **228,462** | **226,258** | **42,493** | **1,495** | **680** | **529** |

## Paired-cache correctness audit

Of the cache fragments, 17,433 land on decoded source-instruction boundaries,
25,059 are outside extracted functions, and one `libjetcarstunts.so` fragment
(`0xa81ab`) lands inside an extracted range without matching a decoded boundary.
That fragment is skipped with `MPROJ_FRAGMENT_NOT_SOURCE_BOUNDARY`; it is not
forced onto the nearest instruction. Futures are not treated as ordinary
instruction mappings: 443 observed Futures fall inside extracted functions
without landing on a decoded boundary, which is one reason every Future span
remains skipped. No fragment or Future has an ARM/Thumb-state mismatch.

The audit uses the paired source only as corroborating evidence for addresses
and narrow canonical leaf semantics. It does not use textual or one-to-one
instruction correspondence as a source of truth for Mproj's representation.

## Run it again

```sh
python3 tools/mproj_coverage.py samples/armeabi-v7a \
  --pretranslator mproj/integration-package/linux/files/mproj_pretranslator \
  --assembler aarch64-linux-gnu-as \
  --linker aarch64-linux-gnu-ld \
  --output reports/mproj-coverage.json
```

The JSON report records each source/cache hash, the exact pretranslator hash and
version, parser version, span attribution and skip reasons, paired-boundary
audit, binding-profile count, exact exit/address classifications, stack models,
decline reasons, and linked-output evidence.

## Milestone L status

Header offset `0x60` is validated as the fragment hash index. The 48-byte table
at `0x78` is validated as the binding-profile table because every observed
fragment/Future binding index is bounded by it; its internal bit layout stays
opaque. Negative metadata back-references resolve to their owning fragment.

The L/M slice now emits explicitly approved, exact source plans for a one-value
indirect callback target, bounded symbolic jump-table veneers, native TLS reads,
reviewed syscall-number mappings, the reviewed ARM helper-page memory barrier,
and a native AAPCS frame case. Generated functions carry DWARF CFI and object
verification permits `BR`/`BLR` only when that exact approved plan is recorded.
Near-miss fixtures still stop. The corpus run supplies no approval profile, so
its raw L category counts remain fail-closed rather than being inflated by the
new fixture capabilities.

Milestone M is complete. The strict target profile and
`dependency-resolution.json` flow through configuration, Mproj adapter
approval, linking, runtime validation, the configuration digest, and the run
manifest. The resolver builds direct/transitive graphs, searches explicit
Android runtime and NDK API roots, accepts only little-endian ELF64 AArch64
candidates, records link/runtime hashes and reviewed overrides, and rejects
missing, ambiguous, wrong-architecture, or calling-contract-mismatch cases.
The real ARMv7 EGL/GLES sample is tested against both a complete profile and a
profile that stops exactly at missing `libEGL.so`. Paired AArch64 consumer
audits confirm exact `libEGL.so -> libEGL.so` dependency mapping in both
graphics pairs, while remaining explicitly non-provider evidence. The resolver
also classifies stable NDK built-ins and checks their library API floors and
API-specific stub exports. Paired SDL 1.2 libraries corroborate
`libGLESv1_CM.so` and 30 exact GLES 1 imports; constructed fixtures cover EGL
and GLES 2/3 provider resolution.
