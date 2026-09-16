# Optional Dynarmic bridge setup

This directory is the isolated native boundary for Task 7B.  The Python
package does not import Dynarmic headers and the normal ARMport route does not
probe this directory.  The helper is a child process using the framed JSON
contract in `src/armport/dynarmic_bridge.py`; protocol logs belong on stderr.

`dynarmic.lock.json` records the preparation checkout and candidate revision,
but its `approval_status` is deliberately `unresolved`.  It is not a release
pin.  Before B1 can build anything, the lead must approve the exact source
revision, URL, submodule revisions, dependency/license inventory, and
redistribution form.  A build must fail closed when those values are absent or
do not match the approved record.

The build is out-of-tree and produces `dynarmic-bridge` plus the separate
`dynarmic_bridge_smoke` diagnostic.  It does not install headers or libraries
into the Python package, global library paths, or the default ARMport import
path.  Setup scripts consume an existing approved checkout and never download,
update, or initialize submodules automatically.

`CMakeLists.txt` is a fail-closed build boundary: it checks the protocol
version, existing checkout, and exact approved Git revision before configuring
the out-of-tree A32 bridge target.  The supplied cloud artifact includes a
header-only Boost tree, and the bridge keeps the archive's missing host logging
macro private under `include/common/logging.h`; no Dynarmic semantics are
implemented by that adapter.

Cloud source archives may omit all `.git` directories.  In that case the
approved artifact must contain the one-line `DYNARMIC_SOURCE_REVISION` stamp
and `DYNARMIC_SUBMODULE_REVISIONS.json` manifest named by the lock file.  The
setup validator checks those values and the presence of each submodule
directory against the approved inventory before CMake is enabled.

`main.cpp` implements the execution-only side of protocol v1.  It advertises
only `execute_a32` and accepts the frozen one-instruction ARM scalar-f32 pilot:
complete A32 register/FPSCR input, no memory or callbacks, one fallthrough
exit, and bounded ticks.  Translation is deliberately not advertised or
implemented.  `src/armport/dynarmic_execution.py` performs static pilot
admission before invocation and adapts the result to the shared verification
boundary.

The ARM64 source/library smoke build has been validated with the supplied
artifacts, including a two-instruction A32 JIT/translation smoke sequence.
The unresolved approval fields still prevent a release dependency claim; the
tiny smoke is not a translation-coverage or accepted-coverage claim.
