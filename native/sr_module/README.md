# SR-C5 product module build

SR-C5 produces the supplied product's original-name AArch64 libraries from
accepted SR-B4 emissions and frozen SR-C2/D2 inputs. The local build is deliberately
separate from the Android link: translated objects are assembled and partially
linked on the AArch64 host, while the final Android DSOs are linked only by the
provisioned remote NDK r23 container.

## Local assembly and M0

```sh
PYTHONPATH=src python3 -m armport.cli sr build \
  armport-workspace/configs/sr-c5-module-v1.json \
  -o armport-workspace/runs/NEW-SR-C5-NAMESPACE
```

The command validates the emission inputs, constructs a self-contained
`link-kit/`, links the Linux flavor, loads every declared DSO, registers all guest
images, and runs every product initializer.  A fault or nonzero initializer
status fails the command; benign M0 import-stub hits are recorded by name and
reported as an aggregate count.  The output namespace must be new.

## Remote Android link and audit

```sh
PYTHONPATH=src python3 tools/sr_module_android_build.py \
  --link-kit armport-workspace/runs/NEW-SR-C5-NAMESPACE/link-kit \
  -o armport-workspace/runs/NEW-SR-C5-NAMESPACE/android
```

The runner sends the immutable link kit to a fresh directory on the configured
remote worker, invokes `build-android.sh` with NDK r23/API 24, retrieves the
build result, and applies the local 16 KiB ELF audit.  Existing local or remote
output namespaces are never reused.  Worker connection settings may be
overridden with `--remote-host`, `--remote-port`, and `--ssh-key`.

Both commands publish best-effort compact progress by default.  Use
`--no-remote-progress` only when remote reporting is intentionally disabled;
reporting availability never changes a build or audit decision.

The Android gate requires exactly the declared DSOs and dependency graph,
unique ownership of translated exports, runtime ownership by the profile's
runtime owner, no shipped instruction map, no undeclared SR dependency, and
16 KiB-compatible load segments. Reports contain aggregate counts and reason
codes rather than digest or symbol dumps.

## Supplying a product

The first product's wiring is data in [products/mbexp.json](products/mbexp.json).
Library names, symbol tags, guest image bases, image ownership, dependencies,
Android host libraries, boundary-data ownership, lookup veneers, and optional
GL expectations belong in a profile with schema `armport_sr_product_v1`.
The core pipeline has no MBExp/fmod name branches or fixed two-library count.

New build inputs use `armport_sr_c5_build_config_v2`:

```json
{
  "schema": "armport_sr_c5_build_config_v2",
  "product_profile": "product.json",
  "prelink_dir": "accepted/prelink",
  "boundary_ledger": "accepted/ledger.json",
  "thunk_kit": "accepted/thunks",
  "build_id": "my-product-build",
  "images": {
    "libclient.so": {
      "source": "inputs/libclient.so",
      "emit_dir": "accepted/emit/libclient.so",
      "srimg": "accepted/prelink/libclient.so.srimg"
    }
  }
}
```

The `images` map must contain **every** image named in the supplied profile;
the snippet illustrates one entry, not a complete multi-library configuration.
All artifact/profile paths resolve relative to the build configuration file.
The existing SR ABI still applies: layouts must fit the runtime's reserved
guest regions and library capacity (`native/sr_runtime/sr_runtime.h`). Each
non-runtime library must declare a direct dependency on its runtime owner,
because its constructor and transfer veneers call that owner's ABI. The
product dependency graph must be acyclic. These are runtime/link contracts,
not restrictions to the first product's filenames. Supplying a new product
does not implement previously unsupported guest instructions or host APIs.

Fresh kits embed the profile and contain generated version scripts and
`product-build.conf`; the standalone NDK runner needs no Python interpreter.
Linux M0 uses the same owners and graph and loads all libraries before running
initializers. The boundary owner prepares boundary data before initializer
execution, even when it is not the runtime owner.

Old v1 configurations/kits use the bundled compatibility profile; they are
not rewritten. For a legacy kit with different product data, pass
`--product-profile product.json` to the remote runner. An override of a fresh
kit must equal its embedded profile. `--build-script` supplies a separate
runner, which receives the generated product config as its fourth argument;
the executed runner and config are retained as build evidence. Legacy kits
need per-library `legacy_version_script` paths in that profile.

## Product-independent GL and native-boundary audits

Use the validated thunk plan as the GL import census:

```sh
PYTHONPATH=src python3 tools/sr_wide_gate.py android-audit \
  --libraries RETURNED/libraries --plan LINK_KIT/thunk-plan.json \
  --report NEW-AUDIT/gl.json
```

Every importer is checked, including all five supported GL upload APIs and
multiple libraries importing the same API. `--product-profile` optionally
checks declared GL expectations against that census. The existing Linux
GL/class execution scenarios are isolated in `src/armport/products/` as
first-product fixtures; they are not universal production acceptance rules.
Different products can provide their own execution fixtures.

D2's `audit-prebuilt --prove-native-boundary` remains product-independent.
In addition to dispatch operation IDs and reachable control flow, it checks
return-address provenance and host-stack restoration. Unknown writes/stores,
GOT-loaded return addresses, corrupt saved link registers, indirect transfers,
dispatch bypasses, and cycles are rejected. It proves boundary isolation,
not implementation of trap-only native operations.
