# x86_64 host route

An alternative to running ARMport in an AArch64 container. On an x86_64 host,
the supervisor, WebUI and host-neutral stages run natively in a `linux/amd64`
container. Stages that execute AArch64 code run one by one in a `linux/arm64`
container under QEMU. Native AArch64 hosts need none of this; without
`ARMPORT_AARCH64_PYTHON` the pipeline behaves exactly as before.

## Setup

Register QEMU for arm64 on the host once (it is lost on reboot unless your
distribution's `qemu-user-binfmt` package persists it):

```sh
docker run --privileged --rm tonistiigi/binfmt --install arm64
docker run --rm --platform linux/arm64 ubuntu:26.04 uname -m   # aarch64
```

Build both images and start the main container. The repository must be under
`ARMPORT_MOUNT_ROOT` (default `/workspace`) at the same absolute path on the
host, because stage containers are started through the host's Docker daemon.

```sh
docker compose -f docker/compose.yaml --profile stage build
docker compose -f docker/compose.yaml up -d armport
docker exec -it armport bash
```

`ARMPORT_REPO` (default `/workspace/work/PORT_ENGINE`) selects the repository;
its `.env` is loaded when present.

## Routing

Stages and templates marked `"host": "aarch64"` in the pipeline graph run
through `docker/stage-python`, which replaces `{python}` for them:

- A5-A8 instruction qualification and the `opt-qualified-gate` stages execute
  translated code in-process.
- `thunks`, `link-kit`, `native` and their `opt-` variants compile with the host
  `gcc` and run the linked Linux loader.

All other stages run natively. The amd64 image carries only cross tools
(`aarch64-linux-gnu-*`, `arm-linux-gnueabihf-*`) and no host compiler or
binutils, so a stage that needs AArch64 but is not marked fails instead of
building x86 objects.

Each routed stage gets a fresh `armport:arm64` container that shares the main
container's network and IPC namespace (so `/dev/shm/armport-locks` is shared)
and the same bind mount. Stopping a stage through the supervisor forwards
SIGTERM to it. If the caller is killed outright, `stage-entry` notices the
released lifetime lock and stops the stage within about two seconds.

## Mixed-architecture runs

Emission runs on amd64 and qualification runs on arm64, so both images must
assemble identically. Each image records its Python, capstone, pyelftools,
unicorn, ijson and binutils versions in `/opt/armport/toolchain`, and
`stage-entry` refuses to start a stage when the arm64 list differs from the
caller's. Rebuild both images together after any change.

Emitted bytes do not depend on the host architecture
(`test_emission_bytes_do_not_depend_on_the_host_architecture`). Cache keys
include the architecture, so the first amd64 run starts cold instead of
replaying arm64 work.

## Notes

- Mounting the Docker socket gives the main container root-equivalent access to
  the host.
- `ARMPORT_LOCK_DIR` must enforce `flock`; `stage-python` refuses directories
  where it does not (some shared filesystems).
- Routed stages run under emulation. Phone round trips dominate the long
  campaigns, but expect them to take longer than on a native AArch64 host.
