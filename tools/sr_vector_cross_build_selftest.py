#!/usr/bin/env python3
"""Run the SR-A4 million-index AArch64/ARMv7 vector cross-build gate."""

from __future__ import annotations

import argparse
import hashlib
import os
import tempfile
from pathlib import Path

from armport.io import write_json
from armport.sr_qualify import (
    SrOracleHttpClient,
    pilot_pages,
    select_a3_pilot_cases,
)
from armport.sr_target_exec import SR_INVALID_GUEST_ADDRESS, SrObservation
from armport.sr_vectors import NativeVectorGenerator, build_native_vector_generator


def _host_digest(generator: NativeVectorGenerator, case, count: int) -> bytes:
    digest = hashlib.sha256()
    chunk = 10_000
    for first in range(0, count, chunk):
        states = generator.generate(
            case.vector_instance(), case.vector_seed, first, min(chunk, count - first)
        )
        observations = []
        for state in states:
            core = list(state.core)
            # The admitted EOR is bijective in r0 because r2 is also retained
            # in the observation. Matching outputs therefore proves the input
            # r0 bits too, instead of hiding differences behind a lossy op.
            core[0] ^= core[2]
            observations.append(SrObservation(
                core=tuple(core) + (case.guest_pc + 4,),
                nzcv=state.nzcv,
                fpscr=state.fpscr,
                q_flag=state.q_flag,
                ge_bits=state.ge_bits,
                vectors=state.vectors,
                outcome=1,
                signal_number=0,
                trap_code=0,
                instance_id=0,
                fault_guest_address=SR_INVALID_GUEST_ADDRESS,
                guest_pc=case.guest_pc + 4,
            ))
        # The device digest is one uninterrupted stream; feed each encoded
        # record here instead of combining per-chunk digest identities.
        for offset, observation in enumerate(observations):
            vector_index = first + offset
            digest.update(case.instance_id.to_bytes(4, "little"))
            digest.update(vector_index.to_bytes(4, "little"))
            digest.update(observation.to_bytes())
    return digest.digest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--indices", type=int, default=1_000_000)
    parser.add_argument(
        "--cache-read-policy", choices=("reuse", "fresh"), default="reuse",
        help="reuse validated cached evidence or require fresh device execution",
    )
    args = parser.parse_args()
    if args.indices != 1_000_000:
        parser.error("the SR-A4 cross-build gate is fixed at 1,000,000 indices")
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"missing {args.auth_token_env}")

    pilot = select_a3_pilot_cases(args.census)
    source = next(
        (case for case in pilot if case.template_instance.encoding.hex() == "000022e0"),
        None,
    )
    if source is None:
        raise SystemExit("canonical cross-build instruction changed; review its semantic model")
    case = type(source)(
        instance_id=source.instance_id,
        guest_pc=source.guest_pc,
        vector_seed=source.vector_seed,
        vector_count=args.indices,
        template_instance=source.template_instance,
        form_key=source.form_key,
        accepted_pc_count=source.accepted_pc_count,
        fallback_pc_count=source.fallback_pc_count,
    )
    pages = pilot_pages((case,))
    client = SrOracleHttpClient(
        args.endpoint, token, args.cache, cache_read_policy=args.cache_read_policy,
    )
    device, cache_hit, oracle_seconds = client.execute(
        (case,), pages, full_observations=False, run_label="sr-a4-vector-cross-build-v2"
    )
    with tempfile.TemporaryDirectory(prefix="sr-a4-vectors-") as temporary:
        generator = NativeVectorGenerator(
            build_native_vector_generator(Path(temporary) / "libsr_vectors.so")
        )
        host = _host_digest(generator, case, args.indices)
    matches = host == device.instances[0].observation_digest
    report = {
        "schema": "sr_a4_vector_cross_build_v1",
        "decision": "PASS" if matches else "STOP",
        "indices": args.indices,
        "aarch64_armv7_identical": matches,
        "device_first_vector_repeat": True,
        "cache": {"hits": int(cache_hit), "misses": int(not cache_hit)},
        "phase_seconds": {"oracle": oracle_seconds},
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, report)
    print(
        f"sr-a4-cross-build={report['decision']} indices={args.indices} "
        f"identical={str(matches).lower()} cache_hits={int(cache_hit)}"
    )
    return 0 if matches else 1


if __name__ == "__main__":
    raise SystemExit(main())
