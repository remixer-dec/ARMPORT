"""Run the Android ARM32 CD0 negative-admission gate against one endpoint."""

from __future__ import annotations

import argparse
import os
from collections import Counter
from pathlib import Path

from armport.android_cd0_admission import (
    ANDROID_CD0_PROFILE,
    build_android_cd0_admission_probes,
    endpoint_bound_android_cd0_baseline,
)
from armport.execution_provider import ExecutionJobRequest, ExecutionProviderError
from armport.io import read_json
from armport.remote_executor import ConfiguredExecutionTransport


def _qualification_path(path: Path) -> Path:
    record = read_json(path)
    if not isinstance(record, dict):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification manifest is malformed",
        )
    names = record.get("cases")
    if not isinstance(names, list) or not names or not isinstance(names[0], str):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification manifest has no case",
        )
    candidate = (path.parent.resolve() / names[0]).resolve()
    if candidate.parent != path.parent.resolve() or not candidate.is_file():
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification case path is invalid",
        )
    return candidate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--profile", default=ANDROID_CD0_PROFILE)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--qualification-request", type=Path)
    source.add_argument("--qualification-manifest", type=Path)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    try:
        token = os.environ.get(args.auth_token_env)
        if not token:
            raise ExecutionProviderError(
                "QUALIFICATION_AUTH_REQUIRED", "CD0 admission needs an authentication token",
            )
        request_path = (
            args.qualification_request
            if args.qualification_request is not None
            else _qualification_path(args.qualification_manifest)
        )
        client = ConfiguredExecutionTransport(
            args.endpoint,
            profile=args.profile,
            auth_token=token,
            connect_timeout=args.timeout,
            upload_timeout=args.timeout,
        )
        capabilities = client.capabilities()
        frozen = ExecutionJobRequest.from_record(
            read_json(request_path),
            max_bytes=capabilities.limits.max_request_bytes,
        )
        baseline = endpoint_bound_android_cd0_baseline(frozen, capabilities)
        probes = build_android_cd0_admission_probes(baseline, capabilities)
        reasons: Counter[str] = Counter()
        for probe in probes:
            try:
                client.submit(probe.request)
            except ExecutionProviderError as error:
                if error.reason_code not in probe.expected_reason_codes:
                    raise ExecutionProviderError(
                        "QUALIFICATION_ADMISSION_GATE",
                        f"{probe.label} returned unexpected reason {error.reason_code}",
                    ) from error
                reasons[error.reason_code] += 1
                continue
            raise ExecutionProviderError(
                "QUALIFICATION_ADMISSION_GATE",
                f"{probe.label} was acknowledged as a job",
            )
        typed = sum(item.construction == "typed" for item in probes)
        raw = len(probes) - typed
        categories = Counter(item.category for item in probes)
        reason_summary = ",".join(
            f"{name}:{count}" for name, count in sorted(reasons.items())
        )
        category_summary = ",".join(
            f"{name}:{count}" for name, count in sorted(categories.items())
        )
        print(
            "cd0_admission=PASS "
            f"cases={len(probes)} typed={typed} raw_boundary={raw} "
            f"categories={category_summary} reasons={reason_summary}"
        )
        return 0
    except (ExecutionProviderError, OSError, ValueError) as error:
        reason = getattr(error, "reason_code", "QUALIFICATION_ADMISSION_GATE")
        label = getattr(error, "short_label", str(error))
        print(f"cd0_admission=FAILED reason={reason} label={label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
