"""Run the fixed ARMport execution-job worker endpoint.

This entry point exposes only the frozen capabilities/artifact/job lifecycle
operations.  It deliberately has no command, script, environment, or path
field in the job protocol.  A provider-specific execution adapter can be
plugged in by a separately qualified runner; this protocol-only worker returns
an explicit provider failure until one is configured.
"""

from __future__ import annotations

import argparse
import os
import signal
from pathlib import Path

from armport.execution_provider import (
    ExecutionJobRequest,
    ExecutionJobResult,
    ExecutionProviderCapabilities,
    execution_engine_manifest_bytes,
)
from armport.io import read_json
from armport.remote_executor import FakeExecutionWorker, create_execution_worker_server


def _unconfigured_handler(capabilities: ExecutionProviderCapabilities):
    """Keep the endpoint protocol live without inventing execution evidence."""

    def handle(request: ExecutionJobRequest, _case: object) -> ExecutionJobResult:
        return ExecutionJobResult(
            request_identity=request.request_identity,
            job_id="worker-assigned-at-submit",
            provider_identity=request.provider_identity,
            capability_identity=request.capability_identity,
            side=request.side,
            case_codec=request.case_envelope.codec_label,
            case_codec_version=request.case_envelope.codec_version,
            source_artifact_identity=request.case_envelope.source_artifact.identity,
            frozen_target_identity=request.case_envelope.frozen_target_identity,
            target_artifact_identity=request.case_envelope.target_artifact.identity,
            target_validation_identity=request.case_envelope.target_validation_identity,
            terminal_outcome="provider_failed",
            actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
            raw_observation=b"",
            instruction_count=0,
            wall_time_ms=0,
            peak_memory_bytes=0,
            response_bytes=0,
            reason_code="WORKER_EXECUTOR_UNCONFIGURED",
            short_label="worker has no qualified execution adapter",
        )

    return handle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capabilities", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--auth-token-env", default=None)
    args = parser.parse_args(argv)

    capabilities = ExecutionProviderCapabilities.from_record(read_json(args.capabilities))
    token = os.environ.get(args.auth_token_env) if args.auth_token_env else None
    worker = FakeExecutionWorker(
        capabilities=capabilities,
        handler=_unconfigured_handler(capabilities),
    )
    server = create_execution_worker_server(
        worker,
        host=args.host,
        port=args.port,
        auth_token=token,
    )
    def stop(_signum: int, _frame: object) -> None:
        server.shutdown()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
