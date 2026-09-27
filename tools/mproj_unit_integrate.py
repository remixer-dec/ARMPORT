#!/usr/bin/env python3
"""Fail-closed orchestration entry point for Mproj unit integration."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from armport.mproj_integration_contracts import MprojIntegrationContractError
from armport.mproj_bridge import MprojCacheError
from armport.mproj_integration_reporting import (
    load_integration_state,
    plan_validation_progress_callback,
    render_model_status,
)
from armport.mproj_integration_scheduler import InsufficientIntegrationMemory
from armport.mproj_unit_integration import (
    IntegrationConfigurationError,
    IntegrationGateBlocked,
    StaleIntegrationCheckpoint,
    UnsafeIntegrationPath,
    build_freeze_plan,
    compact_plan,
    execute_integration_accept,
    execute_integration_run,
    load_integration_config,
)
from armport.mproj_integration_stages import IntegrationToolFailure
from armport.progress_reporting import ProgressReporter


EXIT_INVALID_STATE = 3
EXIT_CONFIGURATION = 2
EXIT_UNSAFE_PATH = 4
EXIT_STALE_CHECKPOINT = 5
EXIT_FAILED_GATE = 6
EXIT_INSUFFICIENT_RESOURCES = 7
EXIT_INFRASTRUCTURE = 8
EXIT_TOOL_FAILURE = 9


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    plan = subparsers.add_parser("plan", help="validate and preview with zero writes")
    plan.add_argument("config", type=Path)
    run = subparsers.add_parser("run", help="execute or resume fail-closed stages")
    run.add_argument("config", type=Path)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--through", choices=("canary", "campaign"), default="canary")
    status = subparsers.add_parser(
        "status",
        help="read one bounded integration state without scanning artifacts",
    )
    status.add_argument("--state", type=Path, required=True)
    status.add_argument("--format", choices=("model",), default="model")
    status.add_argument("--reason-limit", type=int, default=5)
    accept = subparsers.add_parser(
        "accept", help="create a new identity-bound accepted ledger"
    )
    accept.add_argument("config", type=Path)
    accept.add_argument("--state", type=Path, required=True)
    accept.add_argument("--expect-state-id", required=True)
    accept.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    values = list(sys.argv[1:] if argv is None else argv)
    if values and values[0] not in {"plan", "run", "status", "accept", "-h", "--help"}:
        values.insert(0, "plan")
    args = _parser().parse_args(values)
    if args.command == "status" and args.reason_limit < 0:
        print(
            "stage=status status=failed reason=INVALID_REASON_LIMIT decision=STOP",
            file=sys.stderr,
        )
        return EXIT_INVALID_STATE
    if args.command == "status":
        try:
            state = load_integration_state(args.state)
            summary = render_model_status(state, reason_limit=args.reason_limit)
        except (OSError, TypeError, ValueError):
            print(
                "stage=status status=failed reason=INVALID_STATE decision=STOP",
                file=sys.stderr,
            )
            return EXIT_INVALID_STATE
        print(summary)
        return 0
    try:
        config = load_integration_config(args.config)
        if args.command == "plan":
            remote = ProgressReporter(script_name="mproj-unit-integrate")
            remote.report(
                stage="plan",
                phase="load-frozen-inputs",
                progress=0,
                cpus_active=1,
                cpus_total=1,
                total_progress_all_tasks=0,
            )
            callback = plan_validation_progress_callback(
                remote,
                interval_seconds=float(config.group("reporting")["progress_seconds"]),
                stable_progress=True,
            )
            plan_result = build_freeze_plan(config, progress_callback=callback)
            remote.report(
                stage="plan",
                phase="complete",
                progress=100,
                cpus_active=0,
                cpus_total=1,
                total_progress_all_tasks=100,
            )
            print(compact_plan(config, plan_result))
        elif args.command == "run":
            execute_integration_run(
                config, output=args.output, through=args.through
            )
        elif args.command == "accept":
            result = execute_integration_accept(
                config,
                state_path=args.state,
                expected_state_id=args.expect_state_id,
                output=args.output,
            )
            print(f"stage={result.stage} status=passed decision=CONTINUE")
        else:
            raise AssertionError("unknown integration command")
    except IntegrationConfigurationError:
        print(
            "stage=integration status=failed reason=INVALID_CONFIG decision=STOP",
            file=sys.stderr,
        )
        return EXIT_CONFIGURATION
    except UnsafeIntegrationPath:
        print(
            "stage=integration status=failed reason=UNSAFE_PATH decision=STOP",
            file=sys.stderr,
        )
        return EXIT_UNSAFE_PATH
    except StaleIntegrationCheckpoint:
        print(
            "stage=integration status=failed reason=STALE_CHECKPOINT decision=STOP",
            file=sys.stderr,
        )
        return EXIT_STALE_CHECKPOINT
    except IntegrationGateBlocked as error:
        print(
            f"stage={error.stage} status=blocked reason=FAILED_GATE decision=STOP",
            file=sys.stderr,
        )
        return EXIT_FAILED_GATE
    except InsufficientIntegrationMemory:
        print(
            "stage=integration status=failed reason=INSUFFICIENT_MEMORY decision=STOP",
            file=sys.stderr,
        )
        return EXIT_INSUFFICIENT_RESOURCES
    except IntegrationToolFailure as error:
        code = EXIT_INFRASTRUCTURE if error.reason == "INFRASTRUCTURE_INTERRUPTED" else EXIT_TOOL_FAILURE
        print(
            f"stage=integration status=failed reason={error.reason} decision=STOP",
            file=sys.stderr,
        )
        return code
    except (
        MprojCacheError,
        MprojIntegrationContractError,
        OSError,
        TypeError,
        ValueError,
    ):
        print(
            "stage=integration status=failed reason=INVALID_ARTIFACT decision=STOP",
            file=sys.stderr,
        )
        return EXIT_FAILED_GATE
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
