"""PYTHONPATH=src python3 -m tools.coverage_funnel --help"""

import argparse
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from armport.io import read_json, write_json, write_gzip_jsonl
from armport.errors import ArmportError
from armport.progress_reporting import ProgressReporter

from .accounting import STAGES, analyze, combine, report_records
from .artifacts import candidate_records, freeze_config, load_survey, validate_manifest, require_unchanged
from .planning import build_proposal, dependency_records, shape_records


_DEFAULT_WORKERS = min(7, os.cpu_count() or 1)
_STAGE_RE = re.compile(r"\bstage=(\d+)/(\d+)\b")


def _clean(text):
    return re.sub(r"(?i)\b[0-9a-f]{64}\b", "<identity omitted>", text)


def render(report):
    lines = []
    for stage in STAGES:
        item = report["stages"][stage]
        value = item["eligible_marginal_exact_pcs"]
        lines.append(f"{stage}={'unmeasured' if value is None else value}")
    reasons = {}
    for library in report["libraries"]:
        for transition in library["transitions"]:
            for reason, count in transition.get("primary_reasons", {}).items():
                reasons[reason] = reasons.get(reason, 0) + count
    dominant = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))[:5]
    lines.append("reasons=" + (",".join(f"{reason}:{count}" for reason, count in dominant) or "none"))
    classifications = [
        library.get("diagnostics", {}).get("classification_coverage")
        for library in report["libraries"]
    ]
    if classifications and all(classifications):
        classified = sum(item["classified_exact_pcs"] for item in classifications)
        uncovered = sum(item["uncovered_exact_pcs"] for item in classifications)
        status = (
            "MEETS_TARGET"
            if all(item["status"] == "MEETS_TARGET" for item in classifications)
            else "BELOW_TARGET"
        )
        lines.append(
            f"classification_exact_pcs={classified}/{uncovered}"
            f" classification_status={status}"
        )
    lines.append(f"readiness={report['readiness']} campaign=NOT_RUN")
    return _clean(" ".join(lines))


def _add_remote_progress_option(command):
    command.add_argument(
        "--remote-progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="mirror progress to LOG_SERVER/defaults (default: enabled)",
    )


def _make_remote_progress(enabled: bool, *, started_at: float):
    if not enabled:
        return None
    try:
        return ProgressReporter(
            script_name="coverage-funnel",
            started_at=started_at,
        )
    except Exception:
        # Remote reporting is ancillary. A malformed local environment must
        # not prevent the funnel from validating or publishing its result.
        return None


class _FunnelRemoteProgress:
    """Rate-limit funnel updates while preserving the shared remote contract."""

    def __init__(self, reporter, *, library_count: int, workers: int,
                 started_at: float, interval_seconds: float = 10.0):
        self.reporter = reporter
        self.library_count = max(1, library_count)
        self.workers = max(1, workers)
        self.started_at = started_at
        self.interval_seconds = max(0.0, interval_seconds)
        self.phase = None
        self.phase_started = started_at
        self.last_sent = None

    @staticmethod
    def _fraction(completed: int, total: int) -> float:
        if total <= 0:
            return 1.0
        return min(1.0, max(0.0, completed / total))

    def _overall_fraction(self, library_index: int, phase: str,
                         phase_fraction: float) -> float:
        match = _STAGE_RE.search(phase)
        if match is None:
            library_fraction = phase_fraction
        else:
            stage_number = max(1, int(match.group(1)))
            stage_total = max(stage_number, int(match.group(2)))
            library_fraction = (
                (stage_number - 1 + phase_fraction) / stage_total
            )
        return min(
            1.0,
            max(0.0, (max(0, library_index) + library_fraction) / self.library_count),
        )

    def __call__(self, library_index: int, phase: str,
                 completed: int, total: int) -> None:
        if self.reporter is None:
            return
        now = time.monotonic()
        if phase != self.phase:
            self.phase = phase
            self.phase_started = now
            self.last_sent = None
        phase_fraction = self._fraction(completed, total)
        if (
            self.last_sent is not None
            and completed < total
            and now - self.last_sent < self.interval_seconds
        ):
            return
        eta = None
        phase_elapsed = now - self.phase_started
        if 0.0 < phase_fraction < 1.0 and phase_elapsed > 0:
            eta = phase_elapsed * (1.0 - phase_fraction) / phase_fraction
        try:
            sent = self.reporter.report(
                stage="coverage-funnel",
                phase=phase,
                progress=phase_fraction * 100.0,
                uptime=now - self.started_at,
                eta=eta,
                cpus_active=self.workers,
                cpus_total=self.workers,
                total_progress_all_tasks=(
                    self._overall_fraction(library_index, phase, phase_fraction)
                    * 100.0
                ),
            )
        except Exception:
            sent = False
        self.last_sent = now
        if not sent:
            # ProgressReporter already disables itself after a failed health or
            # progress request. Dropping the reference avoids needless calls
            # for callback implementations with the same best-effort contract.
            self.reporter = None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("freeze", help="pin existing artifacts without executing or rewriting them")
    freeze.add_argument("config", type=Path)
    freeze.add_argument("--output", type=Path, required=True, help="new directory for inputs.json")
    _add_remote_progress_option(freeze)
    report = commands.add_parser("report", help="validate inputs and write exact funnel/loss/proposal artifacts")
    report.add_argument("manifest", type=Path)
    report.add_argument("--output", type=Path, required=True, help="new report directory")
    report.add_argument("--workers", type=int, default=_DEFAULT_WORKERS,
                        help=f"worker processes (default: {_DEFAULT_WORKERS})")
    report.add_argument("--human", action="store_true",
                        help="show tqdm progress bars on stderr")
    _add_remote_progress_option(report)
    propose = commands.add_parser("propose", help="survey and gate a static proposal; stop at the first failed gate")
    propose.add_argument("manifest", type=Path)
    propose.add_argument("--output", type=Path, required=True, help="new proposal directory")
    propose.add_argument("--workers", type=int, default=_DEFAULT_WORKERS,
                         help=f"worker processes (default: {_DEFAULT_WORKERS})")
    propose.add_argument("--human", action="store_true",
                         help="show tqdm progress bars on stderr")
    _add_remote_progress_option(propose)
    args = parser.parse_args(argv)
    if args.command != "freeze" and args.workers < 1:
        parser.error("workers must be positive")
    output = args.output.resolve()
    if output.exists():
        parser.error("output directory already exists; choose a new namespace")
    staging = None
    process_started = time.monotonic()
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".coverage-funnel-", dir=output.parent))
        if args.command == "freeze":
            remote = _FunnelRemoteProgress(
                _make_remote_progress(args.remote_progress, started_at=process_started),
                library_count=1,
                workers=1,
                started_at=process_started,
            )
            remote(0, "freeze", 0, 1)
            manifest = freeze_config(args.config.resolve())
            write_json(staging / "inputs.json", manifest)
            message = f"frozen_libraries={len(manifest['libraries'])} decision=INPUTS_PINNED campaign=NOT_RUN"
            result = 0
        else:
            manifest = read_json(args.manifest)
            stamps = validate_manifest(manifest)
            remote = _FunnelRemoteProgress(
                _make_remote_progress(args.remote_progress, started_at=process_started),
                library_count=len(manifest["libraries"]),
                workers=args.workers,
                started_at=process_started,
            )
            reports = []
            proposal = None
            for i, item in enumerate(manifest["libraries"]):
                remote(i, f"{item['library']}: starting", 0, 1)
                survey, units, labels, anchors = load_survey(
                    item, workers=args.workers, progress=True, human=args.human,
                    remote_callback=lambda phase, completed, total, index=i: remote(
                        index, phase, completed, total
                    ))
                summary, marginal = analyze(survey)
                directory = staging / f"library-{i}"
                write_gzip_jsonl(directory / "candidates.jsonl.gz", candidate_records(survey))
                write_gzip_jsonl(directory / "losses.jsonl.gz", report_records(survey, marginal))
                write_gzip_jsonl(directory / "shapes.jsonl.gz", shape_records(survey))
                repair_classes = tuple(dependency_records(survey))
                summary["repair_classes"] = list(repair_classes)
                reports.append(summary)
                write_gzip_jsonl(directory / "dependencies.jsonl.gz", repair_classes)
                if args.command == "propose":
                    artifact = item["artifacts"].get("cost_snapshot")
                    proposal, priority = build_proposal(
                        survey, units=units, labels=labels, options=item.get("proposal", {}),
                        cost_snapshot=read_json(Path(artifact["path"])) if artifact else None)
                    summary["proposal"] = proposal
                    write_json(directory / "proposal.json", proposal)
                    if priority is not None:
                        write_json(directory / "proposed-priority-plan.json", priority)
                        selected_ids = {r["unit_id"] for r in priority["selections"]}
                        proposed_units = tuple(u for u in units if u.unit_id in selected_ids)
                        from armport.mproj_verification_builder import _unit_anchor_ids
                        write_gzip_jsonl(directory / "proposed-units.jsonl.gz",
                                         (u.as_record() for u in proposed_units))
                        write_gzip_jsonl(directory / "proposed-anchors.jsonl.gz",
                                         (anchors[key].as_record() for key in sorted(_unit_anchor_ids(proposed_units))))
                    if proposal["decision"] == "STOP":
                        break
                remote(i, f"{item['library']}: complete", 1, 1)
            # Detect concurrent input mutation before publishing a coherent package.
            require_unchanged(stamps)
            combined = combine(reports)
            combined["unprocessed_libraries"] = len(manifest["libraries"]) - len(reports)
            combined["aggregate_scope"] = "processed_libraries"
            if combined["unprocessed_libraries"]:
                combined["readiness"] = "INCOMPLETE"
            write_json(staging / "funnel-report.json", combined)
            write_json(staging / "inputs.json", manifest)
            message = render(combined)
            result = 0 if combined["readiness"] == "ACCOUNTED" else 2
            if proposal is not None:
                count = proposal["selected_exact_pcs"]
                if count is None:
                    count = proposal["known_executable_marginal_exact_pcs"]
                message += (f" proposal_gate={proposal['gate']}"
                            f" exact_pcs={count}/{proposal['minimum_marginal_exact_pcs']}"
                            f" decision={proposal['decision']}")
                result = 0 if proposal["decision"] == "PROPOSED" else 2
        if args.command == "freeze":
            remote(0, "complete", 1, 1)
        elif len(reports) == len(manifest["libraries"]):
            remote(len(reports) - 1, "complete", 1, 1)
        elif reports:
            remote(len(reports) - 1, "stopped", 1, 1)
        # Reserve the destination atomically so another process cannot be overwritten.
        output.mkdir()
        try:
            os.replace(staging, output)
        except BaseException:
            output.rmdir()
            raise
        staging = None
        print(message)
        return result
    except (ArmportError, ValueError, KeyError, TypeError, OSError, ImportError) as error:
        # Input/plan failures stop immediately. Arbitrary artifact text and full
        # machine identities never become an unbounded diagnostic dump.
        print("decision=STOP " + _clean(str(error).splitlines()[0])[:240], file=sys.stderr)
        return 1
    finally:
        if staging is not None:
            shutil.rmtree(staging)


if __name__ == "__main__":
    raise SystemExit(main())
