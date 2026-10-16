#!/usr/bin/env python3
"""Recompute L5/L6 trace parity after complete same-build product capture.

L6 A-tier publication remains a separate canonical coverage operation. This
tool never declares an RC from a runtime or trace report alone.
"""
import argparse
from pathlib import Path

from armport.io import read_json, write_json
from armport.sr_live_parity import check_runtime
from armport.sr_replay import compare_traces
from armport.workflow_progress import WorkflowProgress


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--card', choices=('L5', 'L6'), required=True)
    p.add_argument('--build-id', required=True)
    for name in ('installed', 'capture', 'scenes', 'plan', 'reference', 'candidate', 'context', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--output-mask', type=Path)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    workflow = WorkflowProgress(args.output/'progress-context.json', campaign=args.card+' runtime parity',
                                stages=('Product runtime evidence', 'Independent trace comparison'))
    try:
        with workflow.stage('Product runtime evidence'):
            report = check_runtime(args.card, args.build_id, read_json(args.installed),
                                   read_json(args.capture), read_json(args.scenes))
            write_json(args.output/'runtime-gate.json', report)
            if report['decision'] != 'PASS':
                raise ValueError(','.join(report['reason_codes']))
        with workflow.stage('Independent trace comparison'):
            parity = compare_traces(args.plan, args.reference, args.candidate,
                                    context_path=args.context, require_context=True,
                                    output_mask_path=args.output_mask)
            write_json(args.output/'trace-parity.json', parity)
            if parity['decision'] != 'PASS':
                raise ValueError('UNEXPLAINED_TRACE_DIVERGENCE')
        write_json(args.output/'checkpoint.json', dict(card=args.card, build_id=args.build_id,
            status='RUNTIME_AND_TRACE_PASS', a_tier='NOT_PROVIDED', release_candidate='NOT_DECLARED',
            artifact_binding='PENDING_PRODUCT_DIAGNOSTIC_SCENARIO_BINDING', card_complete=False))
        print(args.card+' runtime_trace=PASS card_complete=false A_tier=NOT_PROVIDED RC=NOT_DECLARED')
        return 0
    except Exception as exc:
        write_json(args.output/'checkpoint.json', dict(card=args.card, status='FAILED', reason=str(exc),
                                                     card_complete=False, release_candidate='NOT_DECLARED'))
        print(args.card+' runtime_trace=FAIL reason='+str(exc))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
