#!/usr/bin/env python3
"""Resume a predeclared LIVE workflow stage with automatic tracker updates."""
import argparse
import json
import subprocess
from pathlib import Path

from armport.workflow_progress import WorkflowProgress


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--stage')
    parser.add_argument('--init-campaign',help='declare a new aggregate parent workflow; do not execute')
    parser.add_argument('--declare-stage',action='append',default=[])
    parser.add_argument('command',nargs=argparse.REMAINDER)
    args=parser.parse_args()
    command=args.command[1:] if args.command[:1]==['--'] else args.command
    if args.init_campaign:
        if args.state.exists() or args.stage or command or not args.declare_stage:
            parser.error('initialization requires a fresh state and declared stages only')
        workflow=WorkflowProgress(args.state,campaign=args.init_campaign,stages=args.declare_stage,
                                  aggregate_progress=True)
        workflow._write('Awaiting '+workflow.stages[0])
        return
    if args.declare_stage or not args.stage:
        parser.error('--stage required for execution; declarations require --init-campaign')
    if not command:parser.error('stage command required')
    state=json.loads(args.state.read_text())
    workflow=WorkflowProgress(args.state,campaign=state['campaign'],stages=state['stages'],
        completed=state['completed_stages'],weights=state.get('weights'),
        aggregate_progress=state.get('aggregate_progress',False))
    with workflow.stage(args.stage):subprocess.run(command,check=True)


if __name__=='__main__':main()
