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
    parser.add_argument('--stage',required=True)
    parser.add_argument('command',nargs=argparse.REMAINDER)
    args=parser.parse_args()
    command=args.command[1:] if args.command[:1]==['--'] else args.command
    if not command:parser.error('stage command required')
    state=json.loads(args.state.read_text())
    workflow=WorkflowProgress(args.state,campaign=state['campaign'],stages=state['stages'],
        completed=state['completed_stages'])
    with workflow.stage(args.stage):subprocess.run(command,check=True)


if __name__=='__main__':main()
