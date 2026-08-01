"""Command-provider fixture used by the CLI acceptance test."""

from __future__ import annotations

import json
import sys

request = json.load(sys.stdin)
if request.get("task") != "translate_function":
    print(
        json.dumps(
            {
                "status": "failed",
                "reason": f"unexpected task {request.get('task')}",
            }
        )
    )
    raise SystemExit(0)

print(
    json.dumps(
        {
            "status": "translated",
            "analysis": {
                "function_kind": "scalar_arithmetic",
                "argument_roles": {"r0": "signed_integer"},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": (
                ".text\n.p2align 2\n.global add_one\n.hidden add_one\n"
                ".type add_one, %function\nadd_one:\n"
                "    add w0, w0, #1\n    ret\n"
                ".size add_one, .-add_one\n"
            ),
            "model_metadata": {"fixture": True},
        }
    )
)
