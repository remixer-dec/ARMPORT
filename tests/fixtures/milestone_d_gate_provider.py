"""Deterministic model stand-in for the Android exit-gate fixture."""

from __future__ import annotations

import json
import sys


request = json.load(sys.stdin)
packet = request.get("function", {})
symbol = packet.get("symbol")
if request.get("task") != "translate_function":
    response = {
        "status": "failed",
        "reason": f"unexpected task {request.get('task')}",
    }
elif symbol == "add_one":
    response = {
        "status": "translated",
        "analysis": {
            "function_kind": "scalar_arithmetic",
            "argument_roles": {"r0": "signed_integer"},
            "control_flow_changes": [],
            "layout_facts_used": [],
            "assumptions": [],
        },
        "assembly": (
            ".text\n.p2align 2\n.global add_one\n.type add_one, %function\n"
            "add_one:\n    add w0, w0, #1\n    ret\n"
            ".size add_one, .-add_one\n"
        ),
        "model_metadata": {"fixture": "milestone_d_gate"},
    }
elif symbol == "armport_gate_init":
    response = {
        "status": "translated",
        "analysis": {
            "function_kind": "initializer",
            "argument_roles": {},
            "control_flow_changes": [],
            "layout_facts_used": [],
            "assumptions": [],
        },
        "assembly": (
            ".text\n.p2align 2\n.global armport_gate_init\n"
            ".hidden armport_gate_init\n"
            ".type armport_gate_init, %function\n"
            "armport_gate_init:\n    ret\n"
            ".size armport_gate_init, .-armport_gate_init\n"
        ),
        "model_metadata": {"fixture": "milestone_d_gate"},
    }
else:
    response = {
        "status": "failed",
        "reason": f"unsupported fixture symbol {symbol}",
    }

print(json.dumps(response))
