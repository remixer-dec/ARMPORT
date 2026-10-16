#!/usr/bin/env python3
"""Compatibility entrypoint; use tools/sr_range_optimizer_gate.py."""
if __package__:
    from .sr_range_optimizer_gate import main
else:
    from sr_range_optimizer_gate import main

if __name__ == '__main__':
    raise SystemExit(main())
