"""Compatibility import for historical scripts; use sr_range_optimizer_gate."""
from .sr_range_optimizer_gate import run_range_optimizer_emission_gate

run_peephole_emission_gate = run_range_optimizer_emission_gate
