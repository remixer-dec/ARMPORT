"""Compatibility import for historical scripts; use sr_range_optimizer."""
from . import sr_range_optimizer as _implementation


def __getattr__(name):
    current = name.replace('peephole', 'range_optimizer').replace('Peephole', 'RangeOptimizer')
    current = current.replace('PEEPHOLE', 'RANGE_OPTIMIZER')
    return getattr(_implementation, current)


__all__ = [name.replace('range_optimizer', 'peephole').replace('RangeOptimizer', 'Peephole')
           .replace('RANGE_OPTIMIZER', 'PEEPHOLE')
           for name in vars(_implementation) if not name.startswith('_')]
