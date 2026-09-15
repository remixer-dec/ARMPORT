"""Small backend-neutral proof and exact-source-set predicates."""

from __future__ import annotations

from collections.abc import Hashable, Iterable


def promotion_proof_is_complete(
    *,
    passing_witnesses: Iterable[object],
    satisfied_obligations: Iterable[Hashable],
    required_obligations: Iterable[Hashable],
    detected_mutation_classes: Iterable[Hashable],
    required_mutation_classes: Iterable[Hashable],
    opaque_dependencies: Iterable[object],
    dependencies: Iterable[Hashable],
    promoted_dependencies: Iterable[Hashable],
) -> bool:
    """Return whether one already-bound promotion proof is complete."""

    witnesses = tuple(passing_witnesses)
    return (
        bool(witnesses)
        and set(satisfied_obligations) == set(required_obligations)
        and set(required_mutation_classes) <= set(detected_mutation_classes)
        and not tuple(opaque_dependencies)
        and set(dependencies) <= set(promoted_dependencies)
    )


def measure_exact_source_gate(
    *,
    predeclared_source_sets: Iterable[Iterable[Hashable]],
    promoted_source_sets: Iterable[Iterable[Hashable]],
) -> tuple[int, int]:
    """Return promoted and predeclared source cardinalities, counting overlaps once."""

    denominator = {
        item for source_set in predeclared_source_sets for item in source_set
    }
    numerator = {item for source_set in promoted_source_sets for item in source_set}
    if not numerator <= denominator:
        raise ValueError("promoted source set is outside the predeclared source set")
    return len(numerator), len(denominator)
