"""Deterministic whole-function ordering from an emission-bound profile.

Only object order changes. Entry stubs and every instruction within an owner
retain their order; the normal final link regenerates address-dependent maps.
The existing emission identity binds the profile, and the link-kit identity
binds the resulting layout. No additional nested identities are introduced.
"""
from collections.abc import Mapping
from pathlib import Path

from .errors import InputError


def order_function_objects(objects: list[Path], profile: Mapping, *, source_digest: str):
    def reject(reason):
        raise InputError('SR_FUNCTION_LAYOUT: '+reason)

    if (not isinstance(profile, Mapping) or profile.get('schema') != 'armport_sr_function_layout_v1'
            or not source_digest or profile.get('source_digest') != source_digest):
        reject('profile is not bound to this emission')
    by_name = {path.stem: path for path in objects}
    if len(by_name) != len(objects):
        reject('duplicate object symbols')
    hotness, edges = profile.get('hotness'), profile.get('edges', [])
    if not isinstance(hotness, dict) or not hotness or not isinstance(edges, list):
        reject('hotness mapping and edge list required')
    if any(name not in by_name or type(weight) is not int or weight < 0
           for name, weight in hotness.items()):
        reject('invalid function hotness')
    weights = {name: hotness.get(name, 0) for name in by_name}
    affinities = {}
    for edge in edges:
        if (not isinstance(edge, dict) or edge.get('caller') not in by_name
                or edge.get('callee') not in by_name
                or type(edge.get('weight')) is not int or edge['weight'] < 0):
            reject('invalid call edge')
        left, right = edge['caller'], edge['callee']
        if left != right and edge['weight'] and weights[left] and weights[right]:
            pair = tuple(sorted((left, right)))
            affinities[pair] = affinities.get(pair, 0)+edge['weight']
    # Merge only chain ends. Endpoint indexes avoid repeatedly scanning all
    # functions or moving growing lists while considering sampled call edges.
    parent = {name: name for name in by_name}
    ends = {name: (name, name) for name in by_name}
    neighbors = {name: [] for name in by_name}

    def root(name):
        while parent[name] != name:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    for (left, right), weight in sorted(affinities.items(), key=lambda item: (-item[1], item[0])):
        a, b = root(left), root(right)
        if a == b or left not in ends[a] or right not in ends[b]:
            continue
        neighbors[left].append(right)
        neighbors[right].append(left)
        outer_a = ends[a][1] if ends[a][0] == left else ends[a][0]
        outer_b = ends[b][1] if ends[b][0] == right else ends[b][0]
        parent[b] = a
        ends[a] = (outer_a, outer_b)
        del ends[b]
    chains = []
    for first, last in ends.values():
        # Deterministic orientation favors entering the hotter endpoint.
        start = min((first, last), key=lambda name: (-weights[name], name))
        chain, previous, current = [], None, start
        while current is not None:
            chain.append(current)
            following = next((name for name in neighbors[current] if name != previous), None)
            previous, current = current, following
        chains.append(chain)
    chains.sort(key=lambda chain: (-sum(weights[name] for name in chain), tuple(chain)))
    ordered = [by_name[name] for chain in chains for name in chain]
    if len(ordered) != len(objects) or set(ordered) != set(objects):
        reject('object permutation differs')
    return ordered
