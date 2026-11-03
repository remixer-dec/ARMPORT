#!/usr/bin/env python3
"""Fail closed unless an ARM64 APK build has current full source qualification."""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path


# Per-library stages come from the qualified configuration's libraries.
LIBRARY_STAGES = ("target-", "coverage-", "b2-")
SHARED_STAGES = {
    "affected-plan",
    "static-admission",
    "canary-forward",
    "canary-forward-gate",
    "canary-replay",
    "canary-replay-gate",
    "campaign-forward",
    "campaign-forward-gate",
    "campaign-replay",
    "campaign-replay-gate",
}


def required_stages(config: dict) -> set[str]:
    libraries = config.get("libraries")
    names = [row.get("name") for row in libraries] if isinstance(libraries, list) else []
    if not names or not all(isinstance(name, str) and name for name in names):
        raise ValueError("qualification config declares no libraries")
    return SHARED_STAGES | {prefix + name for name in names for prefix in LIBRARY_STAGES}


GATES = (
    "canary-forward-gate.json",
    "canary-replay-gate.json",
    "campaign-forward-gate.json",
    "campaign-replay-gate.json",
)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"missing or invalid qualification artifact: {path.name}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"invalid qualification artifact: {path.name}")
    return value


QUALIFICATION_DRIVERS = (
    'sr_performance_pipeline.py', 'sr_fp_status_batching_construct.py',
    'sr_fp_status_qualify.py', 'sr_function_pilot_plan.py',
    'sr_structural_verify.py', 'sr_function_target_link.py',
    'sr_function_coverage_build.py', 'sr_function_pilot_run.py',
    'sr_function_campaign_gate.py',
)


def qualification_python_inputs(root: Path) -> set[Path]:
    """Follow the region-v2 producers and verifiers, including nested imports.

    Mod compilation/publication does not produce qualified game instructions.
    Unknown loaders or unresolved local imports retain the whole-tree boundary.
    importlib.metadata.version reads package versions; it cannot load a local
    translator module and is the only admitted importlib operation here.
    """
    package, scripts = root/'src/armport', root/'tools'
    pending = [scripts/name for name in QUALIFICATION_DRIVERS]
    paths = set()

    def module(name, *, required=True):
        if name == 'armport' or name.startswith('armport.'):
            path = package.joinpath(*name.split('.')[1:])
            path = path/'__init__.py' if path.is_dir() else path.with_suffix('.py')
            if not path.is_file():
                if required:
                    raise ValueError('unresolved qualification import')
                return
            pending.append(path)
            if name != 'armport':
                module(name.rpartition('.')[0])
        elif '.' not in name and (scripts/(name+'.py')).is_file():
            pending.append(scripts/(name+'.py'))

    try:
        module('armport')
        while pending:
            path = pending.pop()
            if path in paths:
                continue
            paths.add(path)
            tree = ast.parse(path.read_text(), filename=str(path))
            parents = {id(child): parent for parent in ast.walk(tree)
                       for child in ast.iter_child_nodes(parent)}
            if package in path.parents:
                parts = list(path.relative_to(package).with_suffix('').parts)
                namespace = ['armport', *parts[:-1]]
            else:
                namespace = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in ('__import__', 'eval', 'exec'):
                    raise ValueError('dynamic qualification dependency')
                if isinstance(node, ast.Name) and node.id == 'importlib':
                    outer = node
                    while isinstance(parents.get(id(outer)), ast.Attribute):
                        outer = parents[id(outer)]
                    if (ast.unparse(outer) not in ('importlib.metadata.version',
                                                 'importlib.metadata.PackageNotFoundError')
                            or not isinstance(outer.ctx, ast.Load)):
                        raise ValueError('dynamic qualification loader')
                if isinstance(node, ast.Attribute) and node.attr in (
                        '__import__', 'import_module', 'exec_module', 'run_module', 'run_path'):
                    raise ValueError('dynamic qualification loader')
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in ('builtins', 'runpy') or (
                                alias.name.startswith('importlib') and
                                (alias.name != 'importlib.metadata' or alias.asname)):
                            raise ValueError('dynamic qualification import')
                        module(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        if node.level > len(namespace):
                            raise ValueError('unresolved qualification import')
                        prefix = namespace[:len(namespace)-node.level+1]
                        name = '.'.join([*prefix, *([node.module] if node.module else [])])
                    else:
                        name = node.module or ''
                    if name in ('builtins', 'runpy') or name.startswith('importlib'):
                        raise ValueError('dynamic qualification import')
                    module(name)
                    for alias in node.names:
                        if alias.name != '*':
                            module(name+'.'+alias.name, required=False)
        return paths
    except (OSError, ValueError, SyntaxError):
        return {p for p in package.rglob('*.py') if p.is_file()} | {
            p for p in scripts.glob('sr_*.py') if p.is_file()}


def translator_inputs(root: Path):
    yield from sorted(qualification_python_inputs(root))
    for path in (root / "src/armport").rglob("*"):
        if path.is_file() and path.suffix in {".c", ".h", ".S"}:
            yield path
    for directory in ('sr_runtime', 'sr_function', 'sr_vectors', 'sr_form_exec', 'sr_prepare'):
        for path in (root / 'native' / directory).rglob('*'):
            if path.is_file() and path.suffix in {'.c', '.cpp', '.h', '.hpp', '.S'}:
                yield path


def validate(run: Path, source_root: Path) -> tuple[int, int]:
    status_path = run / "qualification-status.json"
    status = read_json(status_path)
    config = read_json(run / "qualification-config.json")
    required = required_stages(config)
    completed = status.get("completed")
    if (status.get("decision") != "PASS" or status.get("through") != "campaign"
            or not isinstance(completed, list) or set(completed) != required
            or status.get("failed_gate") is not None):
        raise ValueError(f"qualification must be a complete {len(required)}-stage campaign PASS")

    if config.get("engine_lowering") != "region-v2" or config.get("progress_through") != "campaign":
        raise ValueError("qualification does not cover the current region-v2 campaign contract")

    expected_by_scope = {}
    for name in GATES:
        gate = read_json(run / name)
        exact = gate.get("exact_pc")
        if (gate.get("decision") != "PASS" or gate.get("fresh_replay") not in {"PASS", "NOT_RUN"}
                or not isinstance(exact, dict)):
            raise ValueError(f"qualification gate failed: {name}")
        numerator, denominator = exact.get("numerator"), exact.get("denominator")
        if (type(numerator) is not int or type(denominator) is not int
                or denominator <= 0 or numerator != denominator):
            raise ValueError(f"qualification exact-PC gate is incomplete: {name}")
        if name.endswith("forward-gate.json") and gate.get("fresh_replay") != "NOT_RUN":
            raise ValueError(f"unexpected forward gate state: {name}")
        if name.endswith("replay-gate.json") and gate.get("fresh_replay") != "PASS":
            raise ValueError(f"replay qualification is missing: {name}")
        scope = "canary" if name.startswith("canary-") else "campaign"
        previous = expected_by_scope.setdefault(scope, denominator)
        if denominator != previous:
            raise ValueError(f"qualification exact-PC scope differs between {scope} gates")

    qualified_at = status_path.stat().st_mtime
    stale = [p for p in translator_inputs(source_root) if p.stat().st_mtime > qualified_at]
    if stale:
        labels = ", ".join(str(p.relative_to(source_root)) for p in sorted(stale)[:4])
        extra = " ..." if len(stale) > 4 else ""
        raise ValueError(f"translator/runtime source changed after qualification: {labels}{extra}")
    campaign = read_json(run / "campaign-replay-gate.json")["exact_pc"]
    return campaign["numerator"], campaign["denominator"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        numerator, denominator = validate(args.run.resolve(), args.source_root.resolve())
    except ValueError as exc:
        print(f"ARM64_BUILD_QUALIFICATION: REJECTED: {exc}", file=sys.stderr)
        return 2
    print(f"ARM64_BUILD_QUALIFICATION: PASS campaign exact-PC={numerator}/{denominator}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
