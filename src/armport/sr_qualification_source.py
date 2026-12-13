"""Content binding for the qualified translator and native runtime."""

from __future__ import annotations

import ast
from pathlib import Path

from .errors import InputError
from .io import read_json, sha256_file, stable_digest

SOURCE_ROOT = Path(__file__).resolve().parents[2]


def construction_config(root: Path) -> Path:
    legacy = root / "construction-config.json"
    return legacy if legacy.is_file() else root / "qualification-config.json"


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


def _source_hashes(root: Path) -> dict[str, str]:
    return {path.relative_to(root).as_posix(): sha256_file(path) for path in translator_inputs(root)}


def translator_digest(root: Path = SOURCE_ROOT) -> str:
    return stable_digest(_source_hashes(root))


AMENDMENT_ENV = 'ARMPORT_QUALIFICATION_AMENDMENT'


def _amendment_matches(expected: str, root: Path) -> bool:
    """Accept a user-approved amendment record passed through AMENDMENT_ENV.

    The record lists the qualified hash of each changed source file.
    Substituting those hashes into the current sources must reproduce the
    qualified digest exactly, so every unlisted input is unchanged. A record
    for another qualification is ignored; a malformed one fails closed.
    """
    import os
    configured = os.environ.get(AMENDMENT_ENV)
    if not configured or not Path(configured).is_file():
        return False
    record = read_json(Path(configured))
    if record.get('qualified_digest') != expected:
        return False
    files = record.get('files')
    if (record.get('schema') != 'sr-verifier-amendment-v1'
            or not isinstance(files, dict) or not files):
        raise InputError("qualification amendment is invalid")
    hashes = _source_hashes(root)
    if not set(files) <= set(hashes):
        raise InputError("qualification amendment names an unbound source")
    return stable_digest({**hashes, **files}) == expected


def require_translator_digest(expected: object, root: Path = SOURCE_ROOT) -> str:
    if not isinstance(expected, str) or not expected:
        raise InputError("qualification is missing the translator/runtime source binding")
    if translator_digest(root) != expected and not _amendment_matches(expected, root):
        raise InputError("translator/runtime source changed after qualification")
    return expected


def require_current_baseline(config):
    if 'qualification_result' in config:
        raise InputError('SR_FP_CONSTRUCT: qualification_result is unsupported; provide the current A9 F-tier')
    try:
        f_tier = Path(config['f_tier'])
        baseline = read_json(f_tier.parent / 'sr-a9-summary.json')
        artifacts = baseline.get('artifacts') or {}
        censuses = {row['name']: sha256_file(Path(row['census'])) for row in config['libraries']}
        if (baseline.get('decision') == 'PASS'
                and baseline.get('gate') == 'sr-a9-f-tier-publication'
                and artifacts.get('census_sha256') == censuses
                and artifacts.get('exact_pc_sha256') == sha256_file(f_tier)):
            return baseline
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise InputError('SR_FP_CONSTRUCT: current A9 F-tier or census evidence is missing or invalid') from error
    raise InputError('SR_FP_CONSTRUCT: A9 F-tier or census binding differs from the construction inputs')

