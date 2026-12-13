"""Compressed, input-bound reuse of complete static qualification artifacts.

Execution evidence is never stored here. The existing shared cache supplies
immutable publication, bounded disk accounting and whole-record integrity.
"""
from __future__ import annotations

import ast
import base64
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import shlex
import subprocess
import sys
import tempfile
import time

from .errors import InputError
from .io import write_json
from .sr_work_cache import BoundedWorkCache, work_environment_identities


SHARED_CACHE = Path('armport-workspace/cache/sr-function-results')
STATIC_CACHE = Path('armport-workspace/cache/sr-static-stages')
STRUCTURAL_FILES = ('sr-b2-summary.json', 'sr-s-tier-functions.jsonl',
                    'sr-s-tier-exact-pcs.jsonl.gz', 'structural-violations.jsonl')


def implementation_inputs(script, package):
    """Bind transitive static imports, including imports inside functions.

    Reporting has no role in static artifact computation. Cache adapters are
    bound as files, but their publication-only imports (including the HTTP
    client's atomic writer) are not verifier dependencies. Dynamic imports or
    unresolved local imports retain the conservative whole-package boundary.
    """
    package = Path(package)
    all_paths = {'implementation/' + str(path.relative_to(package)): path
                 for path in sorted(package.rglob('*.py'))}
    opaque = {'armport.sr_static_stage_cache', 'armport.sr_work_cache'}
    paths, visited = {}, set()
    script = Path(script)
    module = ('armport.' + '.'.join(script.relative_to(package).with_suffix('').parts)
              if script.is_relative_to(package) else '')
    pending = [('driver', script, module)]

    def add_module(name, *, required=True):
        if name != 'armport' and not name.startswith('armport.'):
            return
        # The reporter emits telemetry only, never verifier inputs or results.
        if name == 'armport.progress_reporting':
            return
        relative = name.split('.')[1:]
        path = package.joinpath(*relative)
        path = path / '__init__.py' if path.is_dir() else path.with_suffix('.py')
        if not path.is_file():
            if required:
                raise ValueError('unresolved local import')
            return
        label = 'implementation/' + str(path.relative_to(package))
        paths[label] = path
        if name not in opaque:
            pending.append((label, path, name))
        if relative:
            add_module('.'.join(name.split('.')[:-1]))

    try:
        add_module('armport')
        while pending:
            label, path, module = pending.pop()
            if label in visited:
                continue
            visited.add(label)
            tree = ast.parse(path.read_text(), filename=str(path))
            namespace = module.split('.') if path.name == '__init__.py' else module.split('.')[:-1]
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in ('__import__', 'eval', 'exec'):
                    raise ValueError('dynamic dependency')
                if isinstance(node, ast.Attribute) and node.attr in (
                        '__import__', 'import_module', 'exec_module', 'run_module', 'run_path'):
                    raise ValueError('dynamic dependency')
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in ('importlib', 'builtins', 'runpy') or alias.name.startswith('importlib.'):
                            raise ValueError('dynamic dependency')
                        add_module(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        if node.level > len(namespace):
                            raise ValueError('unresolved relative import')
                        parts = namespace[:len(namespace) - node.level + 1]
                        name = '.'.join(parts + ([node.module] if node.module else []))
                    else:
                        name = node.module or ''
                    if name in ('importlib', 'builtins', 'runpy') or name.startswith('importlib.'):
                        raise ValueError('dynamic dependency')
                    add_module(name)
                    for alias in node.names:
                        if alias.name != '*':
                            add_module(name + '.' + alias.name, required=False)
        return paths, 'static-import-closure-v1'
    except (ValueError, SyntaxError):
        return all_paths, 'whole-package-fallback'


def emission_inputs(root):
    """Include actual assembly/object bytes, not only emission claims."""
    root = Path(root)
    paths = {name: root / name for name in
             ('emit-summary.json', 'entries.jsonl', 'sr-map.jsonl.gz')}
    functions = root / 'functions'
    if not functions.is_dir():
        raise InputError('SR_STATIC_CACHE: emission functions missing')
    for path in sorted(functions.iterdir()):
        if path.suffix in ('.s', '.o'):
            paths['functions/' + path.name] = path
    return paths


def structural_inputs(args):
    paths = {name: Path(getattr(args, name)) for name in
             ('source', 'packets', 'census', 'ownership')}
    if args.f_tier is not None:
        paths['f-tier'] = Path(args.f_tier)
    paths.update({'emission/' + name: path
                  for name, path in emission_inputs(args.emit_library).items()})
    return paths


def link_inputs(emit):
    """Bind native preparation to its source, toolchain and compiler inputs.

    Compiler dependency discovery includes system headers. Bind compiler/linker
    programs and start files too; a matching emission alone cannot prove a
    matching native build. No new per-file identities are introduced.
    """
    root = Path(__file__).resolve().parents[2]
    paths = {'emission/' + name: path for name, path in emission_inputs(emit).items()}
    compiler = shutil.which('gcc')
    if compiler is None:
        raise InputError('SR_STATIC_CACHE: native compiler unavailable')
    paths['toolchain/gcc'] = Path(compiler).resolve()
    for name in ('aarch64-linux-gnu-nm', 'aarch64-linux-gnu-as'):
        tool = shutil.which(name)
        if tool is None:
            raise InputError('SR_STATIC_CACHE: native tool unavailable ' + name)
        paths['toolchain/' + name] = Path(tool).resolve()
    for name in ('cc1', 'collect2', 'as', 'ld'):
        value = subprocess.run([compiler, '-print-prog-name=' + name], check=True,
                               capture_output=True, text=True).stdout.strip()
        tool = Path(value) if Path(value).is_absolute() else Path(shutil.which(value) or value)
        if not tool.is_file():
            raise InputError('SR_STATIC_CACHE: native tool dependency missing ' + name)
        paths['toolchain/' + name] = tool.resolve()
    for name in ('crtbeginS.o', 'crtendS.o', 'crti.o', 'crtn.o', 'libgcc.a',
                 'libgcc_s.so', 'libc.so', 'libc.so.6'):
        value = subprocess.run([compiler, '-print-file-name=' + name], check=True,
                               capture_output=True, text=True).stdout.strip()
        if not Path(value).is_file():
            raise InputError('SR_STATIC_CACHE: native link dependency missing ' + name)
        paths['toolchain/' + name] = Path(value).resolve()
    sources = [root / 'native' / name for name in (
        'sr_function/function_target.c', 'sr_vectors/sr_vectors.c',
        'sr_form_exec/sr_form_exec.S')]
    include_args = [value for directory in ('sr_function', 'sr_form_exec', 'sr_vectors')
                    for value in ('-I', str(root / 'native' / directory))]
    for source in sources:
        result = subprocess.run([compiler, '-M', '-MT', 'bound', '-std=c11',
            '-march=armv8-a', '-O2', '-fPIC', *include_args, str(source)], check=True,
            capture_output=True, text=True)
        dependencies = shlex.split(result.stdout.replace('\\\n', ' ').split(':', 1)[1])
        for raw in dependencies:
            path = Path(raw).resolve()
            try:
                label = 'native/' + str(path.relative_to(root / 'native'))
            except ValueError:
                label = 'system/' + str(path)
            paths[label] = path
    return paths


def link_parameters(library):
    # These variables can change compiler search paths and generated code.
    return dict(library=library, toolchain_environment={name: os.environ.get(name)
        for name in ('CPATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH',
                     'GCC_EXEC_PREFIX', 'COMPILER_PATH', 'SOURCE_DATE_EPOCH',
                     'LD_LIBRARY_PATH', 'LD_PRELOAD')})


class StaticStageCache:
    def __init__(self, *, stage, parameters, inputs, script, files,
                 summary, decision, cache_root=STATIC_CACHE, progress=None):
        self.started = time.monotonic()
        self.stage, self.files = stage, tuple(files)
        self.summary, self.decision = summary, decision
        if (not self.files or summary not in self.files or len(set(self.files)) != len(self.files)
                or any(not name or not Path(name).parts or Path(name).is_absolute() or '..' in Path(name).parts
                       or Path(name).as_posix() != name for name in self.files)):
            raise InputError('SR_STATIC_CACHE: invalid artifact file set')
        package = Path(__file__).resolve().parent
        discovery_paths = {'driver': Path(script), **{
            'implementation/' + str(path.relative_to(package)): path
            for path in package.rglob('*.py')}}
        discovery_stats = self._path_stats(discovery_paths)
        paths = {'input/' + name: Path(path) for name, path in inputs.items()}
        implementation, self.dependency_scope = implementation_inputs(script, package)
        paths.update(implementation)
        self.implementation_modules = len(implementation)
        paths['driver'] = Path(script)
        assembler = shutil.which('aarch64-linux-gnu-as') or shutil.which('as')
        if assembler:
            paths['toolchain/assembler'] = Path(assembler).resolve()
        self.paths = paths
        self.stats = self._stats()
        if any(self.stats[name] != discovery_stats.get(name) for name in paths
               if name == 'driver' or name.startswith('implementation/')):
            raise InputError('SR_STATIC_CACHE: implementation changed during dependency discovery')
        # The legacy key differs only in its implementation set: bind both
        # identities from one read of the (large) shared input files.
        legacy_paths = {name: path for name, path in paths.items()
                        if not name.startswith('implementation/')}
        legacy_paths.update({'implementation/' + str(path.relative_to(package)): path
                             for path in sorted(package.rglob('*.py'))})
        legacy_stats = self._path_stats(legacy_paths)
        source, self._legacy_source = work_environment_identities(
            (paths, legacy_paths), progress=progress)
        current, legacy_current = self._stats(), self._path_stats(legacy_paths)
        if current != self.stats or legacy_current != legacy_stats:
            # Reading many inputs under memory pressure lets the shared host
            # mount reassign inode numbers (see _require_unchanged_inputs).
            # Accept only inode-only drift, and only after both identities
            # bind the same bytes again with size and times still unchanged.
            def inode_only(before, after):
                return all(after[name][2:] == value[2:] for name, value in before.items())
            if not (inode_only(self.stats, current) and inode_only(legacy_stats, legacy_current)
                    and work_environment_identities((paths, legacy_paths)) == [
                        source, self._legacy_source]
                    and inode_only(self.stats, self._stats())
                    and inode_only(legacy_stats, self._path_stats(legacy_paths))):
                raise InputError('SR_STATIC_CACHE: inputs changed while binding')
            self.stats = self._stats()
        packages = {}
        for name in ('pyelftools', 'capstone'):
            try:
                packages[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                packages[name] = None
        self.binding = dict(schema='sr-static-stage-artifacts-dependencies-v1', stage=stage,
            parameters=parameters, source=source, files=list(self.files),
            python=sys.version, machine=platform.machine(), packages=packages)
        self.cache = BoundedWorkCache(Path(cache_root), max_bytes=None,
                                      reserve_bytes=2048 * 1024**2)
        # Keep old paths/records readable without moving bytes.
        self.legacy_cache = (BoundedWorkCache(SHARED_CACHE, max_bytes=None,
                            reserve_bytes=2048 * 1024**2)
                            if Path(cache_root).resolve() == STATIC_CACHE.resolve()
                            and SHARED_CACHE.is_dir() else None)
        self.binding_seconds = time.monotonic() - self.started
        self.package = package

    def _legacy_record(self):
        # Preserve the original key algorithm and immutable records. A legacy
        # hit is usable only under its original complete source binding.
        # Bound together with the current identity (see __init__).
        binding = {**self.binding, 'schema': 'sr-static-stage-artifacts-v1',
                   'source': self._legacy_source}
        record = self.cache.load_prepared(binding)
        if record is None and self.legacy_cache is not None:
            record = self.legacy_cache.load_prepared(binding)
        return record

    @staticmethod
    def _path_stats(paths):
        return {name: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
                for name, path in paths.items() for s in (path.stat(),)}

    def _stats(self):
        return self._path_stats(self.paths)

    def _require_unchanged_inputs(self, phase, diagnostic_output=None):
        current = self._stats()
        changed = [name for name in self.stats if current.get(name) != self.stats[name]]
        if changed and all(current[name][2:] == self.stats[name][2:] for name in changed):
            # Shared host mounts can reassign virtual inode numbers after their
            # inode cache is reclaimed. Prove the complete existing byte binding
            # again before accepting such a change; metadata alone is insufficient.
            rebound, = work_environment_identities((self.paths,))
            after = self._stats()
            if (rebound == self.binding['source'] and all(
                    after[name][2:] == current[name][2:] for name in current)):
                self.stats = after
                return
        if changed:
            fields = ('device', 'inode', 'size', 'mtime', 'ctime')
            examples = []
            for name in changed[:3]:
                differences = ','.join(field for field, old, new in
                    zip(fields, self.stats[name], current[name]) if old != new)
                examples.append(name + ' [' + differences + ']')
            if diagnostic_output is not None:
                write_json(Path(diagnostic_output)/'cache-input-changes.json', {
                    'decision': 'STOP', 'phase': phase, 'changed_inputs': len(changed),
                    'examples': [{'input': name, 'fields': {
                        field: {'before': old, 'after': new}
                        for field, old, new in zip(fields, self.stats[name], current[name])
                        if old != new}} for name in changed[:3]],
                })
            raise InputError('SR_STATIC_CACHE: inputs changed during ' + phase
                + '; count=' + str(len(changed)) + '; ' + '; '.join(examples))

    def _decode(self, record):
        try:
            if not isinstance(record, dict) or set(record) != {'files'}:
                raise ValueError('artifact fields differ')
            if set(record['files']) != set(self.files):
                raise ValueError('artifact file set differs')
            decoded = {name: base64.b64decode(value, validate=True)
                       for name, value in record['files'].items()}
            summary = json.loads(decoded[self.summary])
            if summary.get('decision') != self.decision:
                raise ValueError('static gate is incomplete')
            return decoded, summary
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            raise InputError('SR_STATIC_CACHE: rejected complete artifact; bytes preserved') from error

    def restore(self, output):
        record = self.cache.load_prepared(self.binding)
        if record is None and self.legacy_cache is not None:
            record = self.legacy_cache.load_prepared(self.binding)
        if record is None:
            started = time.monotonic()
            record = self._legacy_record()
            self.binding_seconds += time.monotonic() - started
        if record is None:
            return None
        decoded, summary = self._decode(record)
        self._require_unchanged_inputs('cache lookup')
        output = Path(output)
        if output.exists() and any(output.iterdir()):
            raise InputError('SR_STATIC_CACHE: output namespace is not empty')
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix='.static-restore-', dir=output.parent))
        try:
            for name, raw in decoded.items():
                (temporary / name).parent.mkdir(parents=True, exist_ok=True)
                with (temporary / name).open('wb') as handle:
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
            if output.exists():
                output.rmdir()  # Only an empty, explicitly requested destination.
            os.replace(temporary, output)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
        return summary

    def publish(self, output):
        output = Path(output)
        summary = json.loads((output / self.summary).read_text())
        if summary.get('decision') != self.decision:
            return 'incomplete'
        self._require_unchanged_inputs('static verification', output)
        if any(not (output / name).is_file() for name in self.files):
            raise InputError('SR_STATIC_CACHE: complete static outputs missing')
        record = dict(files={name: base64.b64encode((output / name).read_bytes()).decode('ascii')
                             for name in self.files})
        self._decode(record)
        existing = self.cache.load_prepared(self.binding)
        if existing is not None:
            self._decode(existing)
            if existing != record:
                raise InputError('SR_STATIC_CACHE: complete result differs; old bytes preserved')
            return 'exists'
        result = self.cache.store_prepared(self.binding, record)
        if result == 'exists':
            existing = self.cache.load_prepared(self.binding)
            self._decode(existing)
            if existing != record:
                raise InputError('SR_STATIC_CACHE: concurrent static result differs; bytes preserved')
        return result

    def report(self, reporter, *, hit, publication=None):
        phase = 'static-cache hit' if hit else 'static-cache miss'
        if publication:
            phase += '; publication=' + publication
        elapsed = time.monotonic() - self.started
        print('sr-static-cache stage=%s hits=%d misses=%d binding=%.3fs elapsed=%.3fs publication=%s dependencies=%s modules=%d' %
              (self.stage, int(hit), int(not hit), self.binding_seconds, elapsed, publication or 'none',
               self.dependency_scope, self.implementation_modules),
              flush=True)
        if reporter is not None:
            reporter.report(stage=self.stage, phase=phase, progress=100,
                cache_hit_percent=100 if hit else 0, cpus_active=0, cpus_total=1)
