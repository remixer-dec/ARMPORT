#!/usr/bin/env python3
"""Audit planner-only helper changes and append equivalent checkpoint recovery.

This does not accept a campaign or repair failed evidence. The original exact
environment must still reconstruct with the saved helper planner substituted.
Every execution input and implementation outside that planner remains bound.
Only an unchanged contiguous prefix of statically compared owner closures can
be recovered; all other functions execute under the normal campaign gates.
"""
from __future__ import annotations

import argparse
import ast
import copy
import os
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_json, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3_pipeline import stage_checkpoint_binding, validate_checkpoint_prefix
from armport.sr_stage_checkpoint import StageCheckpointCache
from armport.sr_work_cache import work_environment_identity

try:
    from . import sr_function_pilot_run as pilot
except ImportError:
    import sr_function_pilot_run as pilot


def planner_remainder(source):
    """The planner constructor and its policy label are the only allowed edits."""
    tree = ast.parse(source)
    removed = set()
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == 'NATIVE_HELPER_POLICY'):
            if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                raise InputError('SR_HELPER_RECOVERY: policy must be a string literal')
            node.value = ast.Constant(value='planner-policy')
            removed.add('policy')
        if isinstance(node, ast.ClassDef) and node.name == 'NativeHelperIndex':
            for method in node.body:
                if isinstance(method, ast.FunctionDef) and method.name == '__init__':
                    method.body = [ast.Pass()]
                    removed.add('constructor')
    if removed != {'policy', 'constructor'}:
        raise InputError('SR_HELPER_RECOVERY: planner structure differs')
    return ast.dump(tree, include_attributes=False)


def equivalent_prefix(selected, old_index, new_index):
    # Classify the full predeclared cohort before inspecting execution results.
    unchanged = []
    for _, record in selected:
        key = record['library'], record['function_id']
        unchanged.append(old_index.owners(*key) == new_index.owners(*key))
    prefix = next((i for i, same in enumerate(unchanged) if not same), len(unchanged))
    return prefix, sum(not same for same in unchanged)


def checkpoint_context(root, output, reporter, settings_override=None):
    """Reconstruct the canonical execution binding without executing a unit."""
    output.mkdir(parents=True,exist_ok=True)
    config = read_json(root/'qualification-config.json')
    settings = (copy.deepcopy(settings_override) if settings_override is not None
                else read_json(root/'function-run-config.json'))
    plan = root/'affected-plan'
    emission = Path(config.get('construction_root', root))/'emission-1'
    prepared = Path(config.get('preparation_root', root))
    argv = ['--pilot', str(plan), '--cohort-mode', 'affected', '--prelinked-dir', config['prelinked_dir'],
            '--support-emit', str(emission/'libsr_guest_support.so'),
            '--target-runner', str(prepared/'target'/config['libraries'][0]['name']/'function-target-runner.so'),
            '--execution-pass', 'campaign-forward', '-o', str(output/'setup')]
    for key, value in settings.items():
        if value is not None:
            argv += ['--'+key.replace('_', '-')] + ([] if value is True else [str(value)])
    for library in config['libraries']:
        name = library['name']
        argv += ['--library', ':'.join(map(str, (name, library['packets'], emission/name,
                                               prepared/'target'/name, prepared/'coverage'/name)))]
    options = pilot.parser().parse_args(argv)
    options.output_dir.mkdir()
    environment_paths = {}

    def capture(paths):
        environment_paths.update(paths)
        return work_environment_identity(paths)

    token = os.environ.get(options.auth_token_env)
    if not token:
        raise InputError('SR_HELPER_RECOVERY: worker credentials unavailable')
    with patch.object(pilot, 'work_environment_identity', capture):
        context = pilot.load_pilot_context(options, token,
            progress=lambda phase: reporter.report(phase='audit setup: '+phase, progress=10))
    return options,context,environment_paths


def recover(args):
    root = args.qualification_root.resolve()
    output = args.output_dir.resolve()
    if output.exists():
        raise InputError('SR_HELPER_RECOVERY: new diagnostic output required')
    output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='sr-helper-checkpoint-recovery')
    reporter.report(phase='validate frozen planner', progress=0)
    helper_path = Path(pilot.__file__).resolve().parents[1]/'src/armport/sr_native_helpers.py'
    old_source,new_source=args.old_helper_source.read_text(),helper_path.read_text()
    if planner_remainder(old_source) != planner_remainder(new_source):
        raise InputError('SR_HELPER_RECOVERY: changes extend beyond helper planning')
    options,context,environment_paths=checkpoint_context(root,output,reporter)
    selected = tuple(enumerate(context['pilot_records']))
    # Load the old trusted planner only after its restricted AST comparison.
    # The complete old environment must then match the existing cache exactly.
    previous = ModuleType('armport._recovery_previous_helper_planner')
    previous.__package__ = 'armport'
    exec(compile(old_source, str(args.old_helper_source), 'exec'), previous.__dict__)
    reporter.report(phase='compare complete static helper closures', progress=60)
    new_index = context['native_helpers']
    old_index = previous.NativeHelperIndex(new_index.eligible, context['packets'],
        candidates=context['candidates'], contents=context['page_contents'],
        boundary_keys=context['source_index'].keys,
        executable_pages=frozenset(address for page in context['pages'] if page.permissions & 4
            for address in range(page.guest_address, page.guest_address+page.byte_count, 4096)))
    unchanged_prefix, changed = equivalent_prefix(selected, old_index, new_index)
    new_binding = stage_checkpoint_binding(options, context, selected)
    old_paths = dict(environment_paths)
    old_paths['implementation/native-helpers'] = args.old_helper_source
    old_contract = copy.deepcopy(context['input_contract'])
    old_contract['native_helper_composition']['policy'] = previous.NATIVE_HELPER_POLICY
    old_binding = dict(new_binding, environment=work_environment_identity(old_paths), input_contract=old_contract)
    cache = StageCheckpointCache(options.stage_checkpoint_cache)
    record = cache.load(old_binding)
    if record is None:
        raise InputError('SR_HELPER_RECOVERY: original exact environment checkpoint not found')
    original_context = dict(context, input_contract=old_contract)
    evidence = validate_checkpoint_prefix(record, selected, original_context)
    recovered_count = min(len(evidence), unchanged_prefix)
    recovered = copy.deepcopy(evidence[:recovered_count])
    for item in recovered:
        item['input_contract'] = copy.deepcopy(context['input_contract'])
    validate_checkpoint_prefix(dict(evidence=recovered, complete=False), selected, context)
    proof = dict(schema='sr-helper-checkpoint-recovery-v1', decision='READY',
        old_binding=old_binding, new_binding=new_binding,
        functions_planned=len(selected), changed_static_closures=changed,
        unchanged_prefix=unchanged_prefix, original_completed=len(evidence),
        recovered_functions=recovered_count, remaining_functions=len(selected)-recovered_count,
        scope='checkpoint_recovery_only', exact_pcs_promoted=0,
        requirements=['identical execution artifacts, runner and verifier',
                      'planner-only source change', 'same complete predeclared cohort',
                      'exact worker capability', 'equal resolved helper closures',
                      'validated complete original evidence'])
    proof['artifact_identity'] = stable_digest(proof)
    write_json(output/'recovery-proof.json', proof)
    if args.publish:
        if not recovered:
            raise InputError('SR_HELPER_RECOVERY: no equivalent prefix to publish')
        # New immutable record; all old bindings and rejected bytes remain intact.
        proof['publication'] = cache.store(new_binding, recovered, complete=len(recovered)==len(selected))
        write_json(output/'recovery-publication.json', proof)
    reporter.report(phase='checkpoint recovery audited', progress=100)
    print('helper-recovery=READY completed=%d recovered=%d remaining=%d changed_closures=%d published=%s promotion=0' % (
        len(evidence), recovered_count, len(selected)-recovered_count, changed, bool(args.publish)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qualification-root', type=Path, required=True)
    parser.add_argument('--old-helper-source', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--publish', action='store_true')
    recover(parser.parse_args())


if __name__ == '__main__':
    main()
