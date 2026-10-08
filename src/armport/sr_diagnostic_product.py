"""Record-only configuration of an already validated native diagnostic kit."""
from pathlib import Path
import json
import os
import re
import shutil
import tempfile

from .errors import InputError
from .io import read_json, write_json
from .sr_module import _tree_identity
from .sr_product import safe_library_name
from .sr_replay import scalar_replay_reason
from .sr_trace import _LENGTH_KIND, _result_words, load_trace_plan
from .sr_trace_overlay import generate_trace_overlay, integrate_product_trace


def render_record_contracts(plan):
    """Use the existing capture contract and cursor with replay disabled."""
    return _render_record_contracts(plan, legacy_void_words=False)


def _render_record_contracts(plan, *, legacy_void_words):
    # E1's historical wire capture includes r0 for void calls. Its reader
    # already canonicalizes those bytes to zero. E2 metadata describes the
    # semantic return extent, so it must agree with the generated callback.
    # The legacy rendering is used only to authenticate an immutable repair
    # baseline, never to generate a new execution configuration.
    policies = {'always': 1, 'sample': 2, 'passthrough': 3}
    contracts, imports = [], []
    for index, item in enumerate(plan['imports']):
        if item['index'] != index:
            raise InputError('SR_RECORD_CONFIGURATION: import indexes are not canonical')
        params, buffers = item['parameters'], item['buffers']
        words = max((p['word'] + p['width'] for p in params), default=0)
        result = (0 if item['return_class'] == 'void' and not legacy_void_words
                  else _result_words(item['return_class']))
        policy = policies[item['trace_policy']]
        rules = ','.join('{%d,%d,%d,%d,%d,%d}' % (r['argument'],
            1 if r['phase'] == 'pre' else 2, _LENGTH_KIND[r['length_kind']],
            r['a'], r['b'], r['unit']) for r in buffers) or '{0}'
        variadic = item.get('variadic')
        mode = {'printf': 1, 'scanf': 2}[variadic['mode']] if variadic else 0
        contracts.append('  {.capture={.symbol=%s,.image_mask=%d,.argument_count=%d,.buffer_count=%d,'
            '.timestamp=%d,.trace_policy=%d,.sample_limit=%d,.result_words=%d,'
            '.argument_word={%s},.argument_width={%s},.buffers={%s},'
            '.variadic_mode=%d,.format_argument=%d,.variadic_word=%d},.result_type=%d},' % (
            json.dumps(item['symbol']), item['image_mask'], len(params), len(buffers),
            int(item['timestamp']), policy, item['sample_limit'], result,
            ','.join(str(p['word']) for p in params) or '0',
            ','.join(str(p['width']) for p in params) or '0', rules, mode,
            variadic['format_argument'] if variadic else 0, variadic['first_word'] if variadic else 0,
            1 if item['return_class'] in {'int32', 'int64'} else
            2 if item['return_class'] in {'uint32', 'uint64'} else 0))
        imports.append('  {{%d,%s,%d,%d,%d},%d,%d,%d,0},' % (
            index, json.dumps(item['symbol']), words, result, int(scalar_replay_reason(item) is None),
            (1 << words) - 1, policy, item['sample_limit']))
    profile = plan.get('replay_capture', {})
    inputs = []
    if profile.get('pre_format_payloads') is True:
        inputs.append('const uint32_t sr_e2_record_format_payloads=1u;')
    if 'entry_errno_seed' in profile:
        seed = profile['entry_errno_seed']
        if type(seed) is not int or not 0 <= seed <= 4095:
            raise InputError('SR_RECORD_CONFIGURATION: invalid explicit entry errno seed')
        inputs.extend(['const uint32_t sr_e2_entry_errno_seed_enabled=1u;',
                       'const int32_t sr_e2_entry_errno_seed=%d;' % seed])
    return '\n'.join(['#include "sr_e2_recorder.h"', *inputs,
        'const uint8_t sr_e2_record_ledger[32]={' + ','.join(str(b) for b in bytes.fromhex(plan['boundary_ledger_id'])) + '};',
        'const size_t sr_e2_record_count=%d;' % len(imports),
        'const struct sr_e2_record_contract sr_e2_record_contracts[]={', *contracts, '};',
        'const struct sr_e2_cursor_import sr_e2_record_imports[]={', *imports, '};', ''])


def audit_record_metadata(link_kit: Path):
    """Admit every generated callback against the frozen capture plan."""
    plan = load_trace_plan(link_kit/'trace-plan.json')
    manifest = read_json(link_kit/'manifest.json')
    report = read_json(link_kit/'record-only-integration.json')
    pattern = re.compile(r'static const struct sr_e2_meta meta_[A-Za-z_][A-Za-z0-9_]* = '
                         r'\{\s*(\d+), "([^"]+)", (\d+), (\d+), (\d+)\s*\};')
    slots = void_slots = 0
    for image in manifest['libraries']:
        source = (link_kit/'libraries'/safe_library_name(image)/'sr_e2_calls.c').read_text()
        records = pattern.findall(source)
        if len(records) != source.count('static const struct sr_e2_meta '):
            raise InputError('SR_RECORD_METADATA: malformed generated callback metadata')
        seen = set()
        for index_text, symbol, words_text, result_text, safe_text in records:
            index = int(index_text)
            if index >= len(plan['imports']) or index in seen:
                raise InputError('SR_RECORD_METADATA: duplicate or out-of-range callback')
            seen.add(index)
            item = plan['imports'][index]
            words = max((p['word']+p['width'] for p in item['parameters']), default=0)
            result = 0 if item['return_class'] == 'void' else _result_words(item['return_class'])
            expected = (item['symbol'], words, result, int(scalar_replay_reason(item) is None))
            if ((symbol, int(words_text), int(result_text), int(safe_text)) != expected
                    or image not in item['images'] or item['trace_policy'] == 'passthrough'):
                raise InputError('SR_RECORD_METADATA: callback contract differs: '+symbol)
            slots += 1
            void_slots += result == 0
    if slots != report['instrumented_slots']:
        raise InputError('SR_RECORD_METADATA: instrumented callback census differs')
    return dict(decision='PASS', imports=len(plan['imports']),
                instrumented_slots=slots, void_slots=void_slots)


def integrate_record_only(link_kit: Path, trace_plan: Path, output: Path):
    manifest = read_json(link_kit / 'manifest.json')
    if (manifest.get('build_configuration') != 'diagnostic' or not manifest.get('native_boundary')
            or not manifest.get('diagnostic_context')):
        raise InputError('SR_RECORD_CONFIGURATION: explicit mapped diagnostic kit required')
    plan = load_trace_plan(trace_plan)
    contracts = render_record_contracts(plan)
    root = Path(__file__).resolve().parents[2]
    bridge = (link_kit/'runtime/sr_export_bridge.c').read_text()
    if (bridge.count('sr_rt_trace_record_activity(UINT32_C(0xffffffff))') != 1 or
            bridge.count('sr_rt_trace_record_activity(UINT32_C(0xfffffffe))') != 1):
        raise InputError('SR_RECORD_CONFIGURATION: regenerate native diagnostic base with activity trace hooks')
    with tempfile.TemporaryDirectory(prefix='sr-record-only-') as temporary:
        work = Path(temporary); thunks = work/'thunks'; thunks.mkdir()
        shutil.copyfile(link_kit/'thunk-plan.json', thunks/'thunk-plan.json')
        shutil.copytree(link_kit/'include', thunks/'include')
        for image in manifest['libraries']:
            name = safe_library_name(image)
            shutil.copytree(link_kit/'libraries'/name, thunks/name,
                            ignore=shutil.ignore_patterns('*.o', '*.so'))
        overlay = work/'overlay'
        generated = generate_trace_overlay(trace_plan, thunks, overlay)
        integrate_product_trace(link_kit, overlay, output)
    shutil.copyfile(root/'native/sr_trace/sr_e2_record_only.c', output/'runtime/sr_e2_record_only.c')
    shutil.copyfile(root/'native/sr_trace/sr_record_control.c', output/'sr_record_control.c')
    (output/'runtime/sr_e2_record_contracts.c').write_text(contracts)
    report = dict(schema='armport_sr_record_only_configuration_v1', decision='GENERATED',
                  instrumented_slots=generated['summary']['instrumented'],
                  contracts=len(plan['imports']), replay_imports=0, reference_rows=0,
                  backend='existing_e1_e2_recorder_cursor', thread_ordinal_limit=1024,
                  trace_file_limit_bytes=64*1024**2, payload_file_limit_bytes=64*1024**2,
                  context_file_limit_bytes=64*1024**2,
                  completion='authenticated_freeze_drains_pending_calls; killed prefixes rejected',
                  controller='same_uid_or_root_abstract_unix_socket', control_thread_ordinal=0xffffffff,
                  commands=['STATUS', 'MARK', 'FREEZE'], lifecycle_events='actual_guest_onCreate_boundaries',
                  recording_scope='actual_guest_onCreate_enter_through_authenticated_freeze',
                  context_policy='cursor_selected_calls_and_first_failure_only',
                  translated_objects='PRESERVED', execution='NOT_RUN')
    write_json(output/'record-only-integration.json', report)
    report['metadata_admission'] = audit_record_metadata(output)
    write_json(output/'record-only-integration.json', report)
    manifest = read_json(output/'manifest.json')
    manifest.update(build_configuration='diagnostic', diagnostic_record_only=True)
    manifest['artifact_identity'] = _tree_identity(output, exclude=('manifest.json',))
    write_json(output/'manifest.json', manifest)
    return report


def _authenticate_format_extension(baseline: Path, trace_plan: Path, source_base: Path | None, work: Path):
    """Reproduce both capture extensions; no relaxed metadata equivalence."""
    from .sr_trace import write_format_capture_extension, write_replay_capture_kit
    new_plan = load_trace_plan(trace_plan)
    if source_base is not None:
        source = load_trace_plan(source_base)
        profile = source.get('replay_capture', {})
        reproduced = write_replay_capture_kit(baseline,
            profile.get('complete_symbols', ()), work/'source-base')
        if reproduced != source:
            raise InputError('SR_RECORD_REFRESH: source base differs from canonical capture profile')
        baseline = source_base
    expected = write_format_capture_extension(baseline, work/'expected',
        entry_errno_seed=new_plan.get('replay_capture', {}).get('entry_errno_seed'))
    if new_plan != expected:
        raise InputError('SR_RECORD_REFRESH: extension differs from canonical source contract')
    return new_plan


def refresh_record_only(link_kit: Path, output: Path, *, trace_plan: Path | None = None,
                        thunk_base: Path | None = None, trace_base: Path | None = None):
    """Fresh recorder/observer sources over an immutable admitted record kit.

    Retain its generated marshal, trace routes and maps. Only build inputs
    which this operation never modifies are shared; mutable sources are copied.
    A new artifact boundary binds the changed observer and cursor implementation.
    """
    manifest = read_json(link_kit/'manifest.json')
    report = read_json(link_kit/'record-only-integration.json')
    plan = load_trace_plan(link_kit/'trace-plan.json')
    contracts = render_record_contracts(plan)
    baseline_contracts = (link_kit/'runtime/sr_e2_record_contracts.c').read_text()
    if (manifest.get('schema') != 'armport_sr_c5_link_kit_v1'
            or manifest.get('build_configuration') != 'diagnostic'
            or not manifest.get('diagnostic_context') or not manifest.get('diagnostic_record_only')
            or manifest.get('artifact_identity') != _tree_identity(link_kit, exclude=('manifest.json',))
            or report.get('decision') != 'GENERATED'
            or report.get('replay_imports') != 0 or report.get('reference_rows') != 0
            or baseline_contracts not in (contracts, _render_record_contracts(plan, legacy_void_words=True))):
        raise InputError('SR_RECORD_REFRESH: immutable record-only base required')
    if output.exists():
        raise InputError('SR_RECORD_REFRESH: fresh output required')
    overlay = None
    temporary = None
    if trace_plan is not None or thunk_base is not None or trace_base is not None:
        if trace_plan is None or thunk_base is None:
            raise InputError('SR_RECORD_REFRESH: extension requires its original full thunk base')
        temporary = tempfile.TemporaryDirectory(prefix='sr-record-contract-extension-')
        work = Path(temporary.name)
        try:
            new_plan = _authenticate_format_extension(link_kit/'trace-plan.json', trace_plan, trace_base, work)
            original = read_json(thunk_base/'manifest.json')
            if (original.get('artifact_identity') != _tree_identity(thunk_base, exclude=('manifest.json',)) or
                    (thunk_base/'thunk-plan.json').read_bytes() != (link_kit/'thunk-plan.json').read_bytes()):
                raise InputError('SR_RECORD_REFRESH: original thunk base changed')
            thunks=work/'thunks'; thunks.mkdir()
            shutil.copyfile(thunk_base/'thunk-plan.json', thunks/'thunk-plan.json')
            shutil.copytree(thunk_base/'include', thunks/'include')
            for image in manifest['libraries']:
                name=safe_library_name(image)
                for filename in ('sr_thunks.c','sr_trampolines.c'):
                    if ((thunk_base/'libraries'/name/filename).read_bytes() !=
                            (link_kit/'libraries'/name/filename).read_bytes()):
                        raise InputError('SR_RECORD_REFRESH: original importer helper differs')
                shutil.copytree(thunk_base/'libraries'/name, thunks/name,
                    ignore=shutil.ignore_patterns('*.o','*.so'))
            overlay=work/'overlay'
            generate_trace_overlay(trace_plan, thunks, overlay)
            plan=new_plan; contracts=render_record_contracts(plan)
        except Exception:
            temporary.cleanup(); raise
    root = Path(__file__).resolve().parents[2]
    bridge = (root/'native/sr_export/sr_export_bridge.c').read_text()
    if (bridge.count('sr_rt_trace_record_activity(UINT32_C(0xffffffff))') != 1 or
            bridge.count('sr_rt_trace_record_activity(UINT32_C(0xfffffffe))') != 1):
        raise InputError('SR_RECORD_REFRESH: activity observer source unavailable')
    shared = 0
    def copy_input(source, target):
        nonlocal shared
        if Path(source).suffix == '.o' or Path(source).name == 'tables.S':
            os.link(source, target)
            shared += Path(source).stat().st_size
            return target
        return shutil.copy2(source, target)
    shutil.copytree(link_kit, output, copy_function=copy_input)
    for name in ('sr_e2_trace.c', 'sr_e2_cursor.c', 'sr_e2_recorder.c',
                 'sr_e2_record_only.c', 'sr_e2_payload_capture.c', 'sr_e2_variadic.c'):
        shutil.copyfile(root/'native/sr_trace'/name, output/'runtime'/name)
    shutil.copyfile(root/'native/sr_trace/sr_e2_cursor.h', output/'include/sr_e2_cursor.h')
    shutil.copyfile(root/'native/sr_trace/sr_e2_trace.h', output/'include/sr_e2_trace.h')
    shutil.copyfile(root/'native/sr_trace/sr_e2_payload_capture.h', output/'include/sr_e2_payload_capture.h')
    shutil.copyfile(root/'native/sr_trace/sr_e1_variadic.h', output/'include/sr_e1_variadic.h')
    shutil.copyfile(root/'native/sr_export/sr_export_bridge.c', output/'runtime/sr_export_bridge.c')
    shutil.copyfile(root/'native/sr_trace/sr_record_control.c', output/'sr_record_control.c')
    (output/'runtime/sr_e2_record_contracts.c').write_text(contracts)
    if overlay is not None:
        for image in manifest['libraries']:
            name=safe_library_name(image)
            for filename in ('sr_thunks.S','sr_e2_calls.c'):
                shutil.copyfile(overlay/name/filename, output/'libraries'/name/filename)
        shutil.copyfile(trace_plan, output/'trace-plan.json')
        report['format_extension'] = dict(entry_errno_seed=plan['replay_capture']['entry_errno_seed'],
            pre_format_payloads=True, sampling='BASELINE_PRESERVED',
            original_trace_plan_id=plan['replay_capture']['base_trace_plan_id'])
        temporary.cleanup()
    report.update(completion='authenticated_freeze_drains_pending_calls; killed prefixes rejected',
        controller='same_uid_or_root_abstract_unix_socket', control_thread_ordinal=0xffffffff,
        commands=['STATUS', 'MARK', 'FREEZE'], lifecycle_events='actual_guest_onCreate_boundaries',
        recording_scope='actual_guest_onCreate_enter_through_authenticated_freeze',
        context_policy='cursor_selected_calls_and_first_failure_only',
        execution='NOT_RUN', refresh_base_identity=manifest['artifact_identity'],
        immutable_shared_bytes=shared, translated_objects='PRESERVED',
        capture_metadata_repair='VOID_RESULT_EXTENT' if baseline_contracts != contracts else 'NONE')
    write_json(output/'record-only-integration.json', report)
    report['metadata_admission'] = audit_record_metadata(output)
    write_json(output/'record-only-integration.json', report)
    manifest['artifact_identity'] = _tree_identity(output, exclude=('manifest.json',))
    write_json(output/'manifest.json', manifest)
    return report
