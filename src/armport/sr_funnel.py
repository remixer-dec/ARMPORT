"""Whole-library SR static survey, independent of release admission.

Every observed import and executable byte is accounted for, including unknown
contracts and rejected extraction. No runtime bridge or promotion is inferred.
"""
from collections import Counter
import gzip
from pathlib import Path
import os
import time

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .extract import scan_elf
from .inventory import inventory_elf
from .io import _jsonl_record, read_json, read_jsonl, sha256_file, write_gzip_jsonl, write_json
from .ownership import build_executable_ownership
from .progress_reporting import ProgressReporter
from .sr_boundary import BoundaryImage, survey_boundary_imports
from .sr_code_coverage import FormedPointers, is_accepted, missing_code, packet_entries
from .sr_compact_index import publish_compact_index
from .sr_forms import run_sr_form_census
from .sr_static_stage_cache import STATIC_CACHE, StaticStageCache
from .workflow_progress import WorkflowProgress


SURVEY_ARTIFACTS = (
    'functions.jsonl.gz', 'rejected_decode.jsonl.gz', 'executable-ownership.json',
    'census/instances.jsonl.gz', 'census/forms.jsonl', 'census/census-summary.json',
    'extraction-summary.json',
)


def format_static_funnel(report):
    """Human aggregate, deliberately excluding all source/artifact identities."""
    imports, extraction = report['imports'], report['extraction']
    counts, byte_counts = report['census']['counts'], report['executable_bytes']
    partition = byte_counts['byte_counts']
    total = byte_counts['executable_bytes']
    rows = [f"# {report['library']} static funnel", '',
        f"Decision: **{report['decision']}**. Qualification and execution: **NOT_RUN**.", '',
        '| Measurement | Result |', '| --- | --- |',
        f"| Imports accounted | {imports['accounted_imports']:,}/{imports['total_imports']:,} |",
        f"| Imports requiring prototype contracts | {imports['undeclared_imports']:,} |",
        f"| Extracted function packets | {extraction['function_packets']:,} |",
        f"| Rejected extraction candidates | {extraction['rejected_candidates']:,} |",
        f"| Canonical census | {counts['mapped_pcs']:,}/{counts['census_pcs']:,} occurrences |",
        f"| Distinct extracted PCs | {counts['unique_packet_pcs']:,} |",
        f"| Instruction instances / forms | {counts['instances']:,} / {counts['forms']:,} |",
        f"| Executable bytes partitioned | {sum(partition.values()):,}/{total:,} |", '',
        'The census covers extracted source instructions. Rejected and deferred bytes '
        'remain visible in the whole-library partition. Verified exact-PC promotion is unmeasured.', '',
        '| Executable byte category | Bytes |', '| --- | --- |',
        *(f'| {name} | {count:,} |' for name, count in sorted(partition.items())), '',
        'Import records and unresolved prototypes: `boundary-survey.json`. Extraction '
        'rejections: `rejected_decode.jsonl.gz`. Machine summary: `funnel-report.json`.', '',
        *_untranslated_section(report['untranslated']),
        'Dominant extraction reasons:', '',
        *(f'- {name}: {count:,}' for name, count in sorted(extraction['reason_counts'].items(),
                                                        key=lambda item: (-item[1], item[0]))[:5]), '',
        'Phase times: '+', '.join(f'{name}={seconds:.2f}s' for name, seconds in report['phase_seconds'].items())+'.', '',
        f"Static survey cache hits: {report['cache']['hits']}. The strict linker requires complete "
        'import contracts; Java/JNI startup and runtime qualification remain separate work.', '',
    ]
    return '\n'.join(rows)


def _untranslated_section(rows):
    if not rows:
        return []
    return [f'**{len(rows):,} functions have no translation. The program stops if it calls one:**', '',
            *(f"- `{row['name']}`: {row['reason']}{' (accepted)' if row['accepted'] else ''}" for row in rows[:50]),
            *([f'- and {len(rows)-50:,} more in `funnel-report.json`'] if len(rows) > 50 else []), '']


def _untranslated_code(source, packets, rejected, accepted=()):
    """What the product would lack: rejected functions and code no packet enters."""
    with source.open('rb') as handle:
        addresses = [int(section['sh_addr']) for section in ELFFile(handle).iter_sections()]
    entries, formed = set(), FormedPointers(source)
    for packet in packets:
        entries |= packet_entries(packet, addresses)
        formed.add_packet(packet)
    rows, seen = [], set()
    for item in rejected:
        boundary = (item.get('entry_evidence') or {}).get('boundary') or {}
        address = (addresses[boundary['section_index']]+boundary['section_offset']
                   if 'section_offset' in boundary else None)
        if address in entries:
            continue  # a later recovery translated it from other evidence
        seen.add(address)
        rows.append(dict(address=address, name=item['symbol'], reason=item['reason']))
    rows += [dict(address=address, name=name, reason='no extracted function starts here')
             for address, name in sorted({**formed.missing(), **missing_code(source, entries)}.items())
             if address not in seen]
    for row in rows:
        row['accepted'] = is_accepted(row['address'], row['name'], accepted)
    return rows


def run_static_funnel(source: Path, output: Path, *, library: str | None = None,
                      reporter=None, workers: int | None = None,
                      runtime_reference: tuple[Path, Path] | None = None,
                      cache_root: Path = STATIC_CACHE, compact_index: bool = False,
                      accepted_untranslated: tuple[str, ...] = ()):
    workers = len(os.sched_getaffinity(0)) if workers is None else workers
    if workers < 1:
        raise InputError('SR_FUNNEL_WORKERS: workers must be positive')
    source, output = source.resolve(), output.resolve()
    if not source.is_file():
        raise InputError('SR_FUNNEL_INPUT: source ELF is missing')
    if output.exists():
        raise InputError('SR_FUNNEL_OUTPUT: fresh output directory required')
    output.mkdir(parents=True)
    library = library or source.name
    reporter = reporter or ProgressReporter(script_name='sr-static-funnel')
    stages = ('inventory', 'extraction', 'ownership', 'census', 'report')
    workflow = WorkflowProgress(output/'progress.json', campaign='SR static funnel: '+library,
                                stages=stages, reporter=reporter, aggregate_progress=True,
                                eta_scope='phase')
    report = dict(schema='armport_sr_static_funnel_v1', library=library,
                  decision='IN_PROGRESS', qualification='NOT_RUN', execution='NOT_RUN',
                  exact_pc_promotion=dict(status='UNMEASURED', numerator=None, denominator=None),
                  phase_seconds={}, cache=dict(hits=0, accessed=False))
    phase = 'inventory'
    started = time.monotonic()
    try:
        with workflow.stage(phase):
            reporter.report(stage=phase, phase='Indexing ELF metadata and every dynamic import', progress=0)
            inventory = inventory_elf(source)
            write_json(output/'module_inventory.json', inventory)
            boundary = survey_boundary_imports([BoundaryImage(library, source)])
            write_json(output/'boundary-survey.json', boundary)
            symbols = inventory['symbols']
            report['source'] = dict(path=str(source), bytes=source.stat().st_size,
                                    sha256=inventory['input_sha256'], elf=inventory['elf'])
            report['imports'] = {key: boundary[key] for key in (
                'total_imports', 'accounted_imports', 'undeclared_imports', 'category_counts')}
            report['startup'] = dict(jni_exports=len(inventory['jni']['exports']),
                java_exports=sum(name.startswith('Java_') for name in inventory['jni']['exports']),
                jni_onload='JNI_OnLoad' in inventory['jni']['exports'],
                native_activity=any(s['name']=='ANativeActivity_onCreate' for s in symbols['exports']))
            report['phase_seconds'][phase] = round(time.monotonic()-started, 3)
        phase, started = 'extraction', time.monotonic()
        reporter.report(stage=phase, phase='Checking static survey cache', progress=0)
        inputs = {'source': source}
        if runtime_reference is not None:
            inputs.update(zip(('runtime-object', 'runtime-evidence'), runtime_reference, strict=True))
        cache = StaticStageCache(
            stage='sr-static-funnel', parameters=dict(library=library, source_name=source.name),
            inputs=inputs, script=Path(__file__), files=SURVEY_ARTIFACTS,
            summary='extraction-summary.json', decision='SURVEY_COMPLETE', cache_root=cache_root,
        )
        restored = output/'.restored-survey'
        cached = cache.restore(restored)
        hit = cached is not None
        report['cache'] = dict(hits=int(hit), misses=int(not hit), accessed=True,
                               binding_seconds=round(cache.binding_seconds, 3))
        if hit:
            for name in SURVEY_ARTIFACTS:
                destination = output/name
                destination.parent.mkdir(parents=True, exist_ok=True)
                (restored/name).rename(destination)
            (restored/'census').rmdir()
            restored.rmdir()
        packet_path = output/'functions.jsonl.gz'
        packet_count = 0
        decode_rounds = []
        final_redecodes = None
        def scan_progress(_stage, detail):
            nonlocal final_redecodes
            if detail["phase"] == "candidate_discovery" and "round" in detail:
                decode_rounds.append({key: detail[key] for key in (
                    "round", "candidates", "cache_hits", "cache_misses", "seconds",
                    "decode_worklist", "workers") if key in detail})
            if "final_redecodes" in detail:
                final_redecodes = detail["final_redecodes"]
            reporter.report(stage="extraction", **detail)
        with workflow.stage(phase):
            if hit:
                reporter.report(stage=phase, phase='Restored complete static extraction', progress=100)
                report['extraction'] = cached['extraction']
            else:
                reporter.report(stage=phase, phase='Strict source extraction; streaming packets', progress=0)
                incomplete = output/'functions.incomplete.jsonl.gz'
                with incomplete.open('wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as stream:
                    def sink(packet):
                        nonlocal packet_count
                        stream.write(_jsonl_record(packet))
                        packet_count += 1
                    _, rejected = scan_elf(source, packet_sink=sink, workers=workers,
                        progress=scan_progress, runtime_reference=runtime_reference)
                incomplete.rename(packet_path)
                write_gzip_jsonl(output/'rejected_decode.jsonl.gz', rejected)
                report['extraction'] = dict(function_packets=packet_count, rejected_candidates=len(rejected),
                    reason_counts=dict(Counter(r['reason'] for r in rejected).most_common()))
            report['decode_work'] = dict(rounds=decode_rounds, final_redecodes=final_redecodes,
                                         configured_workers=workers)
            report['phase_seconds'][phase] = round(time.monotonic()-started, 3)
        phase, started = 'ownership', time.monotonic()
        with workflow.stage(phase):
            reporter.report(stage=phase, phase='Partitioning executable bytes from source evidence', progress=0)
            ownership_path = output/'executable-ownership.json'
            if hit:
                ownership = read_json(ownership_path)
            else:
                ownership = build_executable_ownership(inventory, read_jsonl(packet_path), rejected,
                                                        image=source.read_bytes())
                write_json(ownership_path, ownership)
            report['executable_bytes'] = ownership['denominator']
            report['phase_seconds'][phase] = round(time.monotonic()-started, 3)
        phase, started = 'census', time.monotonic()
        with workflow.stage(phase):
            reporter.report(stage=phase, phase='Canonical SR census over extracted source PCs', progress=0)
            if hit:
                census = read_json(output/'census'/'census-summary.json')
            else:
                census = run_sr_form_census(source=source, packets=packet_path, library=library,
                                           executable_ownership=ownership_path, output_dir=output/'census')
            report['census'] = dict(decision=census['gate']['decision'], counts=census['counts'],
                                     failed_checks=census['gate']['failed'])
            report['phase_seconds'][phase] = round(time.monotonic()-started, 3)
            if census['status'] != 'passed':
                raise InputError('SR_FUNNEL_CENSUS: canonical census gate failed')
        phase, started = 'report', time.monotonic()
        with workflow.stage(phase):
            reporter.report(stage=phase, phase='Publishing aggregate static funnel', progress=0)
            families = Counter()
            for row in read_jsonl(output/'census/forms.jsonl'):
                families[row['form_key']['base_mnemonic']] += row['pc_count']
            report['instruction_families'] = dict(families.most_common())
            if (sum(report['executable_bytes']['byte_counts'].values()) !=
                    report['executable_bytes']['executable_bytes']):
                raise InputError('SR_FUNNEL_ACCOUNTING: executable byte partition is incomplete')
            if boundary['accounted_imports'] != boundary['total_imports']:
                raise InputError('SR_FUNNEL_ACCOUNTING: dynamic import accounting is incomplete')
            if sha256_file(source) != inventory['input_sha256']:
                raise InputError('SR_FUNNEL_SOURCE: source changed during survey')
            if not hit:
                write_json(output/'extraction-summary.json', dict(
                    decision='SURVEY_COMPLETE', extraction=report['extraction']))
            publication = None if hit else cache.publish(output)
            if compact_index:
                report['jsonl_indexes'] = {}
                for member in ('functions.jsonl.gz', 'census/instances.jsonl.gz'):
                    reporter.report(stage=phase, phase=f'Index {member}', progress=0)
                    report['jsonl_indexes'][member] = publish_compact_index(output/member)
            report['cache']['publication'] = publication
            cache.report(reporter, hit=hit, publication=publication)
            # The survey is complete either way; only a complete translation
            # may go on to emission.
            report['untranslated'] = untranslated = _untranslated_code(
                source, read_jsonl(packet_path), read_jsonl(output/'rejected_decode.jsonl.gz'),
                accepted_untranslated)
            stopped = any(not row['accepted'] for row in untranslated)
            report['decision'] = 'UNTRANSLATED_CODE' if stopped else 'SURVEY_COMPLETE'
            report['readiness'] = 'EXTRACTION_INCOMPLETE' if stopped else 'QUALIFICATION_REQUIRED'
            report['phase_seconds'][phase] = round(time.monotonic()-started, 3)
            write_json(output/'funnel-report.json', report)
            (output/'README.md').write_text(format_static_funnel(report), encoding='utf-8')
    except BaseException as error:
        report.update(decision='STOP', failed_stage=phase, error_type=type(error).__name__,
                      reason=str(error)[:500])
        write_json(output/'funnel-report.json', report)
        raise
    return report
