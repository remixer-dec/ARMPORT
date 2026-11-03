#!/usr/bin/env python3
"""Render an existing SR static funnel as a self-contained HTML report."""
import argparse
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path


def display(value):
    if value is None:
        return 'Not measured'
    if isinstance(value, bool):
        return 'Yes' if value else 'No'
    if isinstance(value, int):
        return f'{value:,}'
    if isinstance(value, float):
        return f'{value:,.3f}'
    return str(value)


def render(report, *, source=None, run=None, gap_audit=None):
    def text(value):
        return escape(display(value))

    def table(title, rows):
        rows = list(rows)
        if not rows:
            return ''
        body = ''.join(f'<tr><th scope="row">{text(k)}</th><td>{text(v)}</td></tr>' for k, v in rows)
        return f'<section><h2>{text(title)}</h2><table>{body}</table></section>'

    def fields(obj, names):
        return [(name.replace('_', ' ').capitalize(), obj.get(name)) for name in names]

    def ranked(obj):
        return sorted(obj.items(), key=lambda item: (-item[1], item[0]))

    library = report.get('library', 'SR funnel')
    decision = report.get('decision', 'UNKNOWN')
    exit_code = (run or {}).get('returncode')
    stopped = decision == 'STOP' or (exit_code is not None and exit_code != 0)
    census = report.get('census', {})
    counts = census.get('counts', {})
    extraction = report.get('extraction', {})
    status = 'STOPPED' if stopped else decision
    status_rows = [('Survey decision', decision), ('Census gate', census.get('decision'))]
    if exit_code is not None:
        status_rows.append(('Run wrapper exit code', exit_code))
    for obj in (report, run or {}):
        status_rows.extend((key.replace('_', ' ').capitalize(), obj[key])
                           for key in ('failed_stage', 'reason') if obj.get(key))
    status_rows += [('Function packets', extraction.get('function_packets')),
                    ('Rejected candidates', extraction.get('rejected_candidates')),
                    ('Census PC occurrences', counts.get('census_pcs')),
                    ('Distinct instruction PCs', counts.get('unique_packet_pcs'))]
    parts = [table('Run status', status_rows)]

    families = ranked(report.get('instruction_families', {}))
    total = sum(count for _, count in families)
    if families and total:
        rows = ''.join(
            f'<tr><th scope="row">{text(name)}</th><td class="number">{count:,}</td>'
            f'<td class="number">{100*count/total:.2f}%</td>'
            f'<td class="bar"><span style="width:{100*count/total:.4f}%"></span></td></tr>'
            for name, count in families)
        parts.append('<section><h2>Instruction distribution</h2>'
            f'<p>{len(families):,} instruction families · {total:,} classified instruction PCs. '
            'Percentages use the sum of family counts; packet occurrence counts are shown separately below.</p>'
            '<div class="distribution"><table><thead><tr><th>Instruction</th><th>Instruction PCs</th>'
            '<th>Share</th><th>Distribution</th></tr></thead><tbody>'+rows+'</tbody></table></div></section>')
    else:
        parts.append('<section><h2>Instruction distribution unavailable</h2>'
            '<p>This summary contains no instruction distribution. The survey may have stopped before '
            'publishing it. No instruction counts are inferred from missing data.</p></section>')

    if gap_audit:
        labels = {
            'ALREADY_ACCOUNTED': 'Rejection records fully covered by accepted ownership',
            'UNRESOLVED': 'Records with unresolved ownership',
            'A32_FRAME_PROVED_REQUIRES_EXTRACTION': 'ARM frame proved; fresh extraction required',
            'ISA_STATE_UNPROVEN': 'ARM/Thumb mode unproven',
            'CONTROL_DATA_CONFLICT': 'Control flow intersects embedded data',
            'UNRESOLVED_INDIRECT_CONTROL': 'Unresolved indirect control flow',
            'REACHABLE_DECODE_STOP': 'Decoder stops on a reachable path',
            'UNEXPLAINED_EXTENT': 'Unexplained bytes in candidate extent',
            'NO_INLINE_COMPACT_CORE_UNWIND': 'No inline compact core unwind evidence',
            'UNSUPPORTED_COMPACT_CORE_UNWIND': 'Unsupported compact unwind operations',
            'CORE_FRAME_CORRESPONDENCE_UNPROVED': 'Core frame or control flow correspondence unproven',
            'NO_SUPPORTED_COMPACT_UNWIND': 'No supported compact unwind evidence',
            'UNSUPPORTED_COMPACT_UNWIND': 'Unsupported compact unwind operations',
            'UNWIND_FRAME_CORRESPONDENCE_UNPROVED': 'Unwind frame or control flow correspondence unproven',
        }
        parts.append(table('Gap classification', ((labels.get(k, k), v)
            for k, v in ranked(gap_audit.get('disposition_counts', {})))))
        parts.append('<p>Rejection records can overlap accepted functions. Fully covered records do not '
            'represent missing code. Record counts can overlap each other; the executable byte '
            'ownership table below counts unique bytes. An unproven entry is not classified as data.</p>')
        parts.append(table('Rejection categories', ((labels.get(k, k), v)
            for k, v in ranked(gap_audit.get('reason_counts', {})))))
        parts.append(table('Missing ISA evidence for unresolved regions', ((labels.get(k, k), v)
            for k, v in ranked(gap_audit.get('state_evidence_gap_counts', {})))))

    parts.append(table('Instruction sets (distinct PCs)', sorted(counts.get('isa_pcs', {}).items())))
    parts.append(table('Phase time (seconds)', report.get('phase_seconds', {}).items()))
    imports = report.get('imports', {})
    parts.append(table('Imports', fields(imports, ('total_imports', 'accounted_imports', 'undeclared_imports'))
        + sorted(imports.get('category_counts', {}).items())))
    reasons = ranked(extraction.get('reason_counts', {}))
    if reasons:
        parts.append('<details><summary>Extraction rejection details — '
            f'{text(extraction.get("rejected_candidates"))} candidates, {len(reasons):,} reasons</summary>'
            +table('Rejection reasons', reasons)+'</details>')
    ownership = report.get('executable_bytes', {})
    parts.append(table('Executable byte ownership', [('Total executable bytes', ownership.get('executable_bytes'))]
        + sorted(ownership.get('byte_counts', {}).items())))
    parts.append(table('Canonical census', fields(counts, ('packets', 'packet_pcs', 'unique_packet_pcs',
        'census_pcs', 'mapped_pcs', 'instances', 'forms', 'shared_tail_duplicate_claims', 'unknown_or_undecodable'))))
    parts.append(table('Failed census checks', [(str(i+1), value)
        for i, value in enumerate(census.get('failed_checks', []))]))
    parts.append(table('Execution and cache', fields(report, ('qualification', 'execution'))
        + [('Exact-PC execution promotion', report.get('exact_pc_promotion', {}).get('status'))]
        + fields(report.get('cache', {}), ('accessed', 'hits'))))
    provenance = ('<p class="source">Summary: '+text(source)+'</p>') if source else ''
    generated = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{text(library)} — {text(status)} — funnel report</title>
<style>
body{{font:16px system-ui,sans-serif;line-height:1.5;max-width:1100px;margin:36px auto;padding:0 20px;color:#17212b;background:#f5f7fa}}
h1{{margin-bottom:4px}}h2{{font-size:1.2rem;margin-top:0}}section,details{{background:white;border:1px solid #d8e0e8;border-radius:8px;padding:20px;margin:20px 0}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:8px;border-bottom:1px solid #edf0f4;text-align:left;overflow-wrap:anywhere}}th{{font-weight:500}}section>table th{{width:65%}}td{{font-variant-numeric:tabular-nums}}p{{color:#475569}}.source{{font-size:.85rem;overflow-wrap:anywhere}}.status{{font-weight:700;color:{'#a51d25' if stopped else '#173f66'}}}summary{{cursor:pointer;font-weight:600}}
.distribution{{max-height:600px;overflow:auto}}thead{{position:sticky;top:0;background:#edf2f7}}.number{{text-align:right;white-space:nowrap}}.bar{{width:32%}}.bar span{{display:block;background:#3279b8;height:16px;min-width:1px;border-radius:2px}}@media print{{body{{background:white;margin:0}}section{{break-inside:avoid}}.distribution{{max-height:none;overflow:visible}}thead{{position:static}}}}
</style></head><body><h1>{text(library)}</h1><p class="status">Static survey · {text(status)}</p>
{provenance}<p class="source">Generated {generated}. Survey completion describes source accounting; translation and execution have separate gates.</p>
{''.join(parts)}</body></html>'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='funnel-report.json or its survey directory')
    parser.add_argument('-o', '--output', type=Path, help='default: funnel-report.html beside the input')
    parser.add_argument('--gap-audit', type=Path, help='matching sr_extraction_gap_audit.py result')
    args = parser.parse_args()
    source = args.input/'funnel-report.json' if args.input.is_dir() else args.input
    output = args.output or source.with_suffix('.html')
    if output.resolve() == source.resolve():
        parser.error('output must differ from input')
    try:
        report = json.loads(source.read_text(encoding='utf-8'))
        if report.get('schema') != 'armport_sr_static_funnel_v1':
            parser.error('expected an SR static funnel report')
        run_path = source.parent.parent/'result.json'
        run = json.loads(run_path.read_text()) if run_path.is_file() else None
        audit = json.loads(args.gap_audit.read_text()) if args.gap_audit else None
        if audit and (audit.get('schema') != 'armport_extraction_gap_audit_v1'
                or audit.get('decision') != 'CLASSIFIED'
                or Path(audit.get('survey', '')).resolve() != source.parent.resolve()
                or audit.get('rejection_records') != report.get('extraction', {}).get('rejected_candidates')):
            parser.error('gap audit must match this completed survey')
        output.write_text(render(report, source=str(source.resolve()), run=run, gap_audit=audit), encoding='utf-8')
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f'HTML report: {output}')


if __name__ == '__main__':
    main()
