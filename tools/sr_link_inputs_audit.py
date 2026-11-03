#!/usr/bin/env python3
"""Check every translated import target before instruction qualification."""
import argparse
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_module import audit_product_link_inputs, load_product_module_inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--progress-server', default='http://192.168.64.1:8765')
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_LINK_INPUTS: fresh output required')
    reporter = ProgressReporter(script_name='sr-link-inputs-audit', server=args.progress_server)
    report = audit_product_link_inputs(load_product_module_inputs(args.config),
                                       progress_callback=reporter.report)
    write_json(args.output, report)
    print('link-inputs=%s libraries=%d required=%d unresolved=%d' % (
        report['decision'], len(report['libraries']),
        sum(row['required'] for row in report['libraries'].values()), report['unresolved']))
    for failure in report['failures'][:12]:
        print(failure)
    return 0 if report['decision'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
