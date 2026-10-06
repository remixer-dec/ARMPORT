#!/usr/bin/env python3
"""Read-only native-route gate for an entire predeclared replay cohort."""
import argparse
from pathlib import Path
from armport.io import write_json
from armport.sr_trace import TraceError
from armport.sr_trace_overlay import audit_product_replay_cohort


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link-kit",type=Path,required=True)
    parser.add_argument("--plan",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    try:
        if args.report.exists(): raise TraceError("SR_E2_PRODUCT_COHORT: fresh report required")
        result=audit_product_replay_cohort(args.link_kit,args.plan)
        write_json(args.report,result)
        reasons=",".join(f"{k}:{v}" for k,v in result["reason_counts"].items()) or "none"
        print("sr-e2-product decision=%s gate=%s imports=%d route_slots=%d/%d blocked_imports=%d reasons=%s execution=NOT_RUN" %
              (result["decision"],result["gate"],result["selected_imports"],result["implemented_importer_slots"],
               result["required_importer_slots"],len(result["blocked_imports"]),reasons))
        return 2 if result["decision"]=="STOP" else 0
    except (TraceError,OSError,ValueError,KeyError) as error:
        print(str(error));return 2


if __name__=="__main__":raise SystemExit(main())
