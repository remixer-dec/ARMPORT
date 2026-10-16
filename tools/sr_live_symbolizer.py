#!/usr/bin/env python3
"""Compose an offline linked map for the current product's image ownership."""
import argparse
import gzip
from pathlib import Path
import tempfile
from armport.sr_module import load_product_module_inputs
from armport.sr_symbolizer import write_symbolizer_artifact
from armport.progress_reporting import ProgressReporter


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module-config',type=Path,required=True)
    p.add_argument('--libraries',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.exists(): p.error('new offline-map namespace required')
    inputs=load_product_module_inputs(a.module_config)
    reporter=ProgressReporter(script_name='sr-L1-symbolizer')
    reporter.report(stage='sr-L1',phase='offline-map',progress=0,cpus_active=1,cpus_total=1)
    with tempfile.TemporaryDirectory(prefix='offline-map-',dir=a.output.parent) as temporary:
        libraries={}
        for library in inputs.product['libraries']:
            name=library['name']; directory=Path(temporary)/name;directory.mkdir()
            with gzip.GzipFile(directory/'sr-map.jsonl.gz','wb',mtime=0) as maps, (directory/'entries.jsonl').open('wb') as entries:
                for image in inputs.product['images']:
                    if image['owner']!=name: continue
                    source=inputs.images[image['name']]['emit_dir']
                    with gzip.open(source/'sr-map.jsonl.gz','rb') as stream:
                        while chunk:=stream.read(1024*1024): maps.write(chunk)
                    with (source/'entries.jsonl').open('rb') as stream:
                        while chunk:=stream.read(1024*1024): entries.write(chunk)
            libraries[name]=directory
        report=write_symbolizer_artifact(libraries,a.output,build_id=inputs.build_id,
                     linked_images={name:a.libraries/name for name in libraries},include_trap_stubs=True)
    reporter.report(stage='sr-L1',phase='offline-map-complete',progress=100,cpus_active=0,cpus_total=1)
    print(f"offline_map={report['decision']} build_id={inputs.build_id} functions={report['functions']} instructions={report['instructions']} link_kit_bytes={report['link_kit_bytes']}")

if __name__=='__main__': main()
