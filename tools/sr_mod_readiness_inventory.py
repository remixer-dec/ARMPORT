#!/usr/bin/env python3
"""Freeze existing starter mod declarations; discovery never implies readiness."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

from armport.io import env_setting
from armport.progress_reporting import ProgressReporter


def builtin_blocks(text):
    tokens = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|[()]', re.S)
    for match in re.finditer(r'\bbuiltIn\s*\(', text):
        line_prefix = text[text.rfind('\n', 0, match.start())+1:match.start()]
        if re.search(r'\bfun\s*$', line_prefix):
            continue
        depth = 1
        for token in tokens.finditer(text, match.end()):
            value = token.group()
            if value == '(':
                depth += 1
            elif value == ')':
                depth -= 1
                if depth == 0:
                    yield text[match.end():token.start()]
                    break
        else:
            raise ValueError('UNTERMINATED_BUILTIN_DECLARATION')


def patch_hooks(block):
    records = [dict(label=m[1], offset=int(m[2], 0), bytes=int(m[3]))
               for m in re.finditer(r'\bpatchHook\s*\(\s*"([^"\n]+)"\s*,\s*(0x[0-9a-fA-F]+|[0-9]+)\s*,\s*([0-9]+)', block)]
    if len(records) != len(re.findall(r'\bpatchHook\s*\(', block)):
        raise ValueError('NONLITERAL_PATCH_HOOK_DECLARATION')
    return records


def audit_builtin_patch_spans(text, declarations):
    """Compare the complete compiler cohort with frozen launcher declarations."""
    declared = [(row['offset'], row['bytes']) for block in builtin_blocks(text)
                for row in patch_hooks(block)]
    extracted = [(row['rva'], len(bytes.fromhex(row['expected']))) for row in declarations]
    left, right = Counter(declared), Counter(extracted)
    missing, extra = sum((right-left).values()), sum((left-right).values())
    if missing or extra:
        raise ValueError('PATCH_METADATA_SCOPE_DIFFERS missing=%d extra=%d' % (missing, extra))
    return dict(decision='PASS', source_spans=len(extracted), metadata_spans=len(declared))


def inventory(framework, hook_map):
    text = (framework/'src/app/src/main/kotlin/com/taleworlds/mbwarband/mods/BuiltInMods.kt').read_text()
    constants = {}
    for match in re.finditer(r'\bconst\s+val\s+([A-Z][A-Z0-9_]*)\s*=\s*"([^"\\\n$]+)"', text):
        if match[1] in constants:
            raise ValueError('AMBIGUOUS_BUILTIN_CONSTANT')
        constants[match[1]] = match[2]
    entries = {row['arm32_offset'] for row in hook_map['map']}
    rows = []
    for block in builtin_blocks(text):
        identifier = re.search(r'\bid\s*=\s*(?:"([^"\\\n$]+)"|([A-Z][A-Z0-9_]*))\s*,', block)
        if not identifier:
            raise ValueError('BUILTIN_ID_REQUIRED')
        identifier = identifier[1] or constants.get(identifier[2])
        if not identifier:
            raise ValueError('LITERAL_BUILTIN_ID_CONSTANT_REQUIRED')
        functions = [dict(label=m[1], offset=int(m[2], 0), map_entry=int(m[2], 0) in entries)
                     for m in re.finditer(r'\bfunctionHook\s*\(\s*"([^"\n]+)"\s*,\s*(0x[0-9a-fA-F]+|[0-9]+)', block)]
        patches = patch_hooks(block)
        imports = [dict(label=m[1], library=m[2], symbol=m[3]) for m in re.finditer(
            r'\bimportHook\s*\(\s*"([^"\n]+)"\s*,\s*"([^"\n]+)"\s*,\s*"([^"\n]+)"', block)]
        for name, records in [('functionHook', functions), ('patchHook', patches), ('importHook', imports)]:
            if len(records) != len(re.findall(r'\b'+name+r'\s*\(', block)):
                raise ValueError('NONLITERAL_HOOK_DECLARATION_'+identifier)
        rows.append(dict(id=identifier, origin='compiled_builtin', status='UNVERIFIED', function_hooks=functions,
                         source_patches=patches, import_hooks=imports, compile_verified=False,
                         abi_verified=False, device_verified=False))
    if not rows or len({row['id'] for row in rows}) != len(rows):
        raise ValueError('UNIQUE_COMPLETE_MOD_DECLARATIONS_REQUIRED')
    packages = []
    for directory in ('mods', 'diagnostics'):
        for manifest in sorted((framework/directory).glob('*/manifest.json')):
            value = json.loads(manifest.read_text())
            identifier = value.get('id')
            if not isinstance(identifier, str) or not identifier:
                raise ValueError('PACKAGE_MOD_ID_REQUIRED')
            functions, patches, imports = [], [], []
            for hook in value.get('hooks', []):
                mechanism = hook['mechanism']
                if mechanism == 'SHADOWHOOK_UNIQUE':
                    offset = int(str(hook['offset']), 0)
                    functions.append(dict(label=hook['id'], offset=offset, map_entry=offset in entries))
                elif mechanism == 'PATCH':
                    patches.append(dict(label=hook['id'], offset=int(str(hook['offset']), 0), bytes=hook['length']))
                elif mechanism == 'BYTEHOOK_IMPORT':
                    imports.append(dict(label=hook['id'], library=hook['caller'], symbol=hook['symbol']))
                else:
                    raise ValueError('UNKNOWN_HOOK_MECHANISM_'+mechanism)
            packages.append(dict(manifest=str(manifest.relative_to(framework)),
                                 id=identifier, status='UNVERIFIED', scope=directory))
            rows.append(dict(id=identifier, origin=directory, status='UNVERIFIED', function_hooks=functions,
                             source_patches=patches, import_hooks=imports, compile_verified=False,
                             abi_verified=False, device_verified=False))
    if len({row['id'] for row in rows}) != len(rows):
        raise ValueError('DUPLICATE_MOD_ID')
    counts = Counter()
    for row in rows:
        counts['function_hooks'] += len(row['function_hooks'])
        counts['mapped_function_hooks'] += sum(item['map_entry'] for item in row['function_hooks'])
        counts['source_patch_sites'] += len(row['source_patches'])
        counts['import_hooks'] += len(row['import_hooks'])
        counts['mods_with_source_patches'] += bool(row['source_patches'])
        counts['compiled_builtins'] += row['origin'] == 'compiled_builtin'
        counts['package_mods'] += row['origin'] == 'mods'
        counts['diagnostic_packages'] += row['origin'] == 'diagnostics'
    return dict(schema='armport_sr_existing_mod_readiness_v1', decision='NOT_READY',
                verified_mods=0, total_mods=len(rows), counts=dict(counts), mods=rows,
                package_sources=packages, framework='existing ModFramework',
                requirements=['ARM64 compile', 'guest data/call/patch ABI adaptation',
                              'framework selection/conflicts', 'device behavior and uninstall'],
                readiness='Every existing selectable mod must pass; disabled or hidden mods are not verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, default=env_setting('ARMPORT_MOD_FRONTEND_DIR'),
                        help='mod frontend project (default: ARMPORT_MOD_FRONTEND_DIR)')
    parser.add_argument('--hook-map', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.framework is None:
        parser.error('set ARMPORT_MOD_FRONTEND_DIR or pass --framework')
    reporter = ProgressReporter(script_name='ARM64 existing starter mods')
    reporter.report(stage='Read-only declaration inventory', phase='running', progress=0)
    result = inventory(args.framework, json.loads(args.hook_map.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        stream.write(json.dumps(result, indent=2)+'\n')
    counts = result['counts']
    print('mods verified=0/%d function_map=%d/%d patch_sites=%d imports=%d source_packages=%d ready=no' % (
          result['total_mods'], counts['mapped_function_hooks'], counts['function_hooks'],
          counts['source_patch_sites'], counts['import_hooks'], len(result['package_sources'])))
    reporter.report(stage='All existing mods: 0/%d verified' % result['total_mods'],
                    phase='inventory complete; compatibility work pending', progress=0, cpus_active=0)


if __name__ == '__main__':
    main()
