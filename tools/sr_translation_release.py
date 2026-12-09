#!/usr/bin/env python3
"""Freeze a replay-qualified translation and its mod bindings for publication.

The artifact is one publication boundary. Existing emission, evidence and kit
identities keep their contracts; no intermediate identity scheme is added.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_activity_startup import product_activity_startup
from armport.sr_guest_optimizations import fp_status_product
from armport.sr_hook import build_hook_map, hook_entries
from armport.sr_mod_imports import product_import_calls, product_import_inputs, source_imports
from armport.io import tree_identity
from armport.sr_module import _validate_emit_dir, _partial_link, load_product_module_inputs
from armport.sr_product import safe_library_name
from armport.sr_symbolizer import _rebase_records_to_linked_image
from armport.sr_verify_fn import load_function_candidates
from sr_function_campaign_gate import check_run
from sr_mod_code_map import build_rows as build_code_map, build_facts as build_code_facts, map_assembly
from sr_mod_launcher_build import binding_header


SCHEMA = 'armport_sr_qualified_translation_release_v1'
BINDINGS = ('sr-mod-product-binding.h', 'sr_mod_code_map.S', 'sr-product-code-map.bin')
GAME_LIBRARY = 'libMBExpMobile.so'


def release_configuration(path):
    inputs = load_product_module_inputs(path)
    game = inputs.images.get(GAME_LIBRARY)
    if game is None:
        raise InputError(f"QUALIFIED_TRANSLATION: product does not bind {GAME_LIBRARY}")
    # The lifecycle and import readers use the flat compatibility view.
    return dict(mb_source=str(game['source']), prelink_dir=str(inputs.prelink_dir),
                boundary_ledger=str(inputs.boundary_ledger), thunk_kit=str(inputs.thunk_kit)), inputs


def guest_regions(config, entries):
    image = json.loads((Path(config['prelink_dir']) / f'{GAME_LIBRARY}.srimg.json').read_text())
    regions = [dict(offset=r['rva'], size=r['memsz'], writable=bool(r['flags'] & 2))
               for r in image['segments'] if r['flags'] & 4]
    if (not regions or image['rva_low'] != 0
            or image['rva_high'] != max(r['offset'] + r['size'] for r in regions)
            or {(r['guest'] & ~1) - r['arm32_offset'] for r in entries} != {image['guest_base']}):
        raise InputError('QUALIFIED_TRANSLATION_GUEST_REGION_BINDING_DIFFERS')
    return image, regions


def precheck(module_config, libraries, output):
    config, inputs = release_configuration(module_config)
    audit_source_closure(inputs, libraries)
    emit = inputs.images[GAME_LIBRARY]['emit_dir']
    entries = hook_entries(emit)
    guest_regions(config, entries)
    plts, binding = product_import_inputs(config)
    imports = sum(1 for _ in source_imports(plts, **binding))
    output.mkdir()
    write_json(output / 'bindings-summary.json', dict(
        decision='PASS', hook_entries=len(entries), source_imports=imports))
    print(f'translation_release_precheck=PASS entries={len(entries)} imports={imports}')


def release_images_by_emission(inputs, libraries):
    images = {image['emit_dir'].resolve(): image for image in inputs.images.values()}
    if ({Path(row['emit']).resolve() for row in libraries} != images.keys()
            or len(libraries) != len(inputs.images)
            or len({row['name'] for row in libraries}) != len(libraries)):
        raise ValueError('QUALIFIED_TRANSLATION_COMPLETE_IMAGE_COMPOSITION_REQUIRED')
    return images


def audit_source_closure(inputs, libraries, *, packets=None):
    """Use the same source closure check before execution and at publication."""
    from armport.extract_recovery import audit_recoverable_unowned_calls
    from elftools.elf.elffile import ELFFile

    images = release_images_by_emission(inputs, libraries)
    failures = []
    for row in libraries:
        emit = Path(row['emit']).resolve()
        unowned = [r for r in read_jsonl(emit/'sr-map.jsonl.gz')
                   if r.get('transfer') == 'trap:SR_UNOWNED']
        if not unowned:
            continue
        packet_path = Path(row['packets'])
        scan = packet_path.parent
        rejection = next((scan/name for name in ('rejected_decode.jsonl.gz', 'rejected_decode.jsonl')
                          if (scan/name).is_file()), None)
        if rejection is None:
            raise ValueError('QUALIFIED_TRANSLATION_UNOWNED_SOURCE_AUDIT_REQUIRED')
        packet_rows = packets[row['name']] if packets is not None else list(read_jsonl(packet_path))
        with images[emit]['source'].open('rb') as stream:
            closure = audit_recoverable_unowned_calls(ELFFile(stream), packet_rows,
                        list(read_jsonl(rejection)), unowned)
        if closure['decision'] != 'PASS':
            failures.append('library=%s entries=%d calls=%d' %
                            (row['name'], closure['recoverable_entries'], closure['recoverable_calls']))
    if failures:
        raise ValueError('QUALIFIED_TRANSLATION_RECOVERABLE_UNOWNED_CALLS ' + ', '.join(failures))


def validate_fresh_execution(summary):
    # Preparation maps contain no execution observations. Their reuse is
    # independent of the fresh source/target result policy checked here and
    # the complete canonical evidence validation below.
    if (summary.get('cache_read_policy', 'fresh') != 'fresh'
            or any(type(summary.get(k)) is not int or summary[k] != 0
                   for k in ('cache_hits', 'source_cache_hits'))):
        raise ValueError('QUALIFIED_TRANSLATION_FRESH_REPLAY_REQUIRED')


def validate_qualification(record):
    """Recompute the canonical exact-PC gate, including independent replay."""
    config, inputs = release_configuration(Path(record['module_config']))
    gate = json.loads(Path(record['qualification_gate']).read_text())
    if (gate.get('decision') != 'PASS' or gate.get('scope') != 'affected_functions'
            or gate.get('fresh_replay') != 'PASS'
            or Path(gate['forward_run']).resolve() == Path(gate['replay_run']).resolve()):
        raise ValueError('QUALIFIED_TRANSLATION_FRESH_AFFECTED_REPLAY_REQUIRED')
    libraries = record['qualification_libraries']
    release_images_by_emission(inputs, libraries)
    # Per-library proofs become one product claim here (T2).
    try:
        fp_status_product({name: json.loads((v['emit_dir']/'emit-summary.json').read_text())
                           for name, v in inputs.images.items()})
    except InputError as error:
        raise ValueError('QUALIFIED_TRANSLATION_FP_STATUS_PRODUCT '+str(error)) from error
    candidates, packets = {}, {}
    for row in libraries:
        name = row['name']
        packet_rows = tuple(read_jsonl(Path(row['packets'])))
        packets[name] = packet_rows
        for candidate in load_function_candidates(library=name, packets=Path(row['packets']),
                emit_library_dir=Path(row['emit']), packet_records=packet_rows):
            key = (name, candidate.function_id)
            if key in candidates:
                raise ValueError('QUALIFIED_TRANSLATION_DUPLICATE_FUNCTION')
            candidates[key] = candidate
    plan_path = Path(gate['plan'])
    plan = list(read_jsonl(plan_path/'pilot-functions.jsonl'))
    summary = json.loads((plan_path/'pilot-summary.json').read_text())
    computed = []
    for key in ('forward_run', 'replay_run'):
        run = Path(gate[key])
        run_summary = json.loads((run/'pilot-summary.json').read_text())
        validate_fresh_execution(run_summary)
        _, actual = check_run(plan, summary, run, candidates, 'affected_functions', packets)
        if any(gate.get(k) != value for k, value in actual.items()):
            raise ValueError('QUALIFIED_TRANSLATION_CANONICAL_GATE_DIFFERS')
        computed.append(actual)
    if computed[0] != computed[1]:
        raise ValueError('QUALIFIED_TRANSLATION_REPLAY_DIFFERS')
    # Old frozen scans may predate recovery rules now used by extraction.
    # A replayed caller need not exercise every call: do not publish an
    # avoidable unowned trap merely because its owner passed sampled replay.
    audit_source_closure(inputs, libraries, packets=packets)
    kit = Path(record['launcher_kit'])
    manifest = json.loads((kit/'manifest.json').read_text())
    if (manifest.get('artifact_identity') != record['launcher_kit_identity']
            or manifest['artifact_identity'] != tree_identity(kit, exclude=('manifest.json',))
            or manifest['build_id'] != inputs.build_id
            or inputs.build_id != record['build_id']):
        raise ValueError('QUALIFIED_TRANSLATION_KIT_BINDING_DIFFERS')
    linker = shutil.which('aarch64-linux-gnu-ld') or shutil.which('ld')
    if linker is None:
        raise ValueError('QUALIFIED_TRANSLATION_PARTIAL_LINKER_REQUIRED')
    # Reuse C5's deterministic partial link to bind the kit's actual objects
    # to the replay's complete emission composition, including support images.
    with tempfile.TemporaryDirectory(prefix='release-object-binding-', dir=kit.parent) as temporary:
        for owner in inputs.product['libraries']:
            objects = [obj for image in inputs.product['images'] if image['owner'] == owner['name']
                       for obj in _validate_emit_dir(inputs.images[image['name']]['emit_dir'])]
            expected = Path(temporary)/(safe_library_name(owner['name'])+'.o')
            _partial_link(linker, objects, expected)
            actual = kit/'libraries'/safe_library_name(owner['name'])/'translated.o'
            if expected.read_bytes() != actual.read_bytes():
                raise ValueError('QUALIFIED_TRANSLATION_REPLAY_OBJECT_BINDING_DIFFERS '+owner['name'])
    return config, inputs, gate


def prepare(module_config, qualification_gate, libraries, kit, linked, output):
    if output.exists():
        raise ValueError('QUALIFIED_TRANSLATION_NEW_NAMESPACE_REQUIRED')
    manifest = json.loads((kit/'manifest.json').read_text())
    record = dict(schema=SCHEMA, build_id=manifest['build_id'],
        module_config=str(module_config.resolve()), qualification_gate=str(qualification_gate.resolve()),
        qualification_libraries=libraries, launcher_kit=str(kit.resolve()),
        launcher_kit_identity=manifest['artifact_identity'])
    config, inputs, gate = validate_qualification(record)
    declaration = json.loads((kit/'launcher-integration.json').read_text())
    names = declaration['translated_libraries']
    if set(names) != {r['name'] for r in inputs.product['libraries']}:
        raise ValueError('QUALIFIED_TRANSLATION_NATIVE_OWNER_SET_DIFFERS')
    hook_map = build_hook_map(inputs.images['libMBExpMobile.so']['emit_dir'],
        linked/'libMBExpMobile.so', build_id=inputs.build_id)
    image, regions = guest_regions(config, hook_map['map'])
    imports = product_import_calls(config, linked)
    startup = product_activity_startup(Path(config['mb_source']),
        Path(config['prelink_dir']) / 'libMBExpMobile.so.srimg', hook_map)
    header = binding_header(dict(hook_map_entries=len(hook_map['map']), guest_image_regions=regions),
        hook_map, imports, startup).encode()
    # Derive instruction coordinates from the same qualified emission and
    # linked image as the entry/import maps, never a separately supplied map.
    fields = ('symbol', 'function', 'rva', 'guest_pc', 'isa', 'size', 'host_start', 'host_end',
              'engine_lowering', 'engine_region', 'engine_reentry', 'fp_status_batch',
              'nzcv_live', 'fact_regs', 'folded_words')
    emit_dir = inputs.images['libMBExpMobile.so']['emit_dir']
    rows = [{k:r[k] for k in fields if k in r} for r in read_jsonl(
        emit_dir/'sr-map.jsonl.gz')]
    lowering = json.loads((emit_dir/'emit-summary.json').read_text()).get('engine_lowering')
    linked_rows = _rebase_records_to_linked_image(rows, linked/'libMBExpMobile.so')
    blob, counts = build_code_map(linked_rows, engine_lowering=lowering, scoped_regions=True)
    # Patch-layer facts (T3/T4/T6) follow the map in the same binary.
    from sr_mod_source_control import source_controls
    game_packets = next(row for row in libraries if row['name'] == 'libMBExpMobile.so')
    controls = source_controls(read_jsonl(Path(game_packets['packets'])),
        inputs.images['libMBExpMobile.so']['source'], image['guest_base'])
    facts = build_code_facts(linked_rows, source_controls=controls)
    counts['bounded_source_switches'] = len(controls)
    counts['fact_bytes'] = len(facts)
    assembly = map_assembly('sr-product-code-map.bin', len(blob), len(facts)).encode()
    blob += facts
    output.mkdir()
    write_json(output/'hook-map.json', hook_map)
    artifact = output/'translation-baseline.tar'
    with tarfile.open(artifact, 'x') as archive:
        for name in names:
            archive.add(linked/name, arcname='libraries/'+name, recursive=False)
        for name, data in zip(BINDINGS, (header, assembly, blob), strict=True):
            item=tarfile.TarInfo(name); item.size=len(data)
            archive.addfile(item, io.BytesIO(data))
    record.update(artifact=artifact.name, artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        translated_libraries=names, exact_pc=gate['exact_pc'], hook_entries=len(hook_map['map']),
        import_calls=len(imports), instruction_map=counts, decision='PASS', publication='NONE')
    write_json(output/'translation-release.json', record)
    print('translation_release=PREPARED exact_pc=%d/%d entries=%d instructions=%d publication=NONE' %
        (gate['exact_pc']['numerator'], gate['exact_pc']['denominator'], len(hook_map['map']), counts['instructions']))


def load_release(path):
    """Return an intact release; debug opt-in may reuse it without replaying qualification."""
    record = json.loads(path.read_text())
    if record.get('schema') != SCHEMA or record.get('decision') != 'PASS':
        raise ValueError('QUALIFIED_TRANSLATION_RELEASE_REQUIRED')
    if os.environ.get('ARMPORT_UNQUALIFIED_DEBUG') != '1':
        validate_qualification(record)
    artifact = path.parent/record['artifact']
    payload = artifact.read_bytes()
    if hashlib.sha256(payload).hexdigest() != record['artifact_sha256']:
        raise ValueError('QUALIFIED_TRANSLATION_ARTIFACT_CHANGED')
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        expected = {'libraries/'+n for n in record['translated_libraries']} | set(BINDINGS)
        members = archive.getmembers()
        if len(members) != len(expected) or {m.name for m in members} != expected or any(not m.isfile() for m in members):
            raise ValueError('QUALIFIED_TRANSLATION_ARTIFACT_INVENTORY_DIFFERS')
        files = {m.name:archive.extractfile(m).read() for m in members}
    return record, files


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true')
    for name in ('module-config', 'output', 'qualification-gate', 'kit', 'linked'):
        parser.add_argument('--'+name, type=Path, required=name in {'module-config', 'output'})
    parser.add_argument('--library', action='append', default=[], metavar='NAME:PACKETS:EMIT')
    args=parser.parse_args()
    try:
        if not args.library:
            parser.error('release checks require --library for every image')
        if not args.dry_run and not (args.qualification_gate and args.kit and args.linked):
            parser.error('release requires --qualification-gate, --kit, --linked and --library')
        libraries = []
        for raw in args.library:
            name, packets, emit = raw.split(':', 2)
            libraries.append(dict(name=name, packets=str(Path(packets).resolve()), emit=str(Path(emit).resolve())))
        if args.dry_run:
            precheck(args.module_config, libraries, args.output)
        else:
            prepare(args.module_config, args.qualification_gate, libraries, args.kit, args.linked, args.output)
    except KeyError as error:
        raise InputError(f'QUALIFIED_TRANSLATION: missing required binding {error.args[0]!r}') from error
    except (OSError, ValueError) as error:
        raise InputError(f'QUALIFIED_TRANSLATION: {error}') from error


if __name__ == '__main__':
    main()
