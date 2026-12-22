import json
import gzip
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from unittest.mock import patch

from armport.errors import InputError
from tests.sr_filesystem import ample_disk
from tools.sr_performance_pipeline import prepare


class PerformancePipelineTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict('os.environ',
            {'ARMPORT_PROGRESS_CONTEXT':'','LOG_SERVER':'disabled'}))

    def test_retired_lowering_cannot_emit_but_legacy_options_still_match(self):
        from armport.sr_emission_options import EmissionOptions

        for version in ("v1", "instruction-v1", "instruction-v2", None, "region-v2"):
            with self.subTest(version=version):
                config = {"engine_lowering": version}
                recorded = EmissionOptions.for_qualification(config, "guest.so")
                fresh = EmissionOptions.for_qualification(config, "guest.so", new_emission=True)
                old_summary = {"fp_status_batching": {"version": "v1"},
                               "emission_options_digest": recorded.contract_digest()}
                self.assertTrue(recorded.matches_summary(old_summary))
                if version in (None, "region-v2"):
                    fresh.validate()
                    new_summary = {"emission_options_digest": fresh.contract_digest()}
                    if fresh.fp_status_batching:
                        new_summary["fp_status_batching"] = {"version": "v1"}
                    self.assertTrue(recorded.matches_summary(new_summary))
                else:
                    with self.assertRaisesRegex(InputError, "new emissions require"):
                        fresh.validate()
        with self.assertRaisesRegex(InputError, "batching is retired"):
            EmissionOptions(fp_status_batching=True).validate()

    def test_continuation_scope_can_grow_without_changing_construction_inputs(self):
        with patch.object(sys, 'path', [str(Path('tools').resolve()), *sys.path]):
            from tools.sr_fp_status_qualify import validate_reused_construction
        previous = dict(progress_through='canary', engine_lowering='region-v2',
                        endpoint='http://192.168.6.58:49321',
                        vfp_alignment='host', fp_status_liveness='auto',
                        libraries=[dict(name='guest.so')])
        continuation = dict(previous, progress_through='campaign',
                            endpoint='http://192.168.159.166:49321',
                            construction_root='previous', preparation_root='previous',
                            target_runner='fresh-return-boundary-runner.so',
                            remote_workers=4)
        validate_reused_construction(continuation, previous)
        for key in ('engine_lowering', 'vfp_alignment', 'fp_status_liveness', 'libraries'):
            with self.subTest(key=key), self.assertRaisesRegex(InputError, 'construction configuration'):
                validate_reused_construction(dict(continuation, **{key: 'changed'}), previous)
        for current, frozen in ((dict(continuation, fp_status_batching=True), previous),
                                (continuation, dict(previous, fp_status_batching=True))):
            with self.assertRaisesRegex(InputError, 'construction configuration'):
                validate_reused_construction(current, frozen)

    def test_reused_artifact_rejects_old_frame_abi_despite_matching_config(self):
        with patch.object(sys,'path',[str(Path('tools').resolve()),*sys.path]):
            from tools.sr_fp_status_qualify import validate_reused_construction
        from armport.sr_private_frames import PRIVATE_CALL_FRAME_POLICY
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            config=dict(emissions=['emission-1','emission-2'],libraries=[dict(name='guest.so')])
            for emission in config['emissions']:
                path=root/emission/'guest.so';path.mkdir(parents=True)
                (path/'emit-summary.json').write_text(json.dumps(dict(decision='PASS')))
            with self.assertRaisesRegex(InputError,'FRAME_POLICY'):
                validate_reused_construction(config,config,root)
            for emission in config['emissions']:
                (root/emission/'guest.so/emit-summary.json').write_text(json.dumps(dict(
                    decision='PASS',private_call_frame_policy=PRIVATE_CALL_FRAME_POLICY)))
            validate_reused_construction(config,config,root)

    def test_qualification_honors_configured_remote_worker_cap(self):
        with patch.object(sys, 'path', [str(Path('tools').resolve()), *sys.path]):
            from tools.sr_fp_status_qualify import build_function_run_settings

        settings = build_function_run_settings(dict(remote_workers=4, function_workers=8))
        self.assertEqual(settings['workers'], 4)
        self.assertEqual(settings['function_workers'], 8)
        self.assertIsNone(settings['cache_max_mib'])
        self.assertEqual(build_function_run_settings(dict(workers=4))['workers'], 8)
        with_budget = build_function_run_settings(dict(coverage_snapshot_budget_mib=65536))
        self.assertEqual(with_budget['coverage_snapshot_budget_mib'], 65536)
        self.assertEqual(with_budget['max_events_per_vector'], 32768)
        self.assertNotIn('coverage_snapshot_budget_mib', settings)
        for value in (0, -1, True, 1.5):
            with self.subTest(value=value), self.assertRaisesRegex(InputError, 'positive integer'):
                build_function_run_settings(dict(remote_workers=value))

    def test_intrinsic_input_is_explicit_and_missing_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.json';contracts=root/'contracts.json'
            source.write_text(json.dumps(dict(libraries=[dict(name='guest.so')],
                emissions=['emission-1','emission-2'])))
            with self.assertRaisesRegex(InputError,'intrinsic input is missing'):
                prepare(source,root/'missing','canary',contracts)
            self.assertFalse((root/'missing').exists())
            contracts.write_text('{}')
            config=prepare(source,root/'explicit','canary',contracts)
            self.assertEqual(config['engine_intrinsics'],str(contracts.resolve()))
            self.assertNotIn('engine_intrinsics',json.loads(source.read_text()))

    def test_subset_option_invokes_only_the_bounded_driver(self):
        from tools.sr_performance_pipeline import main
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.json';output=root/'candidate';plan=root/'plan.json'
            source.write_text(json.dumps(dict(libraries=[dict(name='guest.so')],
                emissions=['emission-1','emission-2'])))
            with patch('sys.argv',['pipeline','--config',str(source),'--output',str(output),
                       '--subset-plan',str(plan), '--prepare-only']):
                self.assertEqual(main(),0)
            control = json.loads((output/'supervisor/pipeline.json').read_text())
            self.assertEqual([row['id'] for row in control['stages']], ['subset'])
            cmd = control['stages'][0]['command']
            self.assertEqual(Path(cmd[1]).name, 'sr_engine_subset_check.py')
            self.assertIn(str(plan), cmd)


    def test_prepared_execution_keeps_configs_and_stops_at_first_failed_child(self):
        from tools.sr_performance_pipeline import main
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.json';output=root/'candidate'
            source.write_text(json.dumps(dict(libraries=[dict(name='guest.so')],
                emissions=['emission-1','emission-2'])))
            prepare(source,output,'canary')
            before=(output/'construction-config.json').read_bytes()
            failing = mock.Mock()
            failing.pid = 123
            failing.poll.return_value = 7
            with patch('sys.argv',['pipeline','--run-prepared','--output',str(output)]), \
                    patch('armport.sr_pipeline.subprocess.Popen', return_value=failing) as launch, \
                    patch('armport.sr_pipeline.shutil.disk_usage', ample_disk):
                self.assertEqual(main(),7)
            self.assertEqual(launch.call_count,1)
            self.assertEqual((output/'construction-config.json').read_bytes(),before)
            state = json.loads((output/'supervisor/state.json').read_text())
            self.assertEqual(state['stages']['construction']['status'], 'failed')
            self.assertEqual(state['stages']['qualification']['attempts'], [])
            with patch('sys.argv',['pipeline','--run-prepared','--output',str(output),
                                   '--through','campaign']):
                with self.assertRaisesRegex(InputError,'configuration/scope differs'):main()

    def test_target_and_coverage_link_policy_as_data_and_rebase_observation_map(self):
        from elftools.elf.elffile import ELFFile
        from armport.sr_b3 import load_target_map_index
        from armport.sr_coverage_fn import instrument_coverage_source, link_coverage_image
        from armport.sr_target_fn import SrProductFunctionImage
        from tools.sr_function_target_link import stub_source
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            symbol = 'sr_f_10001000'
            lines = ['.text', '.global '+symbol, '.type '+symbol+', %function',symbol+':','nop']
            rows = []
            for index in range(5):
                rva = 0x1000+index*4
                lines.append(f'.Lg_{rva:08x}:')
                row = dict(function='f',symbol=symbol,rva=rva,guest_pc=0x10000000+rva,
                           isa='A32',size=4,transfer='template')
                if index < 4:
                    row['engine_region'] = dict(entry_rva=0x1000,last_rva=0x100c)
                    if index == 0:
                        lines.extend(('adrp x11, :got:sr_rt_region_cache_enabled',
                            'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
                            'ldr w11, [x11]', 'cbz w11, sr_region_cold_00001000',
                            'fadd v0.4s, v0.4s, v0.4s','sr_region_observed_00001000:',
                            'b .Lge_0000100c'))
                    else:
                        lines.append(f'b sr_region_cold_{rva:08x}')
                    lines.extend((f'sr_region_cold_{rva:08x}:','nop'))
                    if index < 3:
                        lines.append(f'b sr_region_cold_{rva+4:08x}')
                else:
                    lines.append('nop')
                lines.append(f'.Lge_{rva:08x}:')
                rows.append(row)
            lines.extend(('ret',f'.size {symbol}, .-{symbol}', '.section .sr_map,"a",%progbits'))
            for row in rows:
                rva = row['rva']
                lines.extend((f'.word {row["guest_pc"]}', '.byte 1, 4, 0, 0',
                    f'.word .Lg_{rva:08x}-{symbol}', f'.word .Lge_{rva:08x}-{symbol}', '.word 0'))
            source = '\n'.join(lines)+'\n'
            path = root/'function.s'
            path.write_text(source)
            subprocess.run(['aarch64-linux-gnu-as','-o',str(root/'function.o'),str(path)],check=True)
            with (root/'function.o').open('rb') as handle:
                elf = ELFFile(handle)
                data = elf.get_section_by_name('.sr_map').data()
                symbols = {s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
            for index,row in enumerate(rows):
                _,_,_,_,start,end = struct.unpack_from('<IBBHII',data,20*index)
                row.update(host_start=start,host_end=end)
                if 'engine_region' in row:
                    row['engine_region']['cold_offset'] = symbols[f'sr_region_cold_{row["rva"]:08x}']-start
            rows[0]['engine_region'].update(observation_offset=symbols['sr_region_observed_00001000']-rows[0]['host_start'],
                observation_rva=0x1010,observation_isa='A32',observation_size=4)
            with gzip.open(root/'sr-map.jsonl.gz','wt') as handle:
                for row in rows:
                    handle.write(json.dumps(row)+'\n')
            original = load_target_map_index(root)
            # The ordinary target link gets an actual writable policy word.
            (root/'stubs.s').write_text(stub_source((),region_policy=True))
            subprocess.run(['gcc','-shared','-fPIC','-nostdlib','-Wl,-Bsymbolic,--no-undefined',
                str(root/'function.o'),str(root/'stubs.s'),'-o',str(root/'target.so')],check=True)
            instrumented,_ = instrument_coverage_source(source,rows,entry_rvas=[0x1000])
            path.write_text(instrumented)
            subprocess.run(['aarch64-linux-gnu-as','-o',str(root/'coverage.o'),str(path)],check=True)
            linked = root/'coverage.so'
            self.assertEqual(link_coverage_image([root/'coverage.o'],linked),())
            image = SrProductFunctionImage.__new__(SrProductFunctionImage)
            image._image_path, image._instrumented, image._instruction_ranges = linked, True, None
            observed = image.instruction_ranges(root,original)[symbol]
            before,after,cold = observed[:3]
            self.assertEqual([before[2],after[2],cold[2]],[0x10001000,0x10001010,0x10001000])
            self.assertEqual(before[0],rows[0]['host_start'])
            self.assertGreater(after[0],original.pc_ranges[symbol][1][0])
            self.assertEqual(after[1],cold[0])
            with linked.open('rb') as handle:
                elf = ELFFile(handle)
                policy = next(s for s in elf.get_section_by_name('.dynsym').iter_symbols()
                              if s.name=='sr_rt_region_cache_enabled')
                self.assertEqual(policy['st_info']['type'],'STT_OBJECT')
                self.assertEqual(policy['st_size'],4)

    def test_explicit_candidate_preserves_baseline_and_drops_stale_reuse(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root/'baseline.json'
            original = dict(libraries=[dict(name='guest.so')], emissions=['emission-1', 'emission-2'],
                baseline_emission='qualified', construction_root='old', preparation_root='old',
                reuse_construction='old', target_runner='old-runner.so', engine_lowering='instruction-v2', workers=4)
            source.write_text(json.dumps(original))
            output = root/'candidate'
            prepare(source, output, 'canary')
            construction = json.loads((output/'construction-config.json').read_text())
            self.assertEqual(construction, json.loads((output/'qualification-config.json').read_text()))
            self.assertEqual(construction['engine_lowering'], 'region-v2')
            self.assertEqual(construction['fp_status_liveness'], 'auto')
            self.assertEqual(construction['vfp_alignment'], 'host')
            from armport.sr_guest_optimizations import DEFAULT_OPTIMIZATIONS
            self.assertEqual(set(construction['guest_optimizations']), DEFAULT_OPTIMIZATIONS)
            self.assertEqual(construction['guest_flag_boundary'], 'aapcs')
            self.assertEqual(construction['progress_through'], 'canary')
            self.assertEqual(construction['baseline_emission'], 'qualified')
            self.assertTrue(all(key not in construction for key in
                ('construction_root', 'preparation_root', 'reuse_construction', 'target_runner')))
            self.assertEqual(json.loads(source.read_text()), original)
            with self.assertRaisesRegex(InputError, 'fresh candidate'):
                prepare(source, output, 'canary')

    def test_incomplete_emission_contract_rejects_before_creating_namespace(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root/'baseline.json'
            source.write_text(json.dumps(dict(libraries=[dict(name='guest.so')], emissions=['emission-1'])))
            with self.assertRaisesRegex(InputError, 'two-emission'):
                prepare(source, root/'candidate', 'canary')
            self.assertFalse((root/'candidate').exists())

    def test_product_graph_optimizations_reach_all_libraries_and_allow_explicit_scope(self):
        with patch.object(sys, 'path', [str(Path('tools').resolve()), *sys.path]):
            from tools.sr_fp_status_batching_construct import guest_optimization_settings
        from armport.sr_guest_optimizations import OPTIMIZATIONS
        graph = json.loads((Path(__file__).resolve().parents[1] /
            'src/armport/sr_pipeline_graphs/sr-product.json').read_text())
        defaults = graph['vars']
        config = dict(guest_optimizations=defaults['GUEST_OPTIMIZATIONS'],
                      guest_flag_boundary=defaults['GUEST_FLAG_BOUNDARY'],
                      guest_optimization_libraries=defaults['GUEST_OPTIMIZATION_LIBRARIES'])
        requested = set(defaults['GUEST_OPTIMIZATIONS'])
        self.assertTrue(requested <= OPTIMIZATIONS)
        self.assertNotIn('dead-guest-writes', requested)
        self.assertIn('image-constants', requested)
        self.assertIn('reentrant-regions', requested)
        self.assertIn('pair-block-transfers', requested)
        # The product graph enables only exact, mod-safe options by default.
        from armport.sr_guest_optimizations import DEFAULT_OPTIMIZATIONS, OPTION_PROPERTIES
        self.assertTrue(requested <= DEFAULT_OPTIMIZATIONS)
        for name in ('unreachable-fall-off-traps', 'paired-word-transfers', 'mapped-alignment-traps'):
            self.assertIn(name, requested)
            self.assertEqual((OPTION_PROPERTIES[name].mods, OPTION_PROPERTIES[name].arch),
                             ('safe', 'armv8.0'))
        for library in ('game.so', 'audio.so'):
            self.assertEqual(set(guest_optimization_settings(config, library)['guest_optimizations']),
                             requested)
        config['guest_optimization_libraries'] = ['game.so']
        self.assertEqual(guest_optimization_settings(config, 'audio.so'), {})
        self.assertIn('reentrant-regions', guest_optimization_settings(config, 'game.so')['guest_optimizations'])
        config['guest_optimization_libraries'] = []
        self.assertEqual(guest_optimization_settings(config, 'game.so'), {})

    def test_preparing_an_explicit_ab_candidate_preserves_optimization_optouts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'source.json'
            source.write_text(json.dumps(dict(libraries=[dict(name='game.so')],
                emissions=['emission-1', 'emission-2'], guest_optimizations=[])))
            config = prepare(source, root/'candidate', 'canary')
            self.assertEqual(config['guest_optimizations'], [])
            self.assertNotIn('guest_flag_boundary', config)
