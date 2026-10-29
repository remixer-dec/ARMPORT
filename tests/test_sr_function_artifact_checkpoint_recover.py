from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from armport.errors import InputError
from armport.io import write_json,write_jsonl,write_gzip_jsonl
from tools.sr_function_artifact_checkpoint_recover import (
    equivalent_elf_program_image, require_fixed_environment, recovery_run_settings,
    unchanged_prefix,equivalent_owners)


class ArtifactCheckpointRecoveryTests(unittest.TestCase):
    def test_runtime_runner_equivalence_requires_identical_program_segments(self):
        fields=('e_type','e_machine','e_version','e_entry','e_phoff','e_shoff',
                'e_flags','e_ehsize','e_phentsize','e_phnum','e_shentsize','e_shnum','e_shstrndx')
        header={name:0 for name in fields}
        segment=SimpleNamespace(header={'p_type':'PT_LOAD','p_flags':5,'p_offset':0},data=lambda:b'code')
        elf=SimpleNamespace(elfclass=64,little_endian=True,header=header,
                            iter_segments=lambda:iter((segment,)))
        equal=SimpleNamespace(elfclass=64,little_endian=True,header=dict(header),
                              iter_segments=lambda:iter((segment,)))
        self.assertTrue(equivalent_elf_program_image(elf,equal))
        changed=SimpleNamespace(header={'p_type':'PT_LOAD','p_flags':5,'p_offset':0},data=lambda:b'changed')
        unequal=SimpleNamespace(elfclass=64,little_endian=True,header=dict(header),
                                iter_segments=lambda:iter((changed,)))
        self.assertFalse(equivalent_elf_program_image(elf,unequal))

    def test_unstarted_run_inherits_only_identical_settings_with_new_plan_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);old=base/'old';new=base/'new'
            for root in (old,new):(root/'affected-plan').mkdir(parents=True)
            settings={'workers':8,'endpoint':'http://worker','native_helper_plan':str(old/'affected-plan')}
            write_json(old/'function-run-config.json',settings)
            previous,current=recovery_run_settings(old,new)
            self.assertEqual(previous['workers'],current['workers'])
            self.assertEqual(Path(current['native_helper_plan']),(new/'affected-plan').resolve())
            write_json(new/'function-run-config.json',dict(current,workers=4))
            with self.assertRaises(InputError):recovery_run_settings(old,new)

    def test_materialized_run_requires_its_own_canonical_plan_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);old=base/'old';new=base/'new'
            for root in (old,new):(root/'affected-plan').mkdir(parents=True)
            write_json(old/'function-run-config.json',{'native_helper_plan':str(old/'affected-plan')})
            write_json(new/'function-run-config.json',{'native_helper_plan':str(old/'affected-plan')})
            with self.assertRaises(InputError):recovery_run_settings(old,new)

    def test_changed_helper_excludes_its_callers_even_when_root_object_is_unchanged(self):
        records=[dict(library='lib',function_id=name) for name in ('a','b','c')]
        index=SimpleNamespace(owners=lambda lib,owner:(owner,'helper') if owner=='b' else (owner,))
        same={('lib',name):True for name in ('a','b','c','helper')}
        self.assertEqual(unchanged_prefix(records,index,index,same),(3,0))
        same['lib','helper']=False
        self.assertEqual(unchanged_prefix(records,index,index,same),(1,1))
        changed=SimpleNamespace(owners=lambda lib,owner:(owner,))
        self.assertEqual(unchanged_prefix(records,index,changed,same),(1,1))

    def test_only_compiled_library_artifacts_may_differ_in_execution_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);old=root/'old';new=root/'new'
            old.write_bytes(b'original');new.write_bytes(b'rebuilt')
            require_fixed_environment({'lib/product':old},{'lib/product':new},['lib'])
            for label in ('implementation/verifier','runner','lib/packets','lib/intercepts'):
                with self.subTest(label=label),self.assertRaises(InputError):
                    require_fixed_environment({label:old},{label:new},['lib'])
            with self.assertRaises(InputError):
                require_fixed_environment({'runner':old},{'runner':old,'extra':new},['lib'])

    def test_missing_closure_artifact_never_counts_as_equivalent(self):
        records=[dict(library='lib',function_id='root')]
        index=SimpleNamespace(owners=lambda *args:('root','missing'))
        self.assertEqual(unchanged_prefix(records,index,index,{('lib','root'):True}),(0,1))

    def test_owner_equivalence_rejects_changed_object_map_entry_or_coverage(self):
        for mutation in ('none','object','source','map','entry','coverage'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);old,new=root/'old',root/'new'
                row=dict(function='owner',symbol='sr_f_10001000',rva=0x1000,host_start=0,host_end=4)
                entry=dict(function='owner',symbol='sr_f_10001000',rva=0x1000,
                           kind='primary_function_entry')
                for run in (old,new):
                    directory=run/'emission-1/lib/functions';directory.mkdir(parents=True)
                    write_json(run/'qualification-config.json',{})
                    write_jsonl(directory.parent/'entries.jsonl',[entry])
                    write_gzip_jsonl(directory.parent/'sr-map.jsonl.gz',[row])
                    (directory/'sr_f_10001000.s').write_bytes(b'source')
                    (directory/'sr_f_10001000.o').write_bytes(b'object')
                folder=new/'emission-1/lib'
                if mutation in ('object','source'):
                    (folder/'functions'/('sr_f_10001000.'+('o' if mutation=='object' else 's'))).write_bytes(b'changed')
                elif mutation=='map':write_gzip_jsonl(folder/'sr-map.jsonl.gz',[dict(row,host_end=8)])
                elif mutation=='entry':write_jsonl(folder/'entries.jsonl',[dict(entry,rva=0x1004)])
                before=dict(coverage_blocks={('lib','owner'):(1,)})
                after=dict(coverage_blocks={('lib','owner'):(2,) if mutation=='coverage' else (1,)})
                result=equivalent_owners(old,new,['lib'],before,after)
                self.assertEqual(result[('lib','owner')],mutation=='none')
