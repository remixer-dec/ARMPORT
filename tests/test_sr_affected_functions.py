from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from armport.errors import InputError
from armport.io import sha256_file, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.sr_affected_functions import affected_function_cohort
from armport.sr_verify_fn import (SrFunctionCandidate, pilot_promotion_report,
                                  select_stratified_pilot, validate_function_plan)


def emission(root: Path, sources: dict[str, bytes]) -> Path:
    (root/'functions').mkdir(parents=True)
    for name, text in sources.items():
        (root/'functions'/(name + '.s')).write_bytes(text)
    write_jsonl(root/'entries.jsonl', [
        dict(function='f-' + name, symbol=name, kind='primary_function_entry')
        for name in sources])
    write_gzip_jsonl(root/'sr-map.jsonl.gz', [
        dict(function='f-' + name, guest_pc=index * 4) for index, name in enumerate(sources)])
    digest = stable_digest({path.name: sha256_file(path)
                            for path in sorted((root/'functions').glob('*.s'))})
    write_json(root/'emit-summary.json', dict(decision='PASS', functions=len(sources),
        assembly=dict(assembled=len(sources), failures=[]), source_digest=digest))
    return root


class AffectedFunctionCohortTests(unittest.TestCase):
    def candidates(self, current: Path, names) -> list[SrFunctionCandidate]:
        return [SrFunctionCandidate(library='lib.so', function_id='f-' + name, entry=index * 4,
                                    exact_pcs=1, code_size=4, basic_blocks=1,
                                    exact_pc_values=(index * 4,), emission_dir=current)
                for index, name in enumerate(names)]

    def test_selects_exactly_the_sources_whose_bytes_changed(self):
        with tempfile.TemporaryDirectory() as raw:
            names = ['sr_f_%04x' % index for index in range(600)]  # several hash windows
            baseline = emission(Path(raw)/'baseline', {name: b'mov x0, x1\n' for name in names})
            changed = {names[3], names[517]}
            current = emission(Path(raw)/'current', {
                name: b'mov x0, x2\n' if name in changed else b'mov x0, x1\n' for name in names})
            calls = []
            selected, declaration = affected_function_cohort(
                self.candidates(current, names), {'lib.so': baseline},
                progress=lambda phase, done, total, workers: calls.append((phase, done, total)))
            self.assertEqual({item.function_id for item in selected}, {'f-' + n for n in changed})
            self.assertEqual(declaration['emissions'][0]['current_source_digest'],
                             stable_digest({p.name: sha256_file(p) for p in
                                            sorted((current/'functions').glob('*.s'))}))
            self.assertEqual(calls[-1], ('hash emitted sources', 1200, 1200))

    def test_source_bytes_that_differ_from_the_emission_identity_are_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            names = ['sr_f_0001', 'sr_f_0002']
            baseline = emission(Path(raw)/'baseline', {name: b'a\n' for name in names})
            current = emission(Path(raw)/'current', {names[0]: b'a\n', names[1]: b'b\n'})
            (current/'functions'/'sr_f_0002.s').write_bytes(b'tampered\n')
            with self.assertRaisesRegex(InputError, 'generated source artifact differs'):
                affected_function_cohort(self.candidates(current, names), {'lib.so': baseline})

    def test_added_owner_requires_new_explicit_static_declaration(self):
        with tempfile.TemporaryDirectory() as raw:
            names = ['sr_f_0001', 'sr_f_0002']
            baseline = emission(Path(raw)/'baseline', {names[0]: b'a\n'})
            current = emission(Path(raw)/'current', {names[0]: b'b\n', names[1]: b'c\n'})
            candidates = self.candidates(current, names)
            with self.assertRaisesRegex(InputError, 'source function sets differ'):
                affected_function_cohort(candidates, {'lib.so': baseline})
            selected, declaration = affected_function_cohort(candidates, {'lib.so': baseline},
                                                            include_source_additions=True)
            self.assertEqual([c.function_id for c in selected], ['f-' + n for n in names])
            self.assertEqual(declaration['name'], 'all_changed_and_added_function_sources_v1')

    def test_source_addition_policy_still_rejects_removed_owners_and_changed_existing_pcs(self):
        from dataclasses import replace
        with tempfile.TemporaryDirectory() as raw:
            names = ['sr_f_0001', 'sr_f_0002']
            baseline = emission(Path(raw)/'baseline', {n: b'a\n' for n in names})
            current = emission(Path(raw)/'current', {names[0]: b'b\n'})
            with self.assertRaisesRegex(InputError, 'source function sets differ'):
                affected_function_cohort(self.candidates(current,names[:1]), {'lib.so':baseline},
                                         include_source_additions=True)
            current2 = emission(Path(raw)/'current2', {n: b'b\n' for n in names})
            candidates = self.candidates(current2,names)
            candidates[0] = replace(candidates[0], exact_pc_values=(100,))
            with self.assertRaisesRegex(InputError, 'exact source-PC set differs'):
                affected_function_cohort(candidates, {'lib.so':baseline},
                                         include_source_additions=True)

    def test_small_canary_requires_the_complete_independently_bound_cohort(self):
        with tempfile.TemporaryDirectory() as raw:
            names = ['sr_f_0001', 'sr_f_0002', 'sr_f_0003']
            baseline = emission(Path(raw)/'baseline', {n:b'a\n' for n in names[:2]})
            current = emission(Path(raw)/'current',
                               {names[0]:b'a\n', names[1]:b'b\n', names[2]:b'c\n'})
            candidates = self.candidates(current, names)
            affected, declaration = affected_function_cohort(candidates, {'lib.so':baseline},
                                                            include_source_additions=True)
            selected = select_stratified_pilot(affected)
            self.assertEqual(len(selected), 2)
            def frozen(members, *, bound=True):
                promotion = pilot_promotion_report(members, affected)
                if bound: promotion['affected_functions'] = declaration
                records = [dict(library=c.library, function_id=c.function_id, entry=c.entry,
                                exact_pcs=len(c.exact_pc_values), mapped_pc_copies=c.exact_pcs)
                           for c in members]
                return records, dict(decision='READY', scope='frozen_pilot', pilot=promotion,
                    cohort=dict(functions=len(affected)),
                    artifact_identity=stable_digest(dict(pilot=records, cohort=promotion)))
            candidate_map = {(c.library,c.function_id):c for c in candidates}
            self.assertEqual(validate_function_plan(*frozen(selected), candidate_map), selected)
            with self.assertRaisesRegex(InputError, 'affected canary membership'):
                validate_function_plan(*frozen(selected[:1]), candidate_map)
            with self.assertRaisesRegex(InputError, 'stratified pilot is incomplete'):
                validate_function_plan(*frozen(selected, bound=False), candidate_map)


if __name__ == '__main__':
    unittest.main()
