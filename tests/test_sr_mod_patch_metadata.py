"""Complete declared patch cohorts must match launcher conflict metadata."""
import unittest

from tools.sr_mod_readiness_inventory import audit_builtin_patch_spans


class SrModPatchMetadataTests(unittest.TestCase):
    def test_varied_labels_and_addresses_match_full_census(self):
        text = '''builtIn(id = "first", hooks = listOf(patchHook("first-label", 0x20, 4))),
                  builtIn(id = "second", hooks = listOf(patchHook("other-label", 127, 1)))'''
        declarations = [dict(rva=32, expected='00000000'), dict(rva=127, expected='5c')]
        self.assertEqual(audit_builtin_patch_spans(text, declarations),
                         dict(decision='PASS', source_spans=2, metadata_spans=2))
        for changed in [declarations[:1], [*declarations, dict(rva=44, expected='00000000')],
                        [declarations[0], dict(rva=127, expected='5c00')], [*declarations, declarations[0]]]:
            with self.assertRaisesRegex(ValueError, 'PATCH_METADATA_SCOPE_DIFFERS'):
                audit_builtin_patch_spans(text, changed)

    def test_dynamic_metadata_is_not_ignored_as_an_empty_census(self):
        for field in ['patchHook("label", offset, 4)', 'patchHook("label", 20, width)']:
            with self.assertRaisesRegex(ValueError, 'NONLITERAL_PATCH_HOOK'):
                audit_builtin_patch_spans('builtIn(id = "test", hooks = listOf('+field+'))', [])


if __name__ == '__main__':
    unittest.main()
