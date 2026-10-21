import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from sr_module_terrain_audit import audit, read_table


class ModuleTerrainAuditTests(unittest.TestCase):
    def test_declared_blocks_resolve_cycles_flags_and_nondefault_door_labels(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'scripts.txt').write_text(
                'scriptsfile version 1\n4\n'
                'root -1\n1 1 1 936748722493063169\n'
                'terrain -1\n1 1073742615 1 1\n'
                'cycle_a -1\n1 1 1 936748722493063171\n'
                'cycle_b -1\n1 1 1 936748722493063170\n')
            (root / 'mission_templates.txt').write_text(
                'missionsfile version 1\n1\n'
                'mst_test test 0 -1 description 0 1 -19 0 0 0 1 1 1 936748722493063168\n')
            (root / 'menus.txt').write_text(
                'menusfile version 1\n1\n'
                'menu_character 0 title none 0 1 '
                'mno_next 0 Continue 1 1 1 936748722493063168 Door_to_the_town_center.\n')
            tables, queries, unresolved, candidates = audit(root)
            self.assertEqual(len(tables['scripts.txt']), 4)
            self.assertEqual(queries, {791: 1})
            self.assertEqual(unresolved, 0)
            self.assertEqual([context for context, _, _ in candidates], ['pre-scene', 'ui'])
            self.assertEqual(candidates[0][2], ('root', 'terrain', '791'))

    def test_numeric_operands_are_not_opcodes_and_dynamic_calls_stay_unknown(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'scripts.txt').write_text(
                'scriptsfile version 1\n1\nroot -1\n'
                '2 2133 2 72057594037927936 791 1 1 144115188075855872\n')
            _, queries, unresolved, candidates = audit(root)
            self.assertEqual(queries, {})
            self.assertEqual(unresolved, 1)
            self.assertEqual(candidates, [])

    def test_malformed_or_unknown_tables_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'scripts.txt'
            for source in ('scriptsfile version 2 0', 'scriptsfile version 1 0 791',
                           'scriptsfile version 1 1 root -1 1 791 18',
                           'scriptsfile version 1 1 root -1 1 791 1'):
                with self.subTest(source=source):
                    path.write_text(source)
                    with self.assertRaises(ValueError):
                        read_table(path)


if __name__ == '__main__':
    unittest.main()
