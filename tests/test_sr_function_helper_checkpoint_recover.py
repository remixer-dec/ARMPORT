import unittest
from types import SimpleNamespace

from tools.sr_function_helper_checkpoint_recover import planner_remainder, equivalent_prefix


class HelperCheckpointRecoveryTests(unittest.TestCase):
    def test_only_constructor_and_policy_changes_are_compatible(self):
        source = '''NATIVE_HELPER_POLICY = "old"
class NativeHelperIndex:
    def __init__(self):
        self.dependencies = {}
    def owners(self, library, owner):
        return self.dependencies[library, owner]
'''
        changed = source.replace('"old"', '"new"').replace('self.dependencies = {}', 'self.dependencies = build()')
        self.assertEqual(planner_remainder(source), planner_remainder(changed))
        unsafe = changed.replace('return self.dependencies[library, owner]', 'return ()')
        self.assertNotEqual(planner_remainder(source), planner_remainder(unsafe))

    def test_changed_static_closure_blocks_recovery_at_first_changed_root(self):
        selected = tuple(enumerate(dict(library='lib', function_id=x) for x in ('a', 'b', 'c')))
        old = SimpleNamespace(owners=lambda lib, owner: (owner,))
        new = SimpleNamespace(owners=lambda lib, owner: (owner, 'helper') if owner == 'b' else (owner,))
        self.assertEqual(equivalent_prefix(selected, old, new), (1, 1))
        self.assertEqual(equivalent_prefix(selected, old, old), (3, 0))


if __name__ == '__main__':
    unittest.main()
