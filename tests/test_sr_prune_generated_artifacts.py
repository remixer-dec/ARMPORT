from pathlib import Path
import tempfile
import unittest

from tools.sr_prune_generated_artifacts import validate, allocated


class StorageCleanupTests(unittest.TestCase):
    def test_explicit_child_is_allowed_but_root_outside_protected_and_overlap_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);old=root/'old';old.mkdir();keep=root/'keep';keep.mkdir()
            targets,protected=validate([root],[old],[keep])
            self.assertEqual(targets,(old,));self.assertEqual(protected,(keep,))
            for targets,protected in (([root],[]),([old],[old]),([old,old],[]),([root.parent],[])):
                with self.assertRaises(ValueError):validate([root],targets,protected)

    def test_symlink_targets_and_symlink_components_cannot_redirect_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);old=root/'old';old.mkdir();child=old/'child';child.mkdir()
            link=root/'alias';link.symlink_to(old,target_is_directory=True)
            for p in (link,link/'child'):
                with self.assertRaises(ValueError):validate([root],[p],[])

    def test_allocation_counts_shared_inodes_once_and_does_not_follow_symlinks(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);a=root/'a';a.mkdir();f=a/'file';f.write_bytes(bytes(4096))
            os.link(f,a/'copy');(a/'link').symlink_to(root)
            size,count,hardlinks=allocated([a])
            self.assertEqual(count,2);self.assertEqual(hardlinks,2)
            self.assertEqual(size,f.stat().st_blocks*512)
