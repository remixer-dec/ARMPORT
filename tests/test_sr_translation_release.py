"""Release freshness applies to observations independently of map preparation."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1] / 'tools'), *sys.path]):
    from sr_translation_release import validate_fresh_execution


class SrTranslationReleaseTests(unittest.TestCase):
    def test_fresh_observations_allow_reused_preparation_maps(self):
        for hits in (0, 3, 100):
            with self.subTest(preparation_hits=hits):
                validate_fresh_execution(dict(cache_hits=0, source_cache_hits=0,
                    cache_read_policy='fresh', preparation_cache_hits=hits))

    def test_cached_observations_and_reuse_policy_cannot_qualify(self):
        fresh = dict(cache_hits=0, source_cache_hits=0,
                     cache_read_policy='fresh', preparation_cache_hits=3)
        for changed in ({'cache_hits': 1}, {'source_cache_hits': 1},
                        {'cache_read_policy': 'reuse'}, {'cache_hits': False},
                        {'source_cache_hits': None}):
            with self.subTest(changed=changed), self.assertRaisesRegex(
                    ValueError, 'FRESH_REPLAY_REQUIRED'):
                validate_fresh_execution({**fresh, **changed})

    def test_missing_execution_counters_cannot_qualify(self):
        for summary in ({}, {'cache_hits': 0}, {'source_cache_hits': 0}):
            with self.subTest(summary=summary), self.assertRaisesRegex(
                    ValueError, 'FRESH_REPLAY_REQUIRED'):
                validate_fresh_execution(summary)
