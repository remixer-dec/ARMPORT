import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json, write_gzip_jsonl
from armport.progress_reporting import ProgressReporter
from tools.sr_extraction_coverage_delta import instruction_index


class ExtractionCoverageIndexTests(unittest.TestCase):
    def index(self, packets, *, expected_pcs=2):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_json(root / 'executable-ownership.json', dict(sections=[dict(section_index=1, size=32)]))
            write_gzip_jsonl(root / 'functions.jsonl.gz', packets)
            return instruction_index(root, dict(module_id='sample'),
                dict(census=dict(counts=dict(unique_packet_pcs=expected_pcs, packets=len(packets)))),
                ProgressReporter(server=''))

    def packet(self, isa='arm', low=0, instructions=None):
        return dict(module_id='sample', source_isa=isa,
            extraction_evidence=dict(boundary=dict(section_index=1, section_offset=low, size=16)),
            instructions=instructions if instructions is not None else
                [dict(offset=0, size=4), dict(offset=4, size=4)])

    def test_shared_tail_duplicate_claims_count_once(self):
        indexes, count = self.index([self.packet(), self.packet()])
        self.assertEqual(count, 2)
        self.assertEqual(sum(bool(value) for value in indexes[1]), 2)

    def test_thumb_widths_and_arm_remain_distinct(self):
        indexes, count = self.index([self.packet(), self.packet('thumb', 16,
            [dict(offset=0, size=2), dict(offset=2, size=4)])], expected_pcs=4)
        self.assertEqual(count, 4)
        self.assertEqual([indexes[1][offset] for offset in (0, 2, 8, 9)], [1, 1, 2, 4])

    def test_source_boundary_and_census_disagreements_fail_closed(self):
        bad_source = self.packet(); bad_source['module_id'] = 'other'
        for packet, expected in ((bad_source, 'source binding'),
                (self.packet(low=24), 'packet boundary'),
                (self.packet(instructions=[dict(offset=15, size=4)]), 'instruction extent'),
                (self.packet(instructions=[dict(offset=0, size=2)]), 'ISA/width')):
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(InputError, expected):
                    self.index([packet])
        with self.assertRaisesRegex(InputError, 'canonical census'):
            self.index([self.packet()], expected_pcs=3)

    def test_conflicting_modes_at_same_pc_fail_closed(self):
        with self.assertRaisesRegex(InputError, 'conflicting instruction ISA/width'):
            self.index([self.packet(), self.packet('thumb')])


if __name__ == '__main__':
    unittest.main()
