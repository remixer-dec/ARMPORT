"""Callable entry roles must survive the publication hook-map boundary."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_jsonl
from armport.sr_hook import build_hook_map


class SrHookMapTests(unittest.TestCase):
    def build(self, entries, symbols):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_jsonl(root/'entries.jsonl', entries)
            with patch('armport.sr_hook._linked_symbols', return_value=symbols):
                return build_hook_map(root, root/'linked.so', build_id='fixture')

    def row(self, kind, guest=0x1000, mode='arm'):
        return dict(kind=kind, guest=guest, rva=guest-0x1000, mode=mode,
                    symbol=f'sr_f_{guest:x}', function='owner')

    def test_proved_callable_roles_keep_linked_offsets_and_interworking(self):
        roles = ('primary_function_entry', 'alternate_entry', 'call_target_entry',
                 'direct_tail_entry', 'address_taken_entry', 'abi_callback_entry',
                 'multi_source_entry')
        rows = [self.row(kind, 0x1000+4*i, 'thumb' if i % 2 else 'arm')
                for i, kind in enumerate(roles)]
        symbols = {row['symbol']: 0x8000+16*i for i, row in enumerate(rows)}
        result = self.build(rows, symbols)
        self.assertEqual(result['entries'], len(rows))
        for original, mapped in zip(rows, result['map'], strict=True):
            self.assertEqual(mapped['kind'], original['kind'])
            self.assertEqual(mapped['guest'], original['guest'] | (original['mode']=='thumb'))
            self.assertEqual(mapped['arm64_offset'], symbols[original['symbol']])

    def test_direct_control_and_continuation_do_not_prove_hook_boundaries(self):
        rows = [self.row('direct_control_entry'), self.row('continuation', 0x1004)]
        self.assertEqual(self.build(rows, {})['entries'], 0)

    def test_unknown_roles_and_missing_callable_symbols_fail_closed(self):
        with self.assertRaisesRegex(InputError, 'unknown entry class'):
            self.build([self.row('unproved_callback_entry')], {'sr_f_1000': 0x8000})
        with self.assertRaisesRegex(InputError, 'linked library lacks'):
            self.build([self.row('address_taken_entry')], {})
