from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.extract_models import _Mapping
from armport.extract_recovery import recover_rejected_direct_call_entry, refresh_recovered_scope
from armport.io import stable_digest
from .helpers import write_arm_elf


class DirectCallRecoveryTests(unittest.TestCase):
    def test_callback_scope_requires_matching_source_abi_store_proof(self):
        for address, mode, slot in ((16, 'arm', 0), (28, 'thumb', 15)):
            body = dict(source_sha256='source', eligible_source_instructions=[[0, 'arm', 4]])
            scope = {**body, 'scope_id': stable_digest(body)}
            exact = [dict(rva=0, mode='arm', size=4)]
            proof = dict(address=address, mode=mode, method='native_activity_source_abi_pointer_stores_v1',
                         source_symbol='ANativeActivity_onCreate', stores=[dict(slot=slot, pointer=address | (mode == 'thumb'))])
            packet = dict(section='.text', instructions=[dict(offset=0, size=4 if mode == 'arm' else 2)],
                          extraction_evidence=dict(activity_callback_recovery=proof,
                                                   boundary=dict(section_index=1, section_offset=address)))
            updated, rows = refresh_recovered_scope(scope, exact, packet, address=address,
                                                    source_identity='source', inventory_ordinal=2)
            self.assertEqual(rows[0], exact[0])
            self.assertEqual(len(updated['eligible_source_instructions']), 2)
            for mutation in ('missing_stores', 'wrong_pointer', 'invalid_slot', 'unproved_method'):
                bad = copy.deepcopy(packet)
                p = bad['extraction_evidence']['activity_callback_recovery']
                if mutation == 'missing_stores': p['stores'] = []
                elif mutation == 'wrong_pointer': p['stores'][0]['pointer'] ^= 1
                elif mutation == 'invalid_slot': p['stores'][0]['slot'] = 16
                else: p['method'] = 'guess'
                with self.subTest(mode=mode, mutation=mutation), self.assertRaisesRegex(InputError, 'ABI store proof'):
                    refresh_recovered_scope(scope, exact, bad, address=address, source_identity='source', inventory_ordinal=2)

    def test_scope_replaces_only_overlapping_old_interpretations(self):
        body = dict(source_sha256='source', eligible_source_instructions=[
            [0, 'arm', 4], [16, 'thumb', 2], [18, 'thumb', 2], [24, 'thumb', 2]])
        scope = {**body, 'scope_id': stable_digest(body)}
        exact = [dict(rva=pc, mode=mode, size=size, qualification='historical')
                 for pc, mode, size in body['eligible_source_instructions']]
        packet = dict(section='.text', instructions=[dict(offset=0, size=4)],
            extraction_evidence=dict(direct_call_recovery=dict(address=16, mode='arm'),
                                     boundary=dict(section_index=1, section_offset=16)))
        updated, rows = refresh_recovered_scope(scope, exact, packet, address=16,
            source_identity='source', inventory_ordinal=2)
        self.assertEqual(updated['eligible_source_instructions'], [[0, 'arm', 4], [16, 'arm', 4], [24, 'thumb', 2]])
        self.assertEqual(rows[0], exact[0])
        self.assertEqual(rows[-1], exact[-1])
        self.assertEqual(rows[1]['inventory_ordinal'], 2)
        self.assertEqual(scope, {**body, 'scope_id': stable_digest(body)})
        corrupt = copy.deepcopy(scope)
        corrupt['source_sha256'] = 'other'
        with self.assertRaisesRegex(InputError, 'identity'):
            refresh_recovered_scope(corrupt, exact, packet, address=16,
                source_identity='source', inventory_ordinal=2)

    def test_scope_does_not_remove_a_cross_boundary_instruction(self):
        body = dict(source_sha256='source', eligible_source_instructions=[[14, 'thumb', 4]])
        scope = {**body, 'scope_id': stable_digest(body)}
        exact = [dict(rva=14, mode='thumb', size=4)]
        packet = dict(section='.text', instructions=[dict(offset=0, size=4)],
            extraction_evidence=dict(direct_call_recovery=dict(address=16, mode='arm'),
                                     boundary=dict(section_index=1, section_offset=16)))
        with self.assertRaisesRegex(InputError, 'crosses recovered'):
            refresh_recovered_scope(scope, exact, packet, address=16,
                source_identity='source', inventory_ordinal=2)

    def fixture(self, path, *, target=16, link=True, thumb=False, tail=b'\xff'*4):
        if thumb:
            target = 8
            text = bytes.fromhex('00f002f8704700bf7047') + tail
            instructions = [dict(offset=0, size=4), dict(offset=4, size=2)]
            caller_size = 6
            body_size = 2
        else:
            word = (0xEB000000 if link else 0xEA000000) | ((target-8)//4)
            text = word.to_bytes(4, 'little') + bytes.fromhex('1eff2fe1')
            text += b'\x00'*(target-len(text)) + bytes.fromhex('010080e21eff2fe1') + tail
            instructions = [dict(offset=0, size=4), dict(offset=4, size=4)]
            caller_size = 8
            body_size = 8
        write_arm_elf(path, text=text, thumb=thumb)
        packets = [dict(module_id='fixture', function_id='fixture:caller',
                        source_isa='thumb2' if thumb else 'arm', instructions=instructions,
                        extraction_evidence=dict(boundary=dict(section_index=1, section_offset=0, size=target),
                         regions=[dict(offset=0, size=caller_size, kind='code')]))]
        rejected = [dict(module_id='fixture', symbol='stale_export', entry_evidence=dict(
            boundary=dict(section_index=1, section_offset=target, size=body_size+len(tail), source='sized_symbol')))]
        return packets, rejected, target

    def recover(self, path, packets, rejected, target, mode='arm'):
        with path.open('rb') as handle:
            return recover_rejected_direct_call_entry(ELFFile(handle), module_id='fixture',
                packets=packets, rejected=rejected, address=target, mode=mode)

    def test_generalizes_extent_and_entry_offset_without_changing_old_evidence(self):
        for target, tail in ((16, b'\xff'*4), (28, b'\xfe'*12)):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                packets, rejected, target = self.fixture(path, target=target, tail=tail)
                original = copy.deepcopy((packets, rejected))
                packet, proof = self.recover(path, packets, rejected, target)
                self.assertEqual((packets, rejected), original)
                self.assertEqual(packet['source_isa'], 'arm')
                self.assertEqual(len(packet['instructions']), 2)
                self.assertEqual(packet['extraction_evidence']['coverage']['deferred_unreachable_size'], len(tail))
                self.assertFalse(packet['exported'])
                self.assertNotEqual(packet['symbol'], 'stale_export')
                self.assertEqual(proof['incoming'][0]['pc'], 0)

    def test_index_recovers_static_candidates_and_preserves_rejections(self):
        from armport.extract_recovery import DirectCallRecoveryIndex
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'source.o'
            packets, rejected, target = self.fixture(path)
            original = copy.deepcopy(rejected)
            with path.open('rb') as handle:
                index = DirectCallRecoveryIndex(ELFFile(handle), 'fixture')
                for packet in packets:
                    index.add_packet(packet)
                recovered = index.recover(rejected)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0]['extraction_evidence']['direct_call_recovery']['address'], target)
            self.assertEqual(rejected, original)

    def test_release_closure_blocks_recoverable_calls_and_preserves_failed_evidence(self):
        from armport.extract_recovery import audit_recoverable_unowned_calls
        for target in (16, 28):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                packets, rejected, target = self.fixture(path, target=target)
                before = copy.deepcopy((packets, rejected))
                with path.open('rb') as handle:
                    elf = ELFFile(handle)
                    row = dict(rva=0, encoding=elf.get_section(1).data()[:4].hex(),
                               isa='A32', function=packets[0]['function_id'])
                    result = audit_recoverable_unowned_calls(elf, packets, rejected, [row])
                self.assertEqual((result['decision'], result['recoverable_calls']), ('STOP', 1))
                self.assertEqual((packets, rejected), before)
                # The same bytes may not use recovery without a bounded
                # rejected extent. Unresolved is diagnostic, never promotion.
                with path.open('rb') as handle:
                    result = audit_recoverable_unowned_calls(ELFFile(handle), packets, [], [row])
                self.assertEqual((result['decision'], result['recoverable_calls']), ('PASS', 0))
                self.assertTrue(result['unresolved_reasons'])
                row['encoding'] = '000000eb'
                with path.open('rb') as handle, self.assertRaisesRegex(InputError, 'bytes differ'):
                    audit_recoverable_unowned_calls(ELFFile(handle), packets, rejected, [row])

    def test_index_rejects_jump_only_and_source_mapping_conflict(self):
        from armport.extract_recovery import DirectCallRecoveryIndex
        for link in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'source.o'
                packets, rejected, _ = self.fixture(path, link=link)
                if link:
                    # Independent ownership cannot be overlaid by a recovered entry.
                    packets[0]['extraction_evidence']['regions'].append(dict(offset=16,size=4,kind='code'))
                with path.open('rb') as handle:
                    index = DirectCallRecoveryIndex(ELFFile(handle), 'fixture')
                    for packet in packets:
                        index.add_packet(packet)
                    self.assertEqual(index.recover(rejected), [])

    def test_thumb_call_has_its_own_state_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'thumb.o'
            packets, rejected, target = self.fixture(path, thumb=True, tail=b'\xff'*2)
            packet, proof = self.recover(path, packets, rejected, target, 'thumb')
            self.assertTrue(packet['source_isa'].startswith('thumb'))
            self.assertEqual(proof['mode'], 'thumb')

    def test_interworking_calls_prove_the_destination_not_the_caller_isa(self):
        import armport.extract_recovery as recovery
        original = recovery._collect_symbols
        for caller_thumb, target, call, body, destination in (
            (False, 16, bytes.fromhex('020000fa'), bytes.fromhex('7047'), 'thumb'),
            (True, 8, bytes.fromhex('00f002e8'), bytes.fromhex('010080e21eff2fe1'), 'arm'),
        ):
            with self.subTest(destination=destination), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'interworking.o'
                tail = b'\xff'*4
                caller_return = bytes.fromhex('7047' if caller_thumb else '1eff2fe1')
                text = call + caller_return
                text += b'\x00'*(target-len(text)) + body + tail
                write_arm_elf(path, text=text, thumb=caller_thumb)
                packets = [dict(module_id='fixture', function_id='fixture:caller',
                    source_isa='thumb2' if caller_thumb else 'arm', instructions=[dict(offset=0, size=4)],
                    extraction_evidence=dict(boundary=dict(section_index=1, section_offset=0, size=target),
                                             regions=[dict(offset=0, size=len(call+caller_return), kind='code')]))]
                rejected = [dict(module_id='fixture', entry_evidence=dict(
                    boundary=dict(section_index=1, section_offset=target, size=len(body+tail), source='sized_symbol')))]
                def mappings(*args):
                    symbols, zero, markers, names = original(*args)
                    markers[1].append(_Mapping(target, 't' if destination == 'thumb' else 'a'))
                    return symbols, zero, markers, names
                with patch.object(recovery, '_collect_symbols', side_effect=mappings):
                    packet, proof = self.recover(path, packets, rejected, target, destination)
                self.assertEqual(proof['mode'], destination)
                self.assertEqual(packet['source_isa'].startswith('thumb'), destination == 'thumb')

    def test_wrong_independent_mapping_state_is_not_overridden(self):
        import armport.extract_recovery as recovery
        original = recovery._collect_symbols
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'mapping-conflict.o'
            packets, rejected, target = self.fixture(path)
            def mappings(*args):
                symbols, zero, markers, names = original(*args)
                markers[1].append(_Mapping(target, 't'))
                return symbols, zero, markers, names
            with patch.object(recovery, '_collect_symbols', side_effect=mappings):
                with self.assertRaisesRegex(InputError, 'mapping-symbol ISA'):
                    self.recover(path, packets, rejected, target)

    def test_jump_and_unproved_requested_isa_fail_closed(self):
        for link, mode in ((False, 'arm'), (True, 'thumb')):
            with self.subTest(link=link, mode=mode), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'near-miss.o'
                packets, rejected, target = self.fixture(path, link=link)
                with self.assertRaisesRegex(InputError, 'absent requested'):
                    self.recover(path, packets, rejected, target, mode)

    def test_existing_ownership_and_ambiguous_extent_fail_closed(self):
        for reason in ('owned', 'extent', 'binding', 'caller_bounds'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'near-miss.o'
                packets, rejected, target = self.fixture(path)
                if reason == 'owned':
                    packets[0]['extraction_evidence']['regions'].append(dict(offset=target, size=4, kind='code'))
                elif reason == 'extent':
                    rejected.append(copy.deepcopy(rejected[0]))
                    rejected[-1]['entry_evidence']['boundary']['size'] += 4
                elif reason == 'binding':
                    packets[0]['module_id'] = 'other'
                else:
                    packets[0]['instructions'][0]['offset'] = target + 8
                with self.assertRaises(InputError):
                    self.recover(path, packets, rejected, target)

    def test_independent_entry_in_unreachable_gap_is_not_quarantined(self):
        import armport.extract_recovery as recovery
        original = recovery._collect_symbols
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'gap-entry.o'
            packets, rejected, target = self.fixture(path)
            def mappings(*args):
                symbols, zero, markers, names = original(*args)
                markers[1].append(_Mapping(target+8, 'a'))
                return symbols, zero, markers, names
            with patch.object(recovery, '_collect_symbols', side_effect=mappings):
                with self.assertRaisesRegex(InputError, 'unexplained'):
                    self.recover(path, packets, rejected, target)

    def test_direct_call_into_unreachable_tail_is_not_quarantined(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'addressed-tail.o'
            packets, rejected, target = self.fixture(path)
            write_arm_elf(path, text=bytes.fromhex(
                '020000eb030000eb1eff2fe100000000010080e21eff2fe1ffffffff'))
            packet = packets[0]
            packet['instructions'] = [dict(offset=0, size=4), dict(offset=4, size=4), dict(offset=8, size=4)]
            packet['extraction_evidence']['regions'] = [dict(offset=0, size=12, kind='code')]
            with self.assertRaisesRegex(InputError, 'independent entry'):
                self.recover(path, packets, rejected, target)

    def test_symbol_alias_in_unreachable_tail_is_not_quarantined(self):
        import armport.extract_recovery as recovery
        from armport.extract_models import _Symbol
        original = recovery._collect_symbols
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'tail-alias.o'
            packets, rejected, target = self.fixture(path)
            def aliases(*args):
                symbols, zero, markers, names = original(*args)
                zero.append(_Symbol('tail_alias', 1, target+8, 0, False, False))
                return symbols, zero, markers, names
            with patch.object(recovery, '_collect_symbols', side_effect=aliases):
                with self.assertRaisesRegex(InputError, 'independent entry'):
                    self.recover(path, packets, rejected, target)


if __name__ == '__main__':
    unittest.main()
