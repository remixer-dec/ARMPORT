from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

from armport.sr_verify_struct import (
    _Violations,
    _audit_object,
    _expected_product_control_lines,
    _audit_transfer_rules,
    _direct_branch_target,
    _instruction_map_contract,
    _load_f_tier,
    _missing_f_tier_disposition,
    _qualified_bytes_match,
    _ExactPcLedger,
    _audit_binding_object_bytes,
    _product_body_lines,
    _local_literal_relocation,
    _audit_product_transfer_relocations,
    _intrinsic_permission_relocations,
)
from armport.io import write_gzip_jsonl
from armport.sr_engine_lowering import lowering_contract
from armport.sr_templates_ctl import _INVERSE


class SrStructuralVerifierTests(unittest.TestCase):
    def test_intrinsic_permission_relocations_require_guarded_got_load(self):
        cold = 56
        symbol = 'sr_rt_window_permissions'
        record = dict(rva=0x100, host_start=0, host_end=44,
                      engine_region=dict(entry_rva=0x100, last_rva=0x100,
                                         guard_offset=0, outlined=True, cold_offset=cold),
                      engine_lowering=dict(rules=['native-intrinsic:sdivmod32']))
        words = [
            0xD503201F, 0x3760000B | ((cold - 4) // 4 << 5),
            0x9000000B, 0xF940016B, 0xF940056B, 0x53167DAC, 0x8B2C4D6B,
            0xC8DFFD6B, 0x53107DAC, 0x9ACC256B, 0x3600000B | ((cold - 40) // 4 << 5),
        ]
        relocations = [(8, 311, symbol, -1, 'STT_NOTYPE', 0),
                       (12, 312, symbol, -1, 'STT_NOTYPE', 0)]

        def check(body=words, rows=(record,), relocs=relocations):
            return _intrinsic_permission_relocations(
                struct.pack('<11I', *body) + bytes(cold - 40), rows, relocs)

        self.assertEqual(check(), {(8, 311), (12, 312)})
        for index in range(1, len(words)):
            changed = list(words)
            changed[index] ^= 1
            self.assertFalse(check(body=changed), index)
        self.assertFalse(check(relocs=relocations[:1]))
        self.assertFalse(check(relocs=[*relocations, (16, 282, 'target', -1, 'STT_FUNC', 0)]))
        self.assertFalse(check(rows=({**record, 'engine_lowering': {}},)))
        self.assertFalse(check(rows=({**record, 'host_end': 40},)))
        interleaved = {**record, 'host_end': 60,
                       'engine_region': {**record['engine_region'], 'outlined': False}}
        self.assertEqual(check(rows=(interleaved,)), {(8, 311), (12, 312)})

    def test_paired_and_dead_write_bodies_keep_structural_anchors(self):
        from tests.test_sr_guest_optimizations import assemble_arm

        for lines, option, rule in (
                (['stmia r12!, {r0-r10}', 'bx lr'], 'pair_block_transfers',
                 'paired-block-transfers'),
                (['smmla r4, r0, r2, r3', 'mov r4, #1', 'bx lr'], 'dead_writes',
                 'dead-write-window')):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as temporary:
                code = assemble_arm(lines)
                words = [item[0] for item in struct.iter_unpack('<I', code)]
                owner, emitted, _, obj, entries, _ = self._product_fixture(
                    Path(temporary), 0x1000, words, {0x1000 + 4 * (len(words) - 1)},
                    engine_lowering_version='region-v2', guest_facts={option: True})
                self.assertIn(rule, emitted.records[0]['engine_lowering']['rules'])
                violations = _Violations()
                _audit_object(obj, emitted.records, entries, violations, owner.function_id,
                              owner, 0x10000000)
                self.assertEqual(violations.total, 0, violations.counts)

    def test_local_branch_region_entry_binds_enable_guard_relocations(self):
        import struct
        for start in (0, 16):
            record = dict(rva=0x200, host_start=start, host_end=start + 16,
                          transfer='local', engine_region=dict(
                              entry_rva=0x200, control_flow=True, outlined=True))
            relocations = [(start, 311, 'sr_rt_region_cache_enabled'),
                           (start + 4, 312, 'sr_rt_region_cache_enabled')]
            words = [0x9000000B, 0xF940016B, 0xB940016B, 0x14000001]
            cases = [(words, relocations, record, True)]
            for index in range(3):
                wrong = list(words)
                wrong[index] ^= 1  # wrong guard register
                cases.append((wrong, relocations, record, False))
            cases += [(words, relocations[:1], record, False),
                      (words, list(reversed(relocations)), record, False),
                      (words, [(start, 275, 'sr_rt_region_cache_enabled'),
                               relocations[1]], record, False),
                      (words, [(start, 311, 'other_symbol'), relocations[1]], record, False),
                      (words, relocations + [(start + 12, 282, 'unknown')], record, False),
                      (words, relocations, {**record, 'engine_region': {}}, False)]
            for field, value in (('entry_rva', 0x204), ('control_flow', False),
                                 ('outlined', False)):
                cases.append((words, relocations, {**record, 'engine_region': {
                    **record['engine_region'], field: value}}, False))
            cases.append(([*words[:3], 0x14000020], relocations, record, False))
            for body, relocs, row, valid in cases:
                with self.subTest(start=start, body=body, relocs=relocs, valid=valid):
                    text = bytes(start) + struct.pack('<IIII', *body) + bytes(4)
                    violations = _Violations()
                    _audit_product_transfer_relocations(text, [row],
                        [(start, start + 16), (start + 16, start + 20)],
                        relocs, violations, 'fixture')
                    self.assertEqual(violations.total == 0, valid)

    def test_return_binding_rejects_extra_work_and_reversed_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            owner, emitted, *_ = self._product_fixture(Path(temporary), 0x1000, [0xe12fff1e], {0x1000})
            for source, valid in ((emitted.text, True),
                    (emitted.text.replace('cbnz w17,', 'cbz w17,'), False),
                    (emitted.text.replace('eor w17, w17, w16', 'eor w17, w17, w16\nmov w16, wzr'), False)):
                v = _Violations()
                verified = _audit_transfer_rules(owner, emitted.records, source, v,
                                               require_product_bindings=True)
                self.assertEqual(v.total == 0, valid)
                self.assertEqual(0x1000 in verified, valid)

    def test_stack_return_binding_distinguishes_preserved_and_rewritten_bodies(self):
        for start, word in ((0x1200, 0xe8bd80f0), (0x2600, 0x08bd81f0)):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                owner, guarded, *_ = self._product_fixture(root, start, [word], {start})
                owner, rewritten, *_ = self._product_fixture(
                    root, start, [word], {start}, engine_lowering_version='region-v2',
                    guest_facts={'stack_alignment': True})
                self.assertNotEqual(guarded.text, rewritten.text)
                for records, source, enabled, valid in (
                        (guarded.records, guarded.text, True, True),
                        (rewritten.records, rewritten.text, True, True),
                        (guarded.records, rewritten.text, True, False),
                        (rewritten.records, guarded.text, True, False),
                        (rewritten.records, rewritten.text, False, False)):
                    with self.subTest(start=start, enabled=enabled, valid=valid):
                        violations = _Violations()
                        verified = _audit_transfer_rules(
                            owner, records, source, violations,
                            require_product_bindings=True, stack_alignment=enabled)
                        self.assertEqual(violations.total == 0, valid, violations.first)
                        self.assertEqual(start in verified, valid)

    def test_stack_rewrite_annotation_cannot_remove_non_sp_return_guard(self):
        from armport.sr_contract import get_sr_contract
        from armport.sr_guest_optimizations import STACK_RULE
        from armport.sr_memory_alignment import memory_alignment_guard
        from armport.sr_template_core import TemplateContext
        with tempfile.TemporaryDirectory() as temporary:
            start = 0x1800
            owner, emitted, *_ = self._product_fixture(
                Path(temporary), start, [0xe8b48020], {start},  # ldmia r4!, {r5, pc}
                engine_lowering_version='region-v2', guest_facts={'stack_alignment': True})
            guest = 0x10000000 + start
            guard = memory_alignment_guard(4, TemplateContext(guest, get_sr_contract(), guest_pc=guest))
            guarded = '\n'.join(guard) + '\n'
            self.assertIn(guarded, emitted.text)
            records = [{**row, 'engine_lowering': {
                'version': 'region-v2', 'rules': [STACK_RULE]}} for row in emitted.records]
            violations = _Violations()
            verified = _audit_transfer_rules(
                owner, records, emitted.text.replace(guarded, ''), violations,
                require_product_bindings=True, stack_alignment=True)
            self.assertGreater(violations.total, 0)
            self.assertNotIn(start, verified)

    def test_compact_dispatch_requires_entire_guard_and_ordered_table(self):
        from armport.sr_jump_tables import balanced_jump_dispatch
        for base in (0x10000000, 0x80000000):
            rva = 0x100
            targets = tuple(range(0x200, 0x230, 4))
            pcs = [SimpleNamespace(rva=rva, isa='A32', size=4,
                       encoding=bytes.fromhex('10ff2fe1'), it_cond=None)]
            pcs += [SimpleNamespace(rva=target, isa='A32', size=4) for target in targets]
            owner = SimpleNamespace(function_id='table', pcs=pcs, returns=set(), call_branches=set(),
                indirect_call_idioms=set(), terminal_indirect={}, tail_edges={}, catch_owner=False,
                jump_tables={rva:targets})
            record = dict(rva=rva, guest_pc=base+rva, transfer='jump_table',
                engine_lowering=dict(rules=['compact-dispatch-planner']))
            dispatch = balanced_jump_dispatch([(base+t,t) for t in targets],
                prefix='.Lsr_jt_00000100', failure=f'.Lsr_trap_sr_jt_range_{base+rva:08x}', compact=True)
            body = 'mov w16, w0\n'+'\n'.join(dispatch)
            first, second = '.word .Lg_00000200 - ', '.word .Lg_00000204 - '
            broken = (body.replace('tbz x17, #63,', 'tbnz x17, #63,'),
                body.replace('cbz x17,', 'cbnz x17,'),
                body.replace('lsr x13, x13, #2', 'lsr x13, x13, #3'),
                body.replace('br x17', 'mov x17, xzr\nbr x17'))
            # Swap entries without changing the set of destination labels.
            swapped = body.replace(first, 'SWAP').replace(second, first).replace('SWAP', second)
            for candidate, valid in ((body, True), *((s, False) for s in (*broken, swapped))):
                source = f'.Lg_{rva:08x}:\n{candidate}\n.Lge_{rva:08x}:\n'
                v = _Violations()
                _audit_transfer_rules(owner, (record,), source, v, require_product_bindings=True)
                self.assertEqual(v.total == 0, valid, candidate)

    def test_local_page_load_relocations_must_pair_to_marked_literal_data(self):
        text = bytearray(48)
        text[0:4] = (0x90000010).to_bytes(4, "little")  # adrp x16, page
        text[4:8] = (0x3DC00200).to_bytes(4, "little")  # ldr q0, [x16]
        text[8:12] = (0xF9400211).to_bytes(4, "little")  # ldr x17, [x16]
        relocations = (
            (0, 275, ".text", 1, "STT_SECTION", 16),
            (4, 299, ".text", 1, "STT_SECTION", 16),
            (8, 286, ".text", 1, "STT_SECTION", 24),
        )
        data = set(range(16, 48, 4))
        self.assertTrue(_local_literal_relocation(
            bytes(text), *relocations[0][:2], 1, 1, "STT_SECTION", 16, data, relocations,
        ))
        self.assertTrue(_local_literal_relocation(
            bytes(text), *relocations[1][:2], 1, 1, "STT_SECTION", 16, data, relocations,
        ))
        self.assertTrue(_local_literal_relocation(
            bytes(text), *relocations[2][:2], 1, 1, "STT_SECTION", 24, data, relocations,
        ))
        self.assertFalse(_local_literal_relocation(
            bytes(text), 4, 299, 1, 1, "STT_SECTION", 16, {20}, relocations,
        ))
        self.assertFalse(_local_literal_relocation(
            bytes(text), 4, 299, 1, 1, "STT_SECTION", 16, data, (),
        ))
        for word in (0x3D800200, 0xF9000211, 0xD503201F):
            with self.subTest(word=hex(word)):
                changed=bytearray(text); changed[4:8]=word.to_bytes(4, 'little')
                self.assertFalse(_local_literal_relocation(
                    bytes(changed), 4, 299, 1, 1, 'STT_SECTION', 16, data, relocations))
        for middle in (0xAA0003F0, 0x94000000, 0x14000001, 0xF9400210):
            with self.subTest(middle=hex(middle)):
                changed=bytearray(text); changed[4:8]=middle.to_bytes(4, 'little')
                self.assertFalse(_local_literal_relocation(
                    bytes(changed), 8, 286, 1, 1, 'STT_SECTION', 24, data, relocations))
        self.assertFalse(_local_literal_relocation(
            bytes(text), 4, 299, 1, 1, 'STT_SECTION', 16, {16, 20}, relocations))

    def test_intrinsic_transfer_binding_selects_only_complete_unique_cold_body(self):
        for rva in (0x1000,0x8e34):
            alias=f'sr_region_cold_{rva:08x}:'
            scalar=f'.Lsr_intrinsic_{rva:08x}_scalar:'
            record=dict(rva=rva,guest_pc=0x10000000+rva,engine_region=dict(entry_rva=rva),
                engine_lowering=dict(rules=['native-intrinsic:sdiv32']))
            cold=('ldr w11, [x15, #12]','bl sr_f_10002000')
            body=('nop',alias,scalar,*cold)
            self.assertEqual(_product_body_lines('\n'.join(body),record),cold)
            for bad in (('nop',alias,*cold), (*body,alias,scalar,*cold)):
                self.assertNotEqual(_product_body_lines('\n'.join(bad),record),cold)
            # Changed or extra cold instructions remain visible to the exact
            # transfer audit; the extractor never strips arbitrary prefixes.
            changed=(*body[:-1],'b sr_f_10002000','nop')
            self.assertEqual(_product_body_lines('\n'.join(changed),record),
                (cold[0],'b sr_f_10002000','nop'))

    def test_boundary_branch_source_semantics_and_complete_tail_proof(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_MODE_THUMB
        from unicorn import arm_const, arm64_const
        from elftools.elf.elffile import ELFFile
        from armport.sr_transfers import CATCH_POP_LINES
        shapes = (("A32", "ffffffea"), ("A32", "ffffff0a"),
                  ("A32", "ffffff1a"), ("T16", "ffe7"), ("T16", "ffd0"))
        for base in (0x11001000,0x14004800):
            for isa, raw in shapes:
                encoding=bytes.fromhex(raw); size=len(encoding); rva=0x100
                pc=SimpleNamespace(rva=rva,isa=isa,size=size,encoding=encoding,it_cond=None)
                f=SimpleNamespace(function_id='fixture',pcs=[pc],call_branches=set(),
                    indirect_call_idioms=set(),returns=set(),jump_tables={},terminal_indirect={},
                    tail_edges={rva:'function_entry'},catch_owner=False)
                record={'rva':rva,'guest_pc':base,'transfer':'tail'}
                symbol=f'sr_f_{base+size:08x}'; entries={symbol}
                expected=('ldp x29, x30, [sp], #32',f'b {symbol}')
                self.assertEqual(_expected_product_control_lines(f,record,entries),expected)
                self.assertEqual(_expected_product_control_lines(f,record,entries,
                    tail_targets={rva+size:isa}),expected)
                self.assertIsNone(_expected_product_control_lines(f,record,entries,tail_targets={}))
                self.assertIsNone(_expected_product_control_lines(f,record,entries,
                    tail_targets={rva+size:'T16' if isa=='A32' else 'A32'}))
                for flags in (0,0x40000000,0x90000000,0xf0000000):
                    source=Uc(UC_ARCH_ARM,UC_MODE_ARM if isa=='A32' else UC_MODE_THUMB)
                    source.mem_map(base & ~0xfff,0x2000); source.mem_write(base,encoding)
                    source.reg_write(arm_const.UC_ARM_REG_CPSR,flags|0x10|(0x20 if isa!='A32' else 0))
                    source.reg_write(arm_const.UC_ARM_REG_R0,0x12345678)
                    source.reg_write(arm_const.UC_ARM_REG_LR,0x34567890)
                    source.emu_start(base|int(isa!='A32'),base+size,count=1)
                    self.assertEqual(source.reg_read(arm_const.UC_ARM_REG_PC),base+size)
                    self.assertEqual(source.reg_read(arm_const.UC_ARM_REG_CPSR)&0xf0000000,flags)
                    self.assertEqual(source.reg_read(arm_const.UC_ARM_REG_LR),0x34567890)
                    self.assertEqual(source.reg_read(arm_const.UC_ARM_REG_R0),0x12345678)
                    with tempfile.TemporaryDirectory() as temporary:
                        asm=Path(temporary)/'body.s'; obj=Path(temporary)/'body.o'
                        asm.write_text('.text\n'+'\n'.join((*expected,f'{symbol}:','nop'))+'\n')
                        subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(asm)],check=True,capture_output=True)
                        with obj.open('rb') as stream:
                            code=ELFFile(stream).get_section_by_name('.text').data()
                    target=Uc(UC_ARCH_ARM64,UC_MODE_ARM);target.mem_map(0x1000,0x1000);target.mem_map(0x8000,0x1000)
                    target.mem_write(0x1000,code);target.mem_write(0x8000,(0x8877).to_bytes(8,'little')+(0x6655).to_bytes(8,'little'))
                    target.reg_write(arm64_const.UC_ARM64_REG_SP,0x8000)
                    target.reg_write(arm64_const.UC_ARM64_REG_NZCV,flags)
                    target.reg_write(arm64_const.UC_ARM64_REG_X0,0x12345678)
                    target.reg_write(arm64_const.UC_ARM64_REG_X10,0x34567890)
                    target.emu_start(0x1000,0x1008,count=2)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC),0x1008)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_SP),0x8020)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X29),0x8877)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X30),0x6655)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),flags)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X0),0x12345678)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X10),0x34567890)
                body=f'.Lg_{rva:08x}:\n'+ '\n'.join(expected)+f'\n.Lge_{rva:08x}:\n'
                v=_Violations(); self.assertEqual(_audit_transfer_rules(f,(record,),body,v,
                    product_entries=entries,require_product_bindings=True),{rva});self.assertEqual(v.total,0)
                for broken in (body.replace(symbol,f'sr_f_{base+size+4:08x}'),
                               body.replace('#32','#16'),body.replace('b sr_f','bl sr_f'),
                               body.replace('ldp x29, x30, [sp], #32','nop')):
                    v=_Violations();self.assertFalse(_audit_transfer_rules(f,(record,),broken,v,
                        product_entries=entries,require_product_bindings=True));self.assertGreater(v.total,0)
                self.assertIsNone(_expected_product_control_lines(f,record,set()))
                f.tail_edges={};self.assertIsNone(_expected_product_control_lines(f,record,entries))
                f.tail_edges={rva:'function_entry'};f.catch_owner=True
                self.assertEqual(_expected_product_control_lines(f,record,entries),(*CATCH_POP_LINES,*expected))

    def test_empty_tail_prefix_requires_proof_and_object_tampering_is_rejected(self):
        from elftools.elf.elffile import ELFFile
        qualified={'template_hash':'fixture','qualified_bytes':'1f2003d5','byte_mask':'ffffffff',
                   'binding_prefix_bytes':'','binding_prefix_mask':''}
        record={'template_hash':'fixture','transfer':'tail'}
        product=bytes.fromhex('fd7bc2a800000014')
        self.assertFalse(_qualified_bytes_match(product,qualified,record))
        self.assertTrue(_qualified_bytes_match(product,qualified,record,product_binding_verified=True))
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=root/'tail.s';obj=root/'tail.o'
            source.write_text('.text\nldp x29,x30,[sp],#32\nb sr_f_14001004\n')
            subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],check=True,capture_output=True)
            v=_Violations();_audit_binding_object_bytes(source,obj,root,v,'fixture');self.assertEqual(v.total,0)
            with obj.open('rb') as handle:
                elf=ELFFile(handle);text_offset=elf.get_section_by_name('.text')['sh_offset'];rel_offset=elf.get_section_by_name('.rela.text')['sh_offset']
            for offset in (text_offset,rel_offset+16):
                altered=bytearray(obj.read_bytes());altered[offset]^=4;bad=root/'bad.o';bad.write_bytes(altered)
                v=_Violations();_audit_binding_object_bytes(source,bad,root,v,'fixture')
                self.assertEqual(v.counts['product_binding_object_bytes'],1)

    def test_object_guest_pc_is_bound_to_original_source_coordinate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            owner,emitted,source,obj,entries,private=self._product_fixture(root,0x1000,[0xe12fff1e],{0x1000})
            records=[{**record,'guest_pc':record['guest_pc']+0x4000} for record in emitted.records]
            v=_Violations();_audit_object(obj,records,entries,v,owner.function_id,owner,0x10000000)
            self.assertEqual(v.counts['source_guest_pc_binding'],1)

    def test_test_bit_branch_uses_only_its_fourteen_bit_displacement(self):
        for bit in (0, 15, 31, 32, 63):
            for displacement in (-8, 4, 24):
                word = (0x36000000 | ((bit & 32) << 26) | ((bit & 31) << 19)
                        | (((displacement//4) & 0x3fff) << 5) | 17)
                self.assertEqual(_direct_branch_target(word, 100), 100+displacement)
                self.assertEqual(_direct_branch_target(word | 0x01000000, 100), 100+displacement)

    def _product_fixture(self, root, start, words, returns, *, plt=None, noreturn=False,
                         **emitter_options):
        from armport.sr_contract import get_sr_contract
        from armport.sr_decode import decode
        from armport.sr_assembly import _attach_host_ranges
        from armport.sr_emitter import FunctionEmitter
        from armport.sr_function import product_registry
        from armport.sr_private_frames import local_subroutine_targets
        from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver
        pcs = [_Pc(start+4*i, 'A32', 4, word.to_bytes(4,'little'), None, 'owned_packet')
               for i,word in enumerate(words)]
        owner = _Function(0, 'fixture:owner', 'owner', start, 'arm', pcs,
                          [(start, 'arm', 'primary_function_entry')], returns=returns)
        resolver = _Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),0x10000000), [owner], plt or {}, {})
        resolver.build()
        resolver.noreturn_local_calls = noreturn
        census = {(pc.isa,pc.encoding.hex(),None): {
            'instance_key': {'isa':pc.isa,'encoding':pc.encoding.hex(),'it_cond':None},
            'form_key':{'base_mnemonic':decode(pc.isa,pc.encoding,0x10000000+pc.rva).mnemonic}}
                  for pc in pcs}
        emitter = FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                                   **emitter_options)
        emitter.discover()
        emitted = FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                                   **emitter_options).emit()
        for record in emitted.records:
            record.update(symbol=emitted.symbol,function=owner.function_id)
        source = root/(emitted.symbol+'.s'); source.write_text(emitted.text)
        obj = source.with_suffix('.o')
        subprocess.run(['aarch64-linux-gnu-as','-march=armv8-a','-o',str(obj),str(source)],check=True,capture_output=True)
        _attach_host_ranges(root, emitted.records)
        entries = [{'symbol':f'sr_f_{0x10000000+rva:08x}'}
                   for rva in (start,*sorted(resolver.extra_entries[0]))]
        return owner, emitted, source, obj, entries, frozenset(local_subroutine_targets(resolver,owner))

    def test_reentry_recipes_are_rederived_from_bound_bodies(self):
        from copy import deepcopy
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        from tests.test_sr_guest_optimizations import assemble_arm

        raw = assemble_arm(['ldr r1, [r0, #4]', 'ldr r2, [r0, #8]',
                            'ldr r3, [r0, #12]', 'str r1, [r0, #16]', 'bx lr'])
        words = [int.from_bytes(raw[i:i+4], 'little') for i in range(0, len(raw), 4)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            functions = root/'functions'
            functions.mkdir()
            owner, emitted, _, obj, entries, _ = self._product_fixture(
                functions, 0x1000, words, {0x1010}, engine_lowering_version='region-v2',
                range_optimizer_version='v2', guest_facts={'reentrant_regions': True})
            context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                       {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                       {owner.function_id: entries}, {row['symbol'] for row in entries}, {},
                       dict(version='region-v2', contract=lowering_contract('region-v2')),
                       False, None, None, None, False, True)
            def audit(records):
                return _verify_structural_function((emitted.symbol, records), context)[0]
            accepted = audit(emitted.records)
            self.assertEqual(accepted.total, 0, accepted.first)
            at = next(i for i, row in enumerate(emitted.records) if row.get('engine_reentry', {}).get('recipes'))
            wrong = deepcopy(emitted.records)
            wrong[at]['engine_reentry']['recipes'] = ()
            self.assertEqual(audit(wrong).counts['engine_reentry'], 1)
            del wrong[at]['engine_reentry']
            self.assertEqual(audit(wrong).counts['engine_reentry'], 1)

            from dataclasses import replace
            from armport.sr_engine_remat import reentry_groups
            from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
                build_native_executor, deterministic_selftest_state)
            from armport.sr_verify_reentry import check_region
            members, = reentry_groups(emitted.records)
            with obj.open('rb') as stream:
                text = ELFFile(stream).get_section_by_name('.text').data()
            state = deterministic_selftest_state(35)
            states = [replace(state, core=(base, *state.core[1:]))
                      for base in (0x28000000, 0x28000080)]
            executor = NativeTargetExecutor(build_native_executor(root/'exec.so'))
            pages = (SrMappedPage(0x28000000, bytes(range(256))*16),)
            expected = dict(decision='PASS', numerator=4, denominator=4, reasons={})
            self.assertEqual(check_region(executor, members, text, raw[:-4], states, pages), expected)

            fp_source = assemble_arm(['vldr s0, [r0]', 'vldr s1, [r0, #4]',
                'vadd.f32 s2, s0, s1', 'vstr s2, [r0, #8]',
                'vmul.f32 s3, s2, s0', 'vstr s3, [r0, #12]', 'bx lr'])
            fp_words = [int.from_bytes(fp_source[i:i+4], 'little') for i in range(0, len(fp_source), 4)]
            _, fp_emitted, _, fp_obj, _, _ = self._product_fixture(
                functions, 0x2000, fp_words, {0x2018}, engine_lowering_version='region-v2',
                range_optimizer_version='v2', guest_facts={'reentrant_regions': True})
            fp_members, = reentry_groups(fp_emitted.records)
            with fp_obj.open('rb') as stream:
                fp_text = ELFFile(stream).get_section_by_name('.text').data()
            fp_states = [replace(st, vectors=struct.pack('<f', 1.5) * 64) for st in states]
            result = check_region(executor, fp_members, fp_text, fp_source[:-4], fp_states, pages)
            self.assertEqual(result, dict(decision='PASS', numerator=6, denominator=6, reasons={}))

    def test_fp_loop_reentry_preserves_readonly_high_lane_and_backedge(self):
        from dataclasses import replace
        from armport.sr_engine_remat import reentry_groups, reentry_recipes
        from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
            build_native_executor, deterministic_selftest_state)
        from armport.sr_verify_reentry import check_region
        from armport.sr_verify_struct import (_InstructionMapContract, _product_body_lines,
            _source_body_lookup, _verify_structural_function)
        from armport import sr_instruction_optimizer
        from tests.test_sr_guest_optimizations import assemble_arm

        raw = assemble_arm(['vmov r1,s31', '1: vmov r2,s31', 'vstr s31,[r4]',
            'vmov r3,s31', 'subs r6,r6,#1', 'bgt 1b', 'vmov r5,s31', 'bx lr'])
        words = [int.from_bytes(raw[i:i+4], 'little') for i in range(0, len(raw), 4)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            functions = root/'functions'
            functions.mkdir()
            # Direct lane moves make each local VMOV read one instruction, so
            # read-only promotion no longer wins on cost. This test covers the
            # re-entry contract, so the local baseline keeps the two-step read.
            rules = sr_instruction_optimizer._RULES
            select = rules.select
            sr_instruction_optimizer._optimize_instruction.cache_clear()
            self.addCleanup(sr_instruction_optimizer._optimize_instruction.cache_clear)
            with mock.patch.object(rules, 'select', lambda first, second: tuple(
                    rule for rule in select(first, second)
                    if rule is not sr_instruction_optimizer._combine_lane_moves)):
                owner, emitted, _, obj, entries, _ = self._product_fixture(
                    functions, 0x1000, words, {0x101c}, engine_lowering_version='region-v2',
                    range_optimizer_version='v2', guest_facts={'reentrant_regions': True})
            self.assertEqual(emitted.engine_counts['promoted_loop_reentrant_pcs'], 7)
            self.assertEqual(emitted.engine_counts['promoted_reentrant_readonly_homes'], 1)
            members, = reentry_groups(emitted.records)
            context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                       {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                       {owner.function_id: entries}, {row['symbol'] for row in entries}, {},
                       dict(version='region-v2', contract=lowering_contract('region-v2')),
                       False, None, {'decision': 'PROVED'}, None, False, True)
            audit, *_ = _verify_structural_function((emitted.symbol, emitted.records), context)
            self.assertEqual(audit.total, 0, audit.first)
            with obj.open('rb') as stream:
                text = ELFFile(stream).get_section_by_name('.text').data()
            states = []
            for seed, (count, nzcv) in enumerate(((3, 0), (1, 6))):
                state = deterministic_selftest_state(seed)
                core = list(state.core)
                core[4], core[6] = 0x28000080, count
                states.append(replace(state, core=tuple(core), nzcv=nzcv))
            executor = NativeTargetExecutor(build_native_executor(root/'exec.so'))
            pages = (SrMappedPage(0x28000000, bytes(4096)),)
            self.assertEqual(check_region(executor, members, text, raw[:-4], states, pages),
                             dict(decision='PASS', numerator=7, denominator=7, reasons={}))
            # A stale cached lane on the taken backedge invalidates this plan.
            body_at = _source_body_lookup(emitted.text)
            bodies = [_product_body_lines(body_at(row['rva']), row) for row in members]
            bodies[5] = ('fmov s31, w0', 'mov v7.s[3], v31.s[0]', *bodies[5])
            self.assertIsNone(reentry_recipes(bodies, '.Lge_00001018'))

    def test_emitted_compare_and_eager_status_rules_require_library_proof_not_old_bytes(self):
        from elftools.elf.elffile import ELFFile
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        shapes = (
            (0x1000, 'vcmpe.f32 s3, s4\nvcvt.s32.f32 s4, s3'),
            (0x4800, 'vcvt.s32.f32 s8, s9\nvcmp.f64 d5, d6'),
        )
        for start, instructions in shapes:
            with self.subTest(instructions=instructions), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                guest = root/'guest.s'
                guest.write_text('.syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n'
                                 '.arm\n.text\n'+instructions+'\nbx lr\n')
                subprocess.run(['arm-linux-gnueabihf-as', '-o', str(root/'guest.o'), str(guest)],
                               check=True, capture_output=True)
                with (root/'guest.o').open('rb') as stream:
                    raw = ELFFile(stream).get_section_by_name('.text').data()
                words = [int.from_bytes(raw[i:i+4], 'little') for i in range(0, len(raw), 4)]
                functions = root/'functions'; functions.mkdir()
                owner, emitted, _, _, entries, _ = self._product_fixture(
                    functions, start, words, {start+len(raw)-4},
                    engine_lowering_version='region-v2', fp_status_liveness=True)
                rules = {row.get('fp_status_liveness') for row in emitted.records}
                self.assertTrue({'lazy-compare-status', 'lazy-scalar-status'} <= rules)
                def audit(records, proof):
                    context = (SimpleNamespace(name='fixture', image_base=0x10000000),
                        root, root, {owner.function_id:owner}, None,
                        _InstructionMapContract('embedded', None), {owner.function_id:entries},
                        {row['symbol'] for row in entries}, {}, dict(version='region-v2', contract=lowering_contract('region-v2')),
                        False, None, proof, None, False, False)
                    return _verify_structural_function((emitted.symbol, records), context)
                checked = audit(emitted.records, {'decision':'PROVED'})
                self.assertEqual(checked[0].total, 0, checked[0].first)
                # Structural admission cannot promote these changed bytes.
                self.assertEqual(checked[-1], set())
                for proof in (None, {'decision':'EAGER'}):
                    rejected = audit(emitted.records, proof)
                    self.assertGreater(rejected[0].counts['fp_status_liveness'], 0)
                unknown = [dict(row) for row in emitted.records]
                unknown[0]['fp_status_liveness'] = 'unproved-status-rule'
                rejected = audit(unknown, {'decision':'PROVED'})
                self.assertEqual(rejected[0].counts['fp_status_liveness'], 1)

    def test_status_marker_regions_bind_private_rounding_labels_cold_maps_and_proof(self):
        from tests.test_sr_optimization_delivery import source_sequence
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        pcs, _, _, _ = source_sequence(['vcvtr.u32.f64 s3,d4']*8)
        words = [int.from_bytes(pc.encoding, 'little') for pc in pcs] + [0xe12fff1e]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            functions = root/'functions'
            functions.mkdir()
            owner, emitted, _, _, entries, _ = self._product_fixture(
                functions, 0x4800, words, {0x4800+4*(len(words)-1)},
                engine_lowering_version='region-v2', fp_status_liveness=True)
            self.assertEqual(emitted.engine_counts['status_markers_removed'], 7)
            self.assertEqual(sum('engine_region' in row for row in emitted.records), 8)
            self.assertIn('_status_fast:', emitted.text)
            for proof in ({'decision':'PROVED'}, {'decision':'EAGER'}):
                context = (SimpleNamespace(name='fixture', image_base=0x10000000),
                    root, root, {owner.function_id:owner}, None,
                    _InstructionMapContract('embedded', None), {owner.function_id:entries},
                    {row['symbol'] for row in entries}, {}, dict(version='region-v2', contract=lowering_contract('region-v2')),
                    False, None, proof, None, False, False)
                checked = _verify_structural_function((emitted.symbol, emitted.records), context)
                if proof['decision'] == 'PROVED':
                    self.assertEqual(checked[0].total, 0, checked[0].first)
                    self.assertEqual(checked[-1], set())
                else:
                    self.assertGreater(checked[0].counts['fp_status_liveness'], 0)

    def test_cfg_regions_bind_hot_and_cold_edges_and_reject_target_condition_or_scope_changes(self):
        from tests.test_sr_optimization_delivery import source_sequence
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        shapes = (
            ['vadd.f32 s3,s3,s3']*8 + ['cmp r0,#0','beq 1f']
            + ['vadd.f32 s2,s2,s3']*8 + ['1: vadd.f64 d1,d1,d1']
            + ['vadd.f64 d1,d1,d1']*7,
            ['vadd.f32 s3,s3,s3']*12 + ['1: vadd.f32 s2,s2,s3']
            + ['vadd.f32 s2,s2,s3']*11 + ['subs r0,r0,#1','bne 1b'],
            ['cmp r0,#0', '1: vmovne r1,s31'] + ['vstrne s31,[r4]']*5
            + ['subs r6,r6,#1', 'bgt 1b'],
        )
        for instructions in shapes:
            pcs,_,_,_ = source_sequence(instructions)
            words = [int.from_bytes(pc.encoding,'little') for pc in pcs]+[0xe12fff1e]
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); functions = root/'functions'; functions.mkdir()
                owner,emitted,_,_,entries,_ = self._product_fixture(functions,0x1000,words,
                    {0x1000+4*(len(words)-1)},engine_lowering_version='region-v2',fp_status_liveness=True)
                self.assertGreater(emitted.engine_counts.get('promoted_cfg_regions',0),0)
                context = (SimpleNamespace(name='fixture',image_base=0x10000000),root,root,
                    {owner.function_id:owner},None,_InstructionMapContract('embedded',None),
                    {owner.function_id:entries},{row['symbol'] for row in entries},{},
                    dict(version='region-v2', contract=lowering_contract('region-v2')),False,None,{'decision':'PROVED'},None,False,False)
                checked = _verify_structural_function((emitted.symbol,emitted.records),context)
                self.assertEqual(checked[0].total,0,checked[0].first)
                self.assertEqual(checked[-1],set())
                branch = next(row for row in emitted.records if row['transfer']=='local'
                              and row.get('engine_region',{}).get('control_flow'))
                pc = next(pc for pc in owner.pcs if pc.rva==branch['rva'])
                from armport.sr_decode import decode
                instruction = decode(pc.isa,pc.encoding,branch['guest_pc'])
                target = (instruction.control.target.address-0x10000000)&0xffffffff
                condition = instruction.cond
                wrong_condition = 'eq' if condition!='eq' else 'ne'
                hot = f'b.{condition} .Lsr_promoted_{target:08x}'
                cold = f'b.{condition} .Lsr_promoted_cold_{target:08x}'
                self.assertIn(hot,emitted.text)
                self.assertIn(cold,emitted.text)
                legacy_skip = f'.Lsr_far_cold_skip_{branch["guest_pc"]:08x}_000000'
                legacy = emitted.text.replace(cold, f'b.{_INVERSE[condition]} {legacy_skip}\n'
                    f'b .Lsr_promoted_cold_{target:08x}\n{legacy_skip}:')
                violations = _Violations()
                verified = _audit_transfer_rules(owner, emitted.records, legacy, violations,
                    product_entries={row['symbol'] for row in entries}, require_product_bindings=True)
                self.assertEqual(violations.total, 0)
                self.assertIn(branch['rva'], verified)
                broken = (
                    emitted.text.replace(hot,f'b.{wrong_condition} .Lsr_promoted_{target:08x}'),
                    emitted.text.replace(hot,f'b.{condition} .Lsr_promoted_{branch["rva"]:08x}'),
                    emitted.text.replace(cold,f'b.{condition} .Lsr_promoted_cold_{branch["rva"]:08x}'),
                    emitted.text.replace(cold,f'b.{wrong_condition} .Lsr_promoted_cold_{target:08x}'),
                    emitted.text.replace(hot,hot+'\nmov w0, #123'),
                    emitted.text+f'\nsr_region_cold_{branch["rva"]:08x}:\n',
                )
                if branch['rva'] != branch['engine_region']['last_rva']:
                    end = f'sr_region_cold_end_{branch["rva"]:08x}:\n'
                    broken += (emitted.text.replace(end, end+'nop\n'),)
                if not emitted.engine_counts.get('promoted_signal_lane_descriptors'):
                    entry = branch['engine_region']['entry_rva']
                    label = f'.Lsr_promoted_{entry:08x}:'
                    broken += (emitted.text.replace(label, 'str w11, [x15, #12]\n'+label),)
                for source in broken:
                    violations = _Violations()
                    verified = _audit_transfer_rules(owner,emitted.records,source,violations,
                        product_entries={row['symbol'] for row in entries},require_product_bindings=True)
                    self.assertGreater(violations.counts['product_transfer_binding'],0)
                    self.assertNotIn(branch['rva'],verified)
                # A forged narrower span cannot make an incoming edge safe.
                records = [dict(row,engine_region={**row['engine_region'],
                    'entry_rva':branch['rva']}) if row.get('engine_region',{}).get('control_flow')
                    else row for row in emitted.records]
                violations = _Violations()
                _audit_transfer_rules(owner,records,emitted.text,violations,
                    product_entries={row['symbol'] for row in entries},require_product_bindings=True)
                self.assertGreater(violations.counts['product_transfer_binding'],0)

                # A separately callable interior PC must have its own guard,
                # even when every local edge and retained cold body matches.
                violations = _Violations()
                verified = _audit_transfer_rules(owner,emitted.records,emitted.text,violations,
                    product_entries={row['symbol'] for row in entries}
                        | {f'sr_f_{branch["guest_pc"]:08x}'},require_product_bindings=True)
                self.assertGreater(violations.counts['product_transfer_binding'],0)
                self.assertNotIn(branch['rva'],verified)

    def test_loop_address_region_binds_exact_hot_and_cold_backedges(self):
        from tests.test_sr_optimization_delivery import address_loop_source, source_sequence
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        pcs, _, _, _ = source_sequence(address_loop_source()[:-1])
        words = [int.from_bytes(pc.encoding, 'little') for pc in pcs] + [0xe12fff1e]
        backedge, header = pcs[-1].rva, pcs[1].rva
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            functions = root/'functions'
            functions.mkdir()
            owner, emitted, _, _, entries, _ = self._product_fixture(
                functions, 0x1000, words, {backedge+4}, engine_lowering_version='region-v2')
            self.assertEqual(emitted.engine_counts['address_loop_pcs'], len(pcs)-1)
            entry_symbols = {row['symbol'] for row in entries}
            context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                {owner.function_id: entries}, entry_symbols, {},
                dict(version='region-v2', contract=lowering_contract('region-v2')),
                False, None, {'decision': 'PROVED'}, None, False, False)
            checked = _verify_structural_function((emitted.symbol, emitted.records), context)
            self.assertEqual(checked[0].total, 0, checked[0].first)
            self.assertEqual(checked[-1], set())
            for edge, wrong in (
                    (f'b.gt .Lsr_address_fast_{header:08x}', f'b.gt .Lg_{header:08x}'),
                    (f'b.gt .Lsr_address_fast_{header:08x}', f'b.ge .Lsr_address_fast_{header:08x}'),
                    (f'b.gt .Lsr_address_cold_{header:08x}', f'b.gt .Lsr_address_cold_{header+4:08x}')):
                self.assertIn(edge, emitted.text)
                violations = _Violations()
                verified = _audit_transfer_rules(owner, emitted.records, emitted.text.replace(edge, wrong),
                    violations, product_entries=entry_symbols, require_product_bindings=True)
                self.assertEqual(violations.counts['product_transfer_binding'], 1)
                self.assertNotIn(backedge, verified)

    def test_unobserved_status_region_exit_keeps_only_marker_clear_with_row_fact(self):
        from tests.test_sr_optimization_delivery import source_sequence
        instructions = (['vadd.f32 s3,s3,s3']*12 + ['1: vadd.f32 s2,s2,s3']
                        + ['vadd.f32 s2,s2,s3']*11 + ['subs r0,r0,#1','bne 1b'])
        pcs,_,_,_ = source_sequence(instructions)
        words = [int.from_bytes(pc.encoding,'little') for pc in pcs]+[0xe12fff1e]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); functions = root/'functions'; functions.mkdir()
            owner,emitted,_,_,entries,_ = self._product_fixture(functions,0x1000,words,
                {0x1000+4*(len(words)-1)},engine_lowering_version='region-v2',
                fp_status_liveness=True, fp_status_unobserved=True)
            last = max((row for row in emitted.records if row['transfer']=='local'
                        and row.get('engine_region',{}).get('control_flow')),
                       key=lambda row: row['rva'])
            self.assertEqual(last['engine_region']['last_rva'], last['rva'])
            entries_set = {row['symbol'] for row in entries}
            # Eager folds are removed before region formation. This branch
            # therefore retains the ordinary marker-preserving exit, without
            # a per-PC status-removal annotation.
            self.assertNotIn('fp_status_liveness', last)
            violations = _Violations()
            verified = _audit_transfer_rules(owner,emitted.records,emitted.text,violations,
                product_entries=entries_set,require_product_bindings=True)
            self.assertIn(last['rva'], verified)
            self.assertEqual(violations.total, 0)
            # Independently exercise the marker-clear-only variant that a
            # late fold removal can produce. It still requires the row fact.
            marker = 'ldr w11, [x15, #12]\nand w11, w11, #1\nstr w11, [x15, #12]'
            start = emitted.text.index(f'.Lsr_promoted_{last["rva"]:08x}:')
            end = emitted.text.index(f'.Lge_{last["rva"]:08x}:', start)
            tail = emitted.text[start:end]
            self.assertEqual(tail.count(marker), 1)
            source = emitted.text[:start]+tail.replace(marker,'str wzr, [x15, #12]')+emitted.text[end:]
            for flag, valid in ((None, False), ('unobserved-status', True)):
                records = [dict(row, fp_status_liveness=flag) if row['rva']==last['rva'] else row
                           for row in emitted.records]
                violations = _Violations()
                verified = _audit_transfer_rules(owner,records,source,violations,
                    product_entries=entries_set,require_product_bindings=True)
                with self.subTest(flag=flag):
                    self.assertEqual(last['rva'] in verified, valid)
                    self.assertEqual(violations.counts['product_transfer_binding'] == 0, valid)

    def test_regional_back_edge_may_enter_only_its_own_entry_promoted_label(self):
        import struct
        region = dict(entry_rva=0x200, last_rva=0x208, control_flow=True, outlined=True)
        entry = dict(rva=0x200, host_start=0, host_end=24, transfer='template', engine_region=region)
        middle = dict(rva=0x204, host_start=24, host_end=28, transfer='template', engine_region=region)
        def branch(target, row_region=region):
            # b.ne at offset 28 to ``target``.
            word = 0x54000001 | ((((target - 28) >> 2) & 0x7ffff) << 5)
            row = dict(rva=0x208, host_start=28, host_end=32, transfer='local',
                       engine_region=row_region)
            text = bytes(28) + struct.pack('<I', word)
            violations = _Violations()
            _audit_product_transfer_relocations(text, [entry, middle, row],
                [(0, 24), (24, 28), (28, 32)], [], violations, 'fixture')
            return violations.total == 0
        self.assertTrue(branch(0))        # entry start
        self.assertTrue(branch(20))       # entry promoted label after its guard
        self.assertTrue(branch(24))       # ordinary member
        self.assertFalse(branch(12, {**region, 'control_flow': False}))
        self.assertFalse(branch(12, {**region, 'entry_rva': 0x204}))
        self.assertFalse(branch(12, {**region, 'last_rva': 0x20c}))  # another region

    def test_folded_constant_compares_by_value_only_for_constant_construction(self):
        from armport.sr_verify_struct import _constant_moves
        pair = ('mov w16, w20', 'movz w10, #0x0', 'movk w10, #0x1095, lsl #16', 'bl sr_dispatch_call')
        self.assertEqual(_constant_moves(('mov w16, w20', 'movz w10, #4245, lsl #16',
                                          'bl sr_dispatch_call')), _constant_moves(pair))
        for wrong in (('mov w16, w20', 'movz w10, #4246, lsl #16', 'bl sr_dispatch_call'),
                      ('mov w16, w20', 'movz w11, #4245, lsl #16', 'bl sr_dispatch_call'),
                      ('mov w16, w20', 'movz w10, #4245, lsl #16', 'b sr_dispatch_call')):
            self.assertNotEqual(_constant_moves(wrong), _constant_moves(pair))
        self.assertEqual(_constant_moves(('orr w3, wzr, #0x10000000',)),
                         _constant_moves(('movz w3, #0x0', 'movk w3, #0x1000, lsl #16')))
        self.assertEqual(_constant_moves(('movn w1, #0',)),
                         _constant_moves(('movz w1, #0xffff', 'movk w1, #0xffff, lsl #16')))

    def test_private_call_activation_is_proved_and_object_bytes_cannot_be_substituted(self):
        from elftools.elf.elffile import ELFFile
        import struct
        for start,call in ((0x1000,0xeb000000),(0x4800,0x0b000000)):
            with self.subTest(start=start,call=call), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                owner, emitted, source, obj, entries, private = self._product_fixture(
                    root,start,[call,0xe12fff1e,0xe12fff1e],{start+4,start+8})
                self.assertEqual(private,{start+8})
                v=_Violations()
                _audit_object(obj,emitted.records,entries,v,owner.function_id,owner,0x10000000,
                              local_subroutines=True)
                proved=_audit_transfer_rules(owner,emitted.records,emitted.text,v,
                                            require_product_bindings=True,local_subroutines=private)
                self.assertEqual(proved,{start,start+4,start+8})
                _audit_binding_object_bytes(source,obj,root,v,owner.function_id)
                self.assertEqual(v.total,0, v.first)
                unproved_frame=_Violations()
                _audit_object(obj,emitted.records,entries,unproved_frame,owner.function_id,owner,0x10000000)
                self.assertIn('entry_frame',unproved_frame.counts)
                with obj.open('rb') as handle:
                    elf=ELFFile(handle); relocation_offset=elf.get_section_by_name('.rela.text')['sh_offset']
                altered=bytearray(obj.read_bytes())
                addend=struct.unpack_from('<q',altered,relocation_offset+16)[0]
                struct.pack_into('<q',altered,relocation_offset+16,addend+4)
                bad_capture=root/'bad-capture.o';bad_capture.write_bytes(altered)
                wrong_capture=_Violations()
                _audit_object(bad_capture,emitted.records,entries,wrong_capture,owner.function_id,owner,0x10000000,
                              local_subroutines=True)
                self.assertIn('external_branch',wrong_capture.counts)
                unsupported=_Violations()
                _audit_transfer_rules(owner,emitted.records,emitted.text,unsupported,
                                      require_product_bindings=True)
                self.assertGreater(unsupported.total,0)
                wrong_sp=_Violations()
                _audit_transfer_rules(owner,emitted.records,emitted.text.replace('eor w17, w17, w27','eor w17, w17, w26'),wrong_sp,
                                      require_product_bindings=True,local_subroutines=private)
                self.assertIn('product_transfer_binding',wrong_sp.counts)
                with obj.open('rb') as stream:
                    offset=ELFFile(stream).get_section_by_name('.text')['sh_offset']
                raw=bytearray(obj.read_bytes());raw[offset:offset+4]=bytes.fromhex('00008052');obj.write_bytes(raw)
                changed=_Violations();_audit_binding_object_bytes(source,obj,root,changed,owner.function_id)
                self.assertIn('product_binding_object_bytes',changed.counts)

    def test_shared_leaf_private_frame_requires_proof_and_exact_return_bytes(self):
        from armport.sr_contract import get_sr_contract
        from armport.sr_emitter import FunctionEmitter
        from armport.sr_function import product_registry
        from armport.sr_private_frames import local_subroutine_targets
        from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver
        root=_Function(0,'fixture:root','root',0x1000,'arm',[
            _Pc(0x1000,'A32',4,(0xeb000001).to_bytes(4,'little'),None,'owned_packet'),
            _Pc(0x1004,'A32',4,(0xe12fff1e).to_bytes(4,'little'),None,'owned_packet'),
            _Pc(0x100c,'A32',4,(0xea0003fc).to_bytes(4,'little'),None,'owned_packet')],
            [(0x1000,'arm','primary_function_entry')],returns={0x1004})
        leaf=_Function(1,'fixture:leaf','leaf',0x2000,'arm',[
            _Pc(0x2000,'A32',4,(0xe1a00000).to_bytes(4,'little'),None,'owned_packet'),
            _Pc(0x2004,'A32',4,(0xe12fff1e).to_bytes(4,'little'),None,'owned_packet')],
            [(0x2000,'arm','primary_function_entry')],returns={0x2004})
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),0x10000000),
                           [root,leaf],{},{});resolver.build()
        self.assertEqual(local_subroutine_targets(resolver,root),{0x100c})
        census={(pc.isa,pc.encoding.hex(),None):dict(
            instance_key=dict(isa=pc.isa,encoding=pc.encoding.hex(),it_cond=None),
            form_key=dict(base_mnemonic='bx' if pc.rva==0x2004 else 'mov'))
            for pc in leaf.pcs}
        emitted=FunctionEmitter(resolver,leaf,census,product_registry(),get_sr_contract()).emit()
        v=_Violations()
        _audit_transfer_rules(leaf,emitted.records,emitted.text,v,
                             require_product_bindings=True,private_frame=True)
        self.assertEqual(v.total,0,v.first)
        for proved,text in ((False,emitted.text),(True,emitted.text.replace(
                'eor w17, w17, w27','eor w17, w17, w26'))):
            v=_Violations()
            _audit_transfer_rules(leaf,emitted.records,text,v,
                                 require_product_bindings=True,private_frame=proved)
            self.assertGreater(v.total,0)

    def test_noreturn_local_call_is_a_proved_branch_without_private_frame(self):
        # Mono throw block: cmp; bleq throw; bx lr; throw: mov r1, lr; bl <import>; .word
        start, throw = 0x1000, 0x100c
        words = [0xe3500000, 0x0b000000, 0xe12fff1e, 0xe1a0100e, 0xeb0007fa]
        plt = {0x3000: 'mono_arch_throw_corlib_exception'}
        for noreturn in (False, True):
            with self.subTest(noreturn=noreturn), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                owner, emitted, source, obj, entries, private = self._product_fixture(
                    root, start, words, {start+8}, plt=plt, noreturn=noreturn)
                transfers = {record['rva']: record.get('transfer') for record in emitted.records}
                if not noreturn:
                    self.assertEqual(private, {throw})
                    self.assertEqual(transfers[start+4], 'local_call')
                    continue
                self.assertEqual(private, frozenset())
                self.assertEqual(transfers[start+4], 'local_noreturn_call')
                self.assertNotIn('.Lsr_local_call_return_', emitted.text)
                self.assertNotIn(f'sr_f_{0x10000000+throw:08x}', {row['symbol'] for row in entries})
                v = _Violations()
                _audit_object(obj, emitted.records, entries, v, owner.function_id, owner, 0x10000000)
                proved = _audit_transfer_rules(owner, emitted.records, emitted.text, v,
                                               require_product_bindings=True,
                                               noreturn_calls=frozenset({throw}))
                self.assertIn(start+4, proved)
                self.assertEqual(v.total, 0, v.first)
                unproved = _Violations()
                _audit_transfer_rules(owner, emitted.records, emitted.text, unproved,
                                      require_product_bindings=True)
                self.assertIn('product_transfer_binding', unproved.counts)

    def test_noreturn_local_target_rejects_any_way_back(self):
        from armport.sr_private_frames import noreturn_local_targets
        from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver
        plt = {0x3000: 'mono_arch_throw_corlib_exception', 0x3010: 'setjmp'}
        tails = {
            'import_then_data': ([0xe1a0100e, 0xeb0007fa], {0x100c}),
            'returns': ([0xe1a0100e, 0xe12fff1e], set()),
            'falls_off_without_call': ([0xe1a0100e, 0xe1a00000], set()),
            'branches_back': ([0xe1a0100e, 0xeafffffa], set()),
            'leaves_owner': ([0xe1a0100e, 0xea000400], set()),
            'setjmp_owner': ([0xe1a0100e, 0xeb0007fe], set()),
        }
        for name, (tail, expected) in tails.items():
            with self.subTest(name):
                words = [0xe3500000, 0x0b000000, 0xe12fff1e, *tail]
                pcs = [_Pc(0x1000+4*i, 'A32', 4, word.to_bytes(4, 'little'), None, 'owned_packet')
                       for i, word in enumerate(words)]
                owner = _Function(0, 'fixture:owner', 'owner', 0x1000, 'arm', pcs,
                                  [(0x1000, 'arm', 'primary_function_entry')], returns={0x1008})
                resolver = _Resolver(EmitLibrary('fixture', Path('x'), Path('x'), Path('x'), 0x10000000),
                                     [owner], plt, {})
                resolver.build()
                self.assertEqual(noreturn_local_targets(resolver, owner), frozenset())
                resolver.noreturn_local_calls = True
                resolver.noreturn_calls.clear()
                self.assertEqual(noreturn_local_targets(resolver, owner), expected)

    def test_unrecorded_return_requires_exact_activation_and_dispatch_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            owner, emitted, source, obj, entries, private = self._product_fixture(root,0x2000,[0xe12fff13],set())
            v=_Violations()
            _audit_object(obj,emitted.records,entries,v,owner.function_id,owner,0x10000000)
            proved=_audit_transfer_rules(owner,emitted.records,emitted.text,v,require_product_bindings=True)
            _audit_binding_object_bytes(source,obj,root,v,owner.function_id)
            self.assertEqual(v.total,0,v.first);self.assertEqual(proved,{0x2000})
            wrong=_Violations()
            _audit_transfer_rules(owner,emitted.records,emitted.text.replace('eor w17, w17, w16','eor w17, w17, w15'),wrong,
                                  require_product_bindings=True)
            self.assertIn('product_transfer_binding',wrong.counts)

    def _assemble(self, root: Path, *, patch: str = "nop", external: str = "",
                  branch: str = "b .Lg_00000100") -> Path:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        source = root / "sr_f_10000100.s"
        source.write_text(f""".arch armv8-a
.text
.p2align 2
.globl sr_f_10000100
.type sr_f_10000100, %function
sr_f_10000100:
{patch}
stp x29, x30, [sp, #-32]!
mov x29, sp
str w10, [x29, #16]
{branch}
.Lg_00000100:
mov w0, w0
{external}
.Lge_00000100:
brk #5
.word 0x10000100
.size sr_f_10000100, .-sr_f_10000100
.section .sr_map,"a",%progbits
.word 0x10000100
.byte 1, 4, 0, 0
.word .Lg_00000100 - sr_f_10000100
.word .Lge_00000100 - sr_f_10000100
.word 0x12345678
.section .note.GNU-stack,"",%progbits
""", encoding="utf-8")
        output = source.with_suffix(".o")
        subprocess.run(
            [assembler, "-march=armv8-a", "-o", output, source],
            check=True, capture_output=True,
        )
        return output

    def _record(self, end: int = 24):
        return {
            "function": "fixture:function",
            "symbol": "sr_f_10000100",
            "rva": 0x100,
            "guest_pc": 0x10000100,
            "isa": "A32",
            "size": 4,
            "host_start": 20,
            "host_end": end,
            "template_hash": "12345678" + "0" * 56,
            "transfer": "template",
        }

    def _entry(self):
        return {
            "symbol": "sr_f_10000100",
            "function": "fixture:function",
            "rva": 0x100,
        }

    def test_object_map_entry_branch_and_trailer_are_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary))
            violations = _Violations()
            text, spans = _audit_object(
                obj, (self._record(),), (self._entry(),), violations,
                "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        self.assertEqual(spans, ((20, 24),))
        self.assertGreater(len(text), 24)

    def test_outlined_cold_extent_is_bounded_and_counts_as_mapped_code(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "outlined.s"
            source.write_text("\n".join((
                ".arch armv8-a", ".text", ".p2align 2",
                ".globl sr_f_10000100", ".type sr_f_10000100, %function",
                "sr_f_10000100:", "nop", "stp x29, x30, [sp, #-32]!",
                "mov x29, sp", "str w10, [x29, #16]", "b .Lg_00000100",
                ".Lg_00000100:", "nop", "b .Lge_00000100",
                ".Lge_00000100:", "sr_region_cold_00000100:", "nop",
                "sr_region_cold_end_00000100:", ".size sr_f_10000100, .-sr_f_10000100",
                '.section .sr_map,"a",%progbits', ".word 0x10000100",
                ".byte 1, 4, 0, 0", ".word .Lg_00000100 - sr_f_10000100",
                ".word .Lge_00000100 - sr_f_10000100", ".word 0x12345678",
                '.section .note.GNU-stack,"",%progbits', "",
            )), encoding="utf-8")
            obj = root / "outlined.o"
            subprocess.run([assembler, "-march=armv8-a", "-o", obj, source],
                           check=True, capture_output=True)
            record = {**self._record(end=28), "engine_region": {
                "entry_rva": 0x100, "last_rva": 0x100, "outlined": True,
                "cold_offset": 8, "cold_end_offset": 12,
            }}
            violations = _Violations()
            _text, spans = _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertEqual(violations.total, 0, violations.first)
        self.assertEqual(spans, ((20, 28), (28, 32)))

    def test_declared_stripped_object_uses_canonical_sidecar_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            obj = self._assemble(root)
            objcopy = shutil.which("aarch64-linux-gnu-objcopy")
            if objcopy is None:
                self.skipTest("AArch64 objcopy is unavailable")
            subprocess.run(
                [objcopy, "--remove-section=.sr_map", str(obj)],
                check=True, capture_output=True,
            )
            violations = _Violations()
            text, spans = _audit_object(
                obj, (self._record(),), (self._entry(),), violations,
                "fixture:function", instruction_map_product="stripped",
            )
            wrong_policy = _Violations()
            _audit_object(
                obj, (self._record(),), (self._entry(),), wrong_policy,
                "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        self.assertEqual(spans, ((20, 24),))
        self.assertGreater(len(text), 24)
        self.assertEqual(wrong_policy.counts["instruction_map_contract"], 1)

    def test_stripped_policy_requires_complete_passing_emit_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            summary = root / "emit-summary.json"
            summary.write_text(
                '{"assembly":{"assembled":1,"failures":0},'
                '"coverage":{"status":"passed"},"decision":"PASS",'
                '"functions":1,"instruction_map":{"objects_stripped":1,'
                '"product":"stripped"},"library":"lib.so","mapped_pcs":1}',
                encoding="utf-8",
            )
            contract = _instruction_map_contract(root, "lib.so", 1)
            self.assertEqual(contract.product, "stripped")
            summary.write_text(
                summary.read_text(encoding="utf-8").replace(
                    '"objects_stripped":1', '"objects_stripped":0',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(Exception, "instruction-map contract"):
                _instruction_map_contract(root, "lib.so", 1)
        with tempfile.TemporaryDirectory() as temporary:
            legacy = _instruction_map_contract(Path(temporary), "lib.so", 1)
        self.assertEqual(legacy.product, "embedded")

    def test_entry_stub_may_fall_through_only_into_its_own_entry_pc(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary), branch="")
            record = dict(self._record(end=20), host_start=16)
            violations = _Violations()
            _audit_object(obj, (record,), (self._entry(),), violations, "fixture:function")
            self.assertEqual(violations.total, 0)
            # Near miss: the frame is followed by a different PC's code.
            violations = _Violations()
            _audit_object(obj, (record,), (dict(self._entry(), rva=0x104),), violations,
                          "fixture:function")
            self.assertIn("entry_frame", violations.counts)

    def test_a53_835769_lint_flags_memory_access_before_64_bit_mac(self) -> None:
        from armport.sr_verify_struct import _a53_835769_pair
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        lines = ("ldr w1, [x0]", "str x1, [x2, #8]", "prfm pldl1keep, [x3]", "add x1, x2, x3",
                 "madd x2, x3, x4, x5", "smaddl x2, w3, w4, x5", "umsubl x2, w3, w4, x6",
                 "madd x2, x3, x4, xzr", "madd w2, w3, w4, w5", "smull x2, w3, w4", "smulh x2, x3, x4")
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "a.s"
            source.write_text(".text\n" + "\n".join(lines) + "\n")
            subprocess.run([assembler, "-o", str(source.with_suffix(".o")), str(source)], check=True)
            with source.with_suffix(".o").open("rb") as handle:
                data = ELFFile(handle).get_section_by_name(".text").data()
        words = dict(zip(lines, struct.unpack(f"<{len(lines)}I", data)))
        for memory in lines[:3]:
            for mac in lines[4:7]:
                self.assertTrue(_a53_835769_pair(words[memory], words[mac]), (memory, mac))
            for safe in lines[7:]:
                self.assertFalse(_a53_835769_pair(words[memory], words[safe]), (memory, safe))
        self.assertFalse(_a53_835769_pair(words["add x1, x2, x3"], words["madd x2, x3, x4, x5"]))

    def test_changed_entry_patch_and_unknown_external_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(
                Path(temporary), patch="mov w0, w0", external="bl unknown_boundary",
            )
            record = self._record(end=28)
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertIn("entry_frame", violations.counts)
        self.assertIn("external_branch", violations.counts)

    def test_product_dispatch_relocation_requires_call_opcode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary), external="bl sr_dispatch_call")
            record = {**self._record(end=28), "transfer": "dispatch_call"}
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertEqual(violations.total, 0)
        with tempfile.TemporaryDirectory() as temporary:
            obj = self._assemble(Path(temporary), external="b sr_dispatch_call")
            violations = _Violations()
            _audit_object(
                obj, (record,), (self._entry(),), violations, "fixture:function",
            )
        self.assertEqual(violations.counts["product_transfer_relocation"], 1)

    def test_transfer_bindings_require_return_tail_continuation_and_exact_table(self) -> None:
        function = SimpleNamespace(
            function_id="fixture:function",
            returns={0x100},
            tail_edges={0x104: "function_entry", 0x108: "cold_or_shared_fragment"},
            jump_tables={0x10C: (0x120, 0x124)},
        )
        records = (
            {"rva": 0x100, "transfer": "return"},
            {"rva": 0x104, "transfer": "tail"},
            {"rva": 0x108, "transfer": "continuation"},
            {"rva": 0x10C, "transfer": "jump_table"},
        )
        source = """.Lg_00000100:
ldr w17, [x29, #16]
eor w17, w17, w16
cbnz w17, .Lbad
ldp x29, x30, [sp], #32
ret
.Lge_00000100:
.Lg_00000104:
ldp x29, x30, [sp], #32
b sr_f_10000200
.Lge_00000104:
.Lg_00000108:
b sr_fc_10000204
.Lge_00000108:
.Lg_0000010c:
b .Lg_00000120
b .Lg_00000124
.Lge_0000010c:
"""
        violations = _Violations()
        _audit_transfer_rules(function, records, source, violations)
        self.assertEqual(violations.total, 0)
        broken = _Violations()
        _audit_transfer_rules(
            function, records, source.replace("b .Lg_00000124", "b .Lg_00000128"), broken,
        )
        self.assertEqual(broken.counts["jump_table_binding"], 1)

    def test_masked_qualified_bytes_bind_full_template_identity(self) -> None:
        record = {"template_hash": "identity"}
        qualified = {
            "qualified_bytes": "11223344",
            "byte_mask": "ffff00ff",
            "template_hash": "identity",
        }
        self.assertTrue(_qualified_bytes_match(bytes.fromhex("1122aa44"), qualified, record))
        self.assertFalse(_qualified_bytes_match(bytes.fromhex("1022aa44"), qualified, record))
        self.assertFalse(_qualified_bytes_match(
            bytes.fromhex("1122aa44"), {**qualified, "template_hash": "other"}, record,
        ))

    def test_prefix_only_product_binding_requires_semantic_audit(self) -> None:
        record = {"template_hash": "identity", "transfer": "dispatch_call"}
        qualified = {
            "qualified_bytes": "1122334402000014",
            "byte_mask": "ffffffff000000fc",
            "binding_prefix_bytes": "11223344",
            "binding_prefix_mask": "ffffffff",
            "template_hash": "identity",
        }
        product = bytes.fromhex("1122334400000094")
        self.assertFalse(_qualified_bytes_match(product, qualified, record))
        self.assertTrue(_qualified_bytes_match(
            product, qualified, record, product_binding_verified=True,
        ))
        self.assertFalse(_qualified_bytes_match(
            bytes.fromhex("1022334400000094"), qualified, record,
            product_binding_verified=True,
        ))

    def test_product_control_binding_is_regenerated_from_packet_facts(self) -> None:
        pc = SimpleNamespace(
            rva=0x100, isa="A32", size=4,
            encoding=bytes.fromhex("13ff2fe1"), it_cond=None,
        )
        function = SimpleNamespace(
            function_id="fixture:function", pcs=[pc], call_branches=set(),
            indirect_call_idioms={0x100}, returns=set(), jump_tables={},
            terminal_indirect={}, tail_edges={}, catch_owner=False,
        )
        record = {
            "rva": 0x100, "guest_pc": 0x10000100, "transfer": "dispatch_call",
        }
        self.assertEqual(
            _expected_product_control_lines(function, record, frozenset()),
            ("mov w16, w3", "bl sr_dispatch_call"),
        )
        source = """.Lg_00000100:
.globl sr_fc_10000100
sr_fc_10000100:
mov w16, w3
bl sr_dispatch_call
.Lge_00000100:
"""
        violations = _Violations()
        verified = _audit_transfer_rules(
            function, (record,), source, violations, require_product_bindings=True,
        )
        self.assertEqual(violations.total, 0)
        self.assertEqual(verified, frozenset({0x100}))
        near_miss = _Violations()
        rejected = _audit_transfer_rules(
            function, (record,), source.replace("bl sr_dispatch_call", "b sr_dispatch_call"),
            near_miss, require_product_bindings=True,
        )
        self.assertEqual(rejected, frozenset())
        self.assertEqual(near_miss.counts["product_transfer_binding"], 1)

    def test_lazy_control_observer_requires_exact_prefix_and_original_transfer(self):
        from armport.sr_fp_liveness import materialize_status
        for rva, raw in ((0x100, '13ff2fe1'), (0x420, '12ff2fe1')):
            pc = SimpleNamespace(rva=rva, isa='A32', size=4,
                encoding=bytes.fromhex(raw), it_cond=None)
            f = SimpleNamespace(function_id='observer', pcs=[pc], call_branches=set(),
                indirect_call_idioms={rva}, returns=set(), jump_tables={},
                terminal_indirect={}, tail_edges={}, catch_owner=False)
            record = dict(rva=rva, guest_pc=0x10000000+rva, transfer='dispatch_call')
            original = _expected_product_control_lines(f, record, frozenset())
            record['fp_status_liveness'] = 'fp-status-observation'
            prefix = materialize_status(f'.Lsr_fp_observe_{rva:08x}')
            self.assertEqual(_expected_product_control_lines(f, record, frozenset()),
                             (*prefix, *original))
            def audit(lines, row=record):
                body = f'.Lg_{rva:08x}:\n'+'\n'.join(lines)+f'\n.Lge_{rva:08x}:\n'
                violations = _Violations()
                verified = _audit_transfer_rules(f, (row,), body, violations,
                    require_product_bindings=True)
                return verified, violations.total
            self.assertEqual(audit((*prefix, *original)), (frozenset({rva}), 0))
            for broken in ((*prefix[:-2], *original),
                           (*prefix, *original[:-1], 'b sr_dispatch_call'),
                           (*[line.replace('#0x009f', '#0x009e') for line in prefix], *original),
                           (*prefix, 'nop', *original)):
                self.assertEqual(audit(broken), (frozenset(), 1))
            self.assertEqual(audit((*prefix, *original), {k:v for k,v in record.items()
                if k != 'fp_status_liveness'}), (frozenset(), 1))

    def test_direct_call_idiom_binds_decoded_target_with_call26(self) -> None:
        pc = SimpleNamespace(
            rva=0x100, isa="A32", size=4,
            encoding=bytes.fromhex("010000ea"), it_cond=None,
        )
        function = SimpleNamespace(
            function_id="fixture:function", pcs=[pc], call_branches={0x100},
            indirect_call_idioms=set(), returns=set(), jump_tables={},
            terminal_indirect={}, tail_edges={}, catch_owner=False,
        )
        record = {"rva": 0x100, "guest_pc": 0x10000100, "transfer": "call"}
        entries = frozenset({"sr_f_1000010c"})
        self.assertEqual(
            _expected_product_control_lines(function, record, entries),
            ("bl sr_f_1000010c",),
        )
        self.assertIsNone(_expected_product_control_lines(
            function, record, frozenset({"sr_f_10000110"}),
        ))

    def test_proved_branch_call_overrides_tail_only_with_exact_binding(self) -> None:
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, arm_const

        for base, rva, target in ((0x10000000, 0x100, 0x180),
                                  (0x14000000, 0x480, 0x300)):
            word = 0xea000000 | (((target - rva - 8) // 4) & 0xffffff)
            raw = word.to_bytes(4, 'little')
            # Independent source execution establishes the link and branch
            # effects of the MOV LR, PC / B idiom, including a backward edge.
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.mem_map(base, 0x1000)
            uc.mem_write(base + rva - 4, bytes.fromhex('0fe0a0e1') + raw)
            uc.emu_start(base + rva - 4, base + target, count=2)
            self.assertEqual(uc.reg_read(arm_const.UC_ARM_REG_LR), base + rva + 4)
            self.assertEqual(uc.reg_read(arm_const.UC_ARM_REG_PC), base + target)
            function = SimpleNamespace(
                function_id='fixture:branch_call',
                pcs=[SimpleNamespace(rva=rva, isa='A32', size=4,
                                     encoding=raw, it_cond=None)],
                call_branches={rva}, returns=set(), jump_tables={},
                tail_edges={rva: 'cold_or_shared_fragment'}, catch_owner=False,
                terminal_indirect={},
            )
            record = dict(rva=rva, guest_pc=base+rva, transfer='call')
            symbol = f'sr_f_{base+target:08x}'
            source = f'.Lg_{rva:08x}:\nbl {symbol}\n.Lge_{rva:08x}:\n'
            for candidate, proof, entries, valid in (
                    (source, {rva}, {symbol}, True),
                    (source.replace('bl ', 'b '), {rva}, {symbol}, False),
                    (source.replace(symbol, 'sr_f_deadbeef'), {rva}, {symbol}, False),
                    (source, set(), {symbol}, False),
                    (source, {rva}, set(), False)):
                with self.subTest(base=base, rva=rva, valid=valid, proof=proof):
                    function.call_branches = proof
                    v = _Violations()
                    checked = _audit_transfer_rules(function, (record,), candidate, v,
                        product_entries=entries, require_product_bindings=True)
                    self.assertEqual(v.total == 0, valid)
                    self.assertEqual(rva in checked, valid)
            # A record with no independent product audit cannot satisfy it.
            function.call_branches = {rva}
            v = _Violations()
            _audit_transfer_rules(function, (record,), source, v)
            self.assertEqual(v.counts['cross_function_binding'], 1)

    def test_call_to_next_function_entry_binds_link_value_and_call(self) -> None:
        # __cxa_pure_virtual: bl to the next PC, which starts another function.
        pc = SimpleNamespace(rva=0x153c, isa="A32", size=4,
                             encoding=bytes.fromhex("ffffffeb"), it_cond=None)
        function = SimpleNamespace(
            function_id="fixture:function", pcs=[pc], call_branches={0x153c},
            indirect_call_idioms=set(), returns=set(), jump_tables={},
            terminal_indirect={}, tail_edges={}, catch_owner=False,
        )
        record = {"rva": 0x153c, "guest_pc": 0x1500153c, "transfer": "call_fallthrough_entry"}
        self.assertEqual(
            _expected_product_control_lines(function, record, frozenset({"sr_f_15001540"})),
            ("movz w10, #0x1540", "movk w10, #0x1500, lsl #16", "bl sr_f_15001540"),
        )
        self.assertIsNone(_expected_product_control_lines(function, record, frozenset()))
        # The next PC inside the function is a fall-through, not an entry call.
        function.pcs = [pc, SimpleNamespace(rva=0x1540, isa="A32", size=4,
                                            encoding=bytes.fromhex("1eff2fe1"), it_cond=None)]
        self.assertIsNone(_expected_product_control_lines(
            function, record, frozenset({"sr_f_15001540"})))

    def test_branch_decoder_handles_forward_and_backward_forms(self) -> None:
        self.assertEqual(_direct_branch_target(0x14000002, 0x10), 0x18)
        self.assertEqual(_direct_branch_target(0x17FFFFFF, 0x10), 0x0C)
        self.assertEqual(_direct_branch_target(0x54000040, 0x10), 0x18)

    def test_only_declared_fallback_may_lack_f_tier_bytes(self) -> None:
        self.assertEqual(
            _missing_f_tier_disposition({"ownership": "fallback_lookup_qualified"}),
            "held_out_fallback",
        )
        self.assertEqual(
            _missing_f_tier_disposition({"ownership": "fallback_lookup_qualifie"}),
            "missing_required",
        )
        self.assertEqual(_missing_f_tier_disposition({}), "missing_required")

    def test_exact_pc_promotion_requires_every_shared_owner(self) -> None:
        def pc(function, rva):
            return {
                "function": function, "rva": rva, "guest_pc": 0x10000000 + rva,
                "isa": "A32", "size": 4,
            }

        map_records = [
            pc("one", 0x100), pc("one", 0x104), pc("two", 0x100), pc("two", 0x108),
        ]
        resolver = SimpleNamespace(owners={0x100: [0, 1], 0x104: [0], 0x108: [1]})

        def ledger() -> _ExactPcLedger:
            value = _ExactPcLedger(resolver, {"one": None, "two": None})
            for record in map_records:
                value.observe(record["function"], record)
            return value

        partial = ledger()
        promoted = list(partial.exact_records("lib.so", map_records, {"one"}))
        self.assertEqual(partial.denominator, 3)
        self.assertEqual(partial.published, 1)
        self.assertEqual([item["rva"] for item in promoted], [0x104])

        full = ledger()
        everything = list(full.exact_records("lib.so", map_records, {"one", "two"}))
        self.assertEqual(sorted(item["rva"] for item in everything), [0x100, 0x104, 0x108])
        shared = next(item for item in everything if item["rva"] == 0x100)
        self.assertEqual(shared["owners"], ["one", "two"])
        self.assertEqual(full.shared_rva_owners, {0x100: {"one", "two"}})

    def test_f_tier_requires_complete_qualified_byte_evidence(self) -> None:
        base = {
            "library": "lib.so",
            "rva": 0x100,
            "instance": {"isa": "A32", "encoding": "00000000", "it_cond": None},
            "template_hash": "0" * 56 + "0000abcd",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stale = root / "stale.jsonl.gz"
            write_gzip_jsonl(stale, (base,))
            with self.assertRaisesRegex(Exception, "qualified byte evidence"):
                _load_f_tier(stale, "lib.so")
            current = root / "current.jsonl.gz"
            write_gzip_jsonl(current, ({
                **base,
                "qualified_bytes": "01020304",
                "byte_mask": "ffffffff",
                "binding_prefix_bytes": "",
                "binding_prefix_mask": "",
            },))
            self.assertEqual(set(_load_f_tier(current, "lib.so")), {0x100})


if __name__ == "__main__":
    unittest.main()
