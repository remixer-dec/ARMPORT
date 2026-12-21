from __future__ import annotations

import multiprocessing
import subprocess
from dataclasses import replace
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError, ToolchainError
from armport.sr_f_tier import (
    FQualificationEvidence,
    _EncodingCache,
    _assemble_encoding_jobs,
    _branch_mask,
    _ExactPcWork,
    _add_nonexecuted_instances,
    _build_form_ledger,
    _exact_pc_worker_count,
    _exact_pc_disposition,
    _initialize_exact_pc_worker,
    _qualified_encoding,
    _merge_pc_metadata,
    _render_exact_pc_batch,
    _render_exact_pc_work,
    _render_exact_pc_worker_batch,
    _require_complete_p3_triage,
    _trap_gate,
    _triage_records,
)
from armport.sr_template_core import TemplateInstance, TemplateResult
from armport.sr_function import product_registry
from armport.sr_memory_alignment import SR_MEMORY_ALIGNMENT_BRK
from armport.sr_templates_ctl import SR_GUEST_UNDEFINED_BRK


def _evidence(
    *, status: str = "qualified", accepted: int = 3, family: str = "add",
    library: str = "libMBExpMobile.so",
) -> FQualificationEvidence:
    form = {
        "schema_version": 1,
        "base_mnemonic": family,
        "isa": "A32",
        "condition_class": "AL",
        "operand_kind_signature": [],
        "pc_sp_roles": [],
        "s_bit": False,
        "writeback": False,
        "width_signedness": {"register_bits": [32], "memory": None, "datatype_shape": []},
        "fp_datatype": None,
    }
    instance = TemplateInstance("A32", bytes.fromhex("000080e0"), None, form, library)
    return FQualificationEvidence(
        family="a5", library=library, form_key=form, instance=instance,
        status=status, reason=None if status == "qualified" else "fixture",
        vector_count=64, accepted_pc_count=accepted, fallback_pc_count=0,
        qualification_template_hash="1" * 64, instance_id=1,
    )


class SrFTierTests(unittest.TestCase):
    def test_fallthrough_branch_prefix_excludes_placeholder_but_keeps_link_value(self):
        from armport.sr_f_tier import _binding_prefix
        from armport.sr_target_exec import assemble_template
        registry = product_registry()
        for base in (0x11001000, 0x14004800):
            for isa, raw in (("A32", "ffffffea"), ("A32", "ffffff0a"),
                             ("T16", "ffe7"), ("T16", "ffd0"), ("T32", "00f000b8")):
                instance = TemplateInstance(isa, bytes.fromhex(raw), None, {"base_mnemonic":"b"})
                with self.subTest(base=base,isa=isa,raw=raw):
                    self.assertEqual(_binding_prefix(instance,base), b"")
                    encoded = _qualified_encoding(instance, base, registry, {})
                    self.assertTrue(encoded[0])
                    self.assertEqual(encoded[2:], (b"", b""))
            link = TemplateInstance("A32", bytes.fromhex("ffffffeb"), None, {"base_mnemonic":"bl"})
            prefix = _binding_prefix(link,base)
            self.assertIsInstance(prefix, TemplateResult)
            self.assertTrue(assemble_template(prefix).code)
            unsupported = TemplateInstance("A32",bytes.fromhex("20ff2fe1"),None,{"base_mnemonic":"bxj"})
            self.assertIsNone(_binding_prefix(unsupported,base))
            integer = TemplateInstance("A32", bytes.fromhex("000080e0"),None,{"base_mnemonic":"add"})
            self.assertIsNone(_binding_prefix(integer,base))

    def test_grouped_encoding_matches_standalone_across_execution_shapes(self) -> None:
        shapes = (
            ("add", "A32", "000080e0"), ("add", "A32", "00008010"),
            ("ldrd", "A32", "d000c2e1"), ("ldr", "A32", "000092e5"),
            ("vldr", "A32", "000a90ed"), ("vstr", "A32", "000a80ed"),
            ("ldrex", "A32", "9f0f92e1"), ("strex", "A32", "910f82e1"),
            ("b", "A32", "0000000a"), ("bl", "A32", "000000eb"),
            ("bx", "A32", "10ff2fe1"), ("ldm", "A32", "0080b2e8"),
            ("fldmiax", "A32", "050b92ec"), ("svc", "A32", "0000803f"),
            ("nop", "T16", "00bf"), ("b", "T16", "00d0"),
        )
        evidence = tuple(replace(_evidence(), instance=TemplateInstance(
            isa, bytes.fromhex(raw), None, dict(_evidence().form_key,
            base_mnemonic=mnemonic, isa=isa), "libMBExpMobile.so",
        )) for mnemonic, isa, raw in shapes)
        work = []
        for i in range(136):
            index = i % len(evidence)
            instance = evidence[index].instance
            work.append(_ExactPcWork("libMBExpMobile.so", i * 4, instance.isa,
                        len(instance.encoding), 0x14001000 + i * 4, index))
        registry = product_registry()
        expected = tuple(_render_exact_pc_work(unit, registry, evidence, {}) for unit in work)
        self.assertEqual(_render_exact_pc_batch(work, registry, evidence, _EncodingCache(1)), expected)

    def test_grouped_encoding_matches_alignment_memory_matrix(self) -> None:
        from tools.sr_function_memory_alignment_canary import instruction_cases
        evidence = tuple(replace(_evidence(), instance=TemplateInstance(
            "A32", word.to_bytes(4, "little"), None,
            {"base_mnemonic": mnemonic}, "libfmodex.so",
        )) for _, mnemonic, word, _ in instruction_cases())
        work = tuple(_ExactPcWork("libfmodex.so", i * 4, "A32", 4,
                     base + i * 4, i) for base in (0x11001000, 0x14001000)
                     for i in range(len(evidence)))
        registry = product_registry()
        expected = tuple(_render_exact_pc_work(unit, registry, evidence, {}) for unit in work)
        actual = _render_exact_pc_batch(work, registry, evidence, _EncodingCache(1))
        self.assertEqual(actual, expected)

    def test_grouped_encoding_namespaces_labels_and_rejects_cross_template_resolution(self) -> None:
        jobs = ((TemplateResult(lines=("b .Lend", ".Lend:", "nop")), (), frozenset()),) * 2
        values = _assemble_encoding_jobs(jobs)
        self.assertEqual(values[0], values[1])
        with self.assertRaises(ToolchainError):
            _assemble_encoding_jobs((
                (TemplateResult(lines=("b .Lforeign",)), (), frozenset()),
                (TemplateResult(lines=(".Lforeign:", "nop")), (), frozenset()),
            ))

    def test_layout_sensitive_jobs_remain_standalone_and_numeric_near_miss_fails(self) -> None:
        import armport.sr_f_tier as module
        from armport.sr_target_exec import assemble_template
        result = TemplateResult(lines=("nop", ".p2align 4", "nop"))
        expected = assemble_template(result)
        with patch.object(module, "assemble_template_group", wraps=module.assemble_template_group) as group:
            actual = _assemble_encoding_jobs(((result, (), frozenset()),))
        self.assertEqual(actual, [expected.code[:expected.template_size]])
        group.assert_not_called()
        # Templates cannot define numeric labels, so no job can satisfy
        # another job's numeric reference.
        with self.assertRaisesRegex(ValueError, "unsupported assembly opcode"):
            TemplateResult(lines=("1:", "nop"))

    def test_grouped_fault_records_reduce_assembler_launches_without_losing_pc_data(self) -> None:
        instance = TemplateInstance("A32", bytes.fromhex("000a90ed"), None,
                                    {"base_mnemonic": "vldr"}, "libfmodex.so")
        evidence = (replace(_evidence(), instance=instance),)
        work = tuple(_ExactPcWork("libfmodex.so", i * 4, "A32", 4, 0x14001000 + i * 4, 0)
                     for i in range(64))
        registry = product_registry()
        with patch("armport.sr_target_exec.subprocess.run", wraps=subprocess.run) as run:
            actual = _render_exact_pc_batch(work, registry, evidence, {})
        self.assertEqual(run.call_count, 1)
        expected = tuple(_render_exact_pc_work(unit, registry, evidence, {}) for unit in work)
        self.assertEqual(actual, expected)

    def test_encoding_cache_is_bounded_and_lru(self) -> None:
        cache = _EncodingCache(limit=2)
        cache["first"] = b"one"
        cache["second"] = b"two"
        self.assertEqual(cache.get("first"), b"one")
        cache["third"] = b"three"
        self.assertEqual(list(cache), ["first", "third"])
        self.assertIsNone(cache.get("second"))
        cache["first"] = b"updated"
        self.assertEqual(list(cache), ["third", "first"])
        with self.assertRaises(ValueError):
            _EncodingCache(limit=0)

    def test_alignment_fault_pc_data_is_never_masked_as_branch(self) -> None:
        for immediate in (SR_MEMORY_ALIGNMENT_BRK, SR_GUEST_UNDEFINED_BRK):
            marker = 0xD4200000 | (immediate << 5)
            words = (marker, 0x14001234, 0x14000002)
            code = b"".join(word.to_bytes(4, "little") for word in words)
            self.assertEqual(_branch_mask(code),
                             bytes.fromhex("ffffffff ffffffff 000000fc"))
            with self.assertRaises(InputError):
                _branch_mask(marker.to_bytes(4, "little"))
        other_trap = (0xD4200000 | (1 << 5)).to_bytes(4, "little")
        self.assertEqual(_branch_mask(other_trap + words[2].to_bytes(4, "little")),
                         bytes.fromhex("ffffffff 000000fc"))

    def test_exact_pc_worker_keeps_new_object_gc_enabled(self) -> None:
        with patch("armport.sr_f_tier.gc.freeze") as freeze, \
             patch("armport.sr_f_tier.gc.enable") as enable:
            _initialize_exact_pc_worker(product_registry(), (_evidence(),))
        freeze.assert_called_once_with()
        enable.assert_called_once_with()

    def test_cache_eviction_preserves_exact_pc_bytes(self) -> None:
        original = _evidence()
        form = dict(original.form_key, base_mnemonic="vldr")
        instance = TemplateInstance("A32", bytes.fromhex("000a90ed"), None, form,
                                    original.library)
        evidence = (replace(original, family="a7", form_key=form, instance=instance),)
        work = tuple(_ExactPcWork("libMBExpMobile.so", index * 4, "A32", 4,
                                 0x11000000 + index * 4, 0) for index in range(5))
        registry = product_registry()
        expected = _render_exact_pc_batch(work, registry, evidence, {})
        cache = _EncodingCache(limit=1)
        actual = _render_exact_pc_batch(work, registry, evidence, cache)
        self.assertEqual(actual, expected)
        self.assertEqual(len(cache), 1)

    def test_svc_identity_masks_the_declared_runtime_call(self) -> None:
        form = dict(_evidence().form_key)
        form["base_mnemonic"] = "svc"
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000803f"), None, form, "libMBExpMobile.so",
        )
        code, mask, prefix, prefix_mask = _qualified_encoding(
            instance, 0x11000000, product_registry(), {},
        )
        self.assertEqual((code, mask), (prefix, prefix_mask))
        call_offsets = [
            offset for offset in range(0, len(code), 4)
            if int.from_bytes(code[offset:offset + 4], "little") & 0xFC00_0000
            == 0x9400_0000
        ]
        self.assertEqual(len(call_offsets), 1)
        offset = call_offsets[0]
        self.assertEqual(mask[offset:offset + 4], bytes.fromhex("000000fc"))

    def test_trap_gate_uses_mbexp_ratio_and_family_limit(self) -> None:
        qualified = _evidence()
        trap = _evidence(status="trap", accepted=44, family="cdp", library="libfmodex.so")
        report = _trap_gate((qualified, trap), mbexp_pc_denominator=840_289)
        self.assertEqual(report["exact_pcs"], 44)
        self.assertEqual(report["mbexp_exact_pcs"], 0)
        with self.assertRaisesRegex(InputError, "SR_A9_TRAP_GATE"):
            _trap_gate(
                (qualified, _evidence(status="trap", accepted=101, family="cdp")),
                mbexp_pc_denominator=840_289,
            )

    def test_merged_ledger_has_one_artifact_identity_and_exact_counts(self) -> None:
        qualified = _evidence(accepted=7)
        waived = _evidence(status="waived", accepted=2, family="svc")
        trap = _evidence(status="trap", accepted=1, family="cdp", library="libfmodex.so")
        campaign = type("Campaign", (), {
            "family": "a5",
            "ledger": {
                "sr_contract_id": "contract",
                "vector_generator_version": 7,
                "execution_semantics_version": 11,
                "form_ledger_id": "source",
            },
            "summary": {
                "gate": "sr-a5-integer-campaign", "instances": 1,
                "exact_pc": {"accepted_numerator": 7},
            },
        })()
        gate = _trap_gate((qualified, waived, trap), mbexp_pc_denominator=840_289)
        ledger = _build_form_ledger(
            (qualified, waived, trap),
            (campaign,),
            gate,
            fallback_only_instances=4,
            fallback_held_out=11,
        )
        self.assertEqual(ledger["summary"]["exact_pc"]["denominator"], 10)
        self.assertEqual(ledger["summary"]["exact_pc"]["f_tier"], 9)
        self.assertEqual(ledger["summary"]["status_counts"], {
            "qualified": 1, "trap": 1, "waived": 1,
        })
        self.assertEqual(ledger["summary"]["fallback_only_instances"], 4)
        self.assertEqual(ledger["summary"]["exact_pc"]["fallback_held_out"], 11)
        self.assertEqual(len(ledger["form_ledger_id"]), 64)

    def test_supported_fallback_only_instance_remains_held_out(self) -> None:
        form = _evidence().form_key
        record = {
            "library": "libfmodex.so",
            "instance_key": {"isa": "A32", "encoding": "000080e0", "it_cond": None},
            "form_key": form,
            "pc_count": 3,
            "ownership_pc_counts": {"fallback_lookup_qualified": 3},
            "exemplar_pcs": [0x1000],
        }
        evidence = {}
        plan = type("Plan", (), {"trap_instances": ()})()
        _add_nonexecuted_instances((record,), evidence, plan)
        self.assertEqual(evidence, {})

    def test_shared_tail_metadata_prefers_owned_claim_and_rejects_it_conflict(self) -> None:
        self.assertEqual(
            _merge_pc_metadata(
                ("fallback_lookup_qualified", None),
                ("owned_packet", None),
            ),
            ("owned_packet", None),
        )
        with self.assertRaisesRegex(InputError, "shared-tail IT metadata differs"):
            _merge_pc_metadata(("owned_packet", "eq"), ("owned_packet", "ne"))

    def test_fallback_pc_is_skipped_before_evidence_lookup(self) -> None:
        missing = ("libfmodex.so", "A32", "000080e0", None)
        self.assertIsNone(
            _exact_pc_disposition({}, missing, "fallback_lookup_qualified")
        )
        with self.assertRaisesRegex(InputError, "exact PC has no instance disposition"):
            _exact_pc_disposition({}, missing, "owned_packet")

    def test_every_mismatch_requires_a_p3_hint(self) -> None:
        _require_complete_p3_triage(({"p3_hint_status": "attached"},))
        with self.assertRaisesRegex(InputError, "1 mismatch instances"):
            _require_complete_p3_triage(({"p3_hint_status": "outside_available_scope"},))

    def test_triage_skips_ir_scan_when_no_mismatch_needs_a_hint(self) -> None:
        waived = _evidence(status="waived")
        campaign = type("Campaign", (), {
            "family": "a5", "mismatch_instances": (),
        })()
        evidence = {waived.key: waived}
        missing = Path(tempfile.gettempdir()) / "sr-a9-missing-p3-fixture.jsonl.gz"
        self.assertEqual(_triage_records((campaign,), evidence, (missing,)), ())

    def test_exact_pc_parallel_batches_match_serial_order_and_bytes(self) -> None:
        evidence = (_evidence(),)
        work = (
            _ExactPcWork("libMBExpMobile.so", 0, "A32", 4, 0x11000000, 0),
            _ExactPcWork("libMBExpMobile.so", 4, "A32", 4, 0x11000004, 0),
        )
        registry = product_registry()
        serial = _render_exact_pc_batch(work, registry, evidence, {})
        context = multiprocessing.get_context("fork")
        with ProcessPoolExecutor(
            max_workers=2,
            mp_context=context,
            initializer=_initialize_exact_pc_worker,
            initargs=(registry, evidence),
        ) as executor:
            first = executor.submit(_render_exact_pc_worker_batch, work[:1])
            second = executor.submit(_render_exact_pc_worker_batch, work[1:])
            parallel = first.result() + second.result()
        self.assertEqual(parallel, serial)

    def test_exact_pc_record_emits_product_template_once(self) -> None:
        evidence = (_evidence(),)
        work = _ExactPcWork(
            "libMBExpMobile.so", 0, "A32", 4, 0x11000000, 0,
        )
        import armport.sr_f_tier as sr_f_tier
        with patch.object(
            sr_f_tier, "_product_emission", wraps=sr_f_tier._product_emission,
        ) as emission:
            _render_exact_pc_work(work, product_registry(), evidence, {})
        self.assertEqual(emission.call_count, 1)

    def test_exact_pc_worker_count_is_bounded(self) -> None:
        self.assertEqual(_exact_pc_worker_count(1), 1)
        with self.assertRaisesRegex(InputError, "SR_A9_WORKERS"):
            _exact_pc_worker_count(0)


if __name__ == "__main__":
    unittest.main()
