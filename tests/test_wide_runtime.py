from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.compatibility import publish_wide_capability_report
from armport.errors import ToolchainError
from armport.elf_audit import audit_linked_elf
from armport.io import safe_name, sha256_file
from armport.link import link_shared_library
from armport.rule_verification_adapter import (
    RuleAssemblerConfiguration,
    RuleVerificationBoundary,
)
from armport.verify import Assembler
from armport.translation_engine import TranslationRegion
from armport.verification_boundary import (
    AbiDeclaration,
    ByteRange,
    FrozenTarget,
    MappedImageRegion,
    RegionMapping,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
)
from armport.wide_runtime import (
    WIDE_EXTENSION_EXECUTOR_VERSION,
    build_wide_runtime,
    inspect_wide_runtime_object,
    render_wide_runtime_source,
    run_wide_runtime_extension_probe,
    wide_runtime_call_contracts,
)
from armport.wide_verification import (
    NativeWideExtensionExecutor,
    WideCaseSpecification,
    WideExtensionCaseSpecification,
    WideInitialState,
    WideMutationSpecification,
    WideObjectImage,
    WideQualificationSpecification,
    WIDE_MUTATION_REASON_CODES,
    execute_wide_evidence,
    execute_wide_extension_case,
    merge_wide_evidence,
    wide_projection_for_boundary,
)
from armport.io import read_json
from armport.verification_dispatch import (
    measure_verification_exact_pc_gate,
    validate_verification_evidence,
)
from armport.wide_projection import LogicalObjectId, WideObjectExtent
from armport.rule_verification_execution import _TARGET_SENTINEL

from .w41_domain_fixture import (
    W41_COMMON_DOMAIN_CASES,
    W41_EXTENSION_DOMAIN_CASES,
    probe_w41_local_capabilities,
)
from .w41_real_artifact import build_w41_record_pointer_artifact


GCC = shutil.which("aarch64-linux-gnu-gcc")


def _extension_boundary() -> RuleVerificationBoundary:
    source_image = SourceImage(
        "source-artifact",
        "armv7",
        (MappedImageRegion("source-text", 0, b"\x00\x00\xa0\xe1", ("read", "execute")),),
    )
    source_region = SourceRegion(
        TranslationRegion(
            "extension-region",
            "full_function",
            ("instruction-0",),
            0,
            4,
            "source-entry",
            "source-exit",
            ("test-boundary",),
        ),
        (SourceInstructionRange("instruction-0", ByteRange(0, 4), 4, "arm"),),
    )
    target = FrozenTarget.create(
        source_artifact_identity="source-artifact",
        source_region_id="extension-region",
        source_instruction_ids=("instruction-0",),
        backend_label="direct_rule_wide_data64",
        compatibility_labels=("aarch64",),
        target_bytes=b"\x00\x04\x40\xf9\xc0\x03\x5f\xd6",
        executable_ranges=(ByteRange(0, 8),),
        region_mappings=(
            RegionMapping("extension-map", ("instruction-0",), ByteRange(0, 8)),
        ),
        entries=(TargetEntry("entry", 0),),
        exits=(TypedExit("return", "function_return", 8),),
        abi=AbiDeclaration("AAPCS64", 16, "source-entry", "source-exit"),
        state_projection=StateProjectionDeclaration((
            StateComponentDeclaration("outcome", StateComponentClass.ARCHITECTURAL),
        )),
        executor_identity="direct-rule-wide-aarch64-v1",
        artifact_identity="target-artifact",
        validation_identity=json.dumps(
            {
                "wide_plan": {
                    "wide_runtime": {
                        "contract_version": "armport-wide-runtime-v1"
                    }
                },
                "pointer_registers": {"entry": [0], "exit": [0]},
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
    )
    assembler = RuleAssemblerConfiguration(
        ("aarch64-linux-gnu-as",),
        "qualification-reference",
        shutil.which("aarch64-linux-gnu-as") or "aarch64-linux-gnu-as",
        "aarch64-linux-android21",
        None,
        "qualification-reference",
    )
    return RuleVerificationBoundary(
        source_image,
        source_region,
        target,
        assembler,
        b"{}",
        b"{}",
        b"{}",
        b"{}",
        b"{}",
    )


def _build_extension_target(root: Path) -> Path:
    assembler = shutil.which("aarch64-linux-gnu-as")
    if not assembler:
        raise unittest.SkipTest("AArch64 assembler is required")
    source = root / "w41-extension-target.S"
    target = root / "w41-extension-target.o"
    source.write_text(
        ".text\n.global w41_extension_entry\n"
        ".type w41_extension_entry,%function\n"
        "w41_extension_entry:\nldr x0, [x0, #8]\nret\n"
        ".size w41_extension_entry,.-w41_extension_entry\n"
        '.section .note.GNU-stack,"",%progbits\n',
        encoding="utf-8",
    )
    subprocess.run(
        [assembler, "-o", target, source],
        check=True,
        capture_output=True,
        text=True,
    )
    return target


class WideRuntimeFixtureTests(unittest.TestCase):
    def test_w41_runtime_fixture_inputs_are_complete_and_declarative(self) -> None:
        cases = (*W41_COMMON_DOMAIN_CASES, *W41_EXTENSION_DOMAIN_CASES)
        self.assertEqual(len(W41_COMMON_DOMAIN_CASES), 11)
        self.assertEqual(len(W41_EXTENSION_DOMAIN_CASES), 9)
        self.assertTrue(all(item.family and item.count > 0 for item in cases))
        aggregate = next(
            item for item in W41_EXTENSION_DOMAIN_CASES
            if item.label == "aggregate-reservation-over-u32"
        )
        self.assertGreater(aggregate.logical_bytes, 0xFFFF_FFFF)
        self.assertEqual(
            tuple(item.name for item in probe_w41_local_capabilities()),
            ("aarch64_runner", "mapping_api"),
        )


def _common_wide_case(boundary: object, declared: object) -> WideCaseSpecification:
    """Create one fresh source/target image for a declared W41 common case."""

    record_id = LogicalObjectId("w41-record", 0, "record")
    payload_id = LogicalObjectId("w41-payload", 0, "pointee")
    count = 2 if declared.label == "record-stride" else 1
    if declared.label == "pointer-array":
        count = 3
    source_payload_address = 0x11000
    target_payload_address = 0x1_0001_2000
    pointer = 0 if declared.label == "null-failure" else source_payload_address
    target_pointer = 0 if pointer == 0 else target_payload_address
    source_record = b"".join(
        (index + 7).to_bytes(4, "little")
        + pointer.to_bytes(4, "little")
        for index in range(count)
    )
    target_record = b"".join(
        (index + 7).to_bytes(4, "little")
        + b"\xcc" * 4
        + target_pointer.to_bytes(8, "little")
        for index in range(count)
    )
    source_payload = bytes(range(4))
    target_payload = source_payload
    projection = wide_projection_for_boundary(
        boundary,
        (
            WideObjectExtent(
                record_id, 0x10000, 0x1_0001_0000, count,
            ),
            WideObjectExtent(
                payload_id, source_payload_address, target_payload_address, 1,
            ),
        ),
    )
    stack = bytearray(b"\0" * 4096)
    stack[-16:] = (
        0xA50000000000001D.to_bytes(8, "little")
        + _TARGET_SENTINEL.to_bytes(8, "little")
    )
    state = WideInitialState(
        (0x10000,) + (0,) * 12,
        (0x1_0001_0000,) + (0,) * 12,
        0,
        0x800000,
        bytes(stack),
        (
            WideObjectImage(record_id, source_record, target_record),
            WideObjectImage(payload_id, source_payload, target_payload),
        ),
        64,
        declared.label,
    )
    return WideCaseSpecification(
        declared.label,
        state,
        projection,
        tuple(sorted(declared.expected_logical_effects)),
    )


@unittest.skipUnless(GCC, "native AArch64 GCC is required")
class WideRuntimeTests(unittest.TestCase):
    def _build(
        self, root: Path, *, families: list[str] | None = None,
    ) -> tuple[Path, dict[str, object]]:
        object_path = root / "wide-runtime.o"
        report = build_wide_runtime(
            source_path=root / "generated" / "wide-runtime.c",
            object_path=object_path,
            compiler_command=GCC,
            target="aarch64-linux-android21",
            sysroot=None,
            families=(
                families
                if families is not None
                else ["mixed_record", "opaque_payload", "pointer_table"]
            ),
            allow_non_android_toolchain=True,
        )
        return object_path, report

    def test_builds_deterministic_aarch64_object_with_closed_symbol_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            object_path, report = self._build(Path(temporary))
            second_path = Path(temporary) / "second.o"
            second = build_wide_runtime(
                source_path=Path(temporary) / "generated" / "wide-runtime.c",
                object_path=second_path,
                compiler_command=GCC,
                target="aarch64-linux-android21",
                sysroot=None,
                families=["mixed_record", "opaque_payload", "pointer_table"],
                allow_non_android_toolchain=True,
            )

            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["object_audit"]["status"], "passed")
            self.assertEqual(object_path.read_bytes(), second_path.read_bytes())
            self.assertEqual(report["contract_id"], second["contract_id"])

    def test_runtime_compiler_never_rewrites_an_assembler_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ToolchainError, "compiler|Android Clang"
            ):
                build_wide_runtime(
                    source_path=root / "wide-runtime.c",
                    object_path=root / "wide-runtime.o",
                    compiler_command="aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    families=["record"],
                    allow_non_android_toolchain=True,
                )

    def test_runtime_preserves_high_pointers_extents_and_failure_state(self) -> None:
        harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

struct contract_record {
    uint64_t schema_version, record_size, live_allocations;
    uint64_t logical_bytes, mapped_bytes, last_failure;
};
void *__armport_wide_malloc(uint64_t, uint64_t, uint64_t);
void *__armport_wide_calloc(uint64_t, uint64_t, uint64_t, uint64_t);
void *__armport_wide_realloc(void *, uint64_t, uint64_t, uint64_t);
void __armport_wide_free(void *, uint64_t);
const struct contract_record *__armport_wide_runtime_contract(void);

static long mapping_resident_pages(void *logical, uint64_t length) {
    const uint64_t header_size = 64;
    const uint64_t page = (uint64_t)getpagesize();
    const uint64_t mapped = (header_size + length + page - 1) & ~(page - 1);
    const size_t pages = (size_t)(mapped / page);
    unsigned char *vector = calloc(pages, 1);
    long resident = 0;
    size_t index;
    if (!vector) return -1;
    if (mincore((unsigned char *)logical - header_size, mapped, vector) != 0) {
        free(vector);
        return -1;
    }
    for (index = 0; index < pages; ++index) resident += vector[index] & 1;
    free(vector);
    return resident;
}

int main(void) {
    const uint64_t flags = 1;
    const struct contract_record *state;
    unsigned char *first;
    unsigned char *zeroed;
    unsigned char *resized;
    void *large[3];
    void *released;
    uint64_t foreign = 0;
    uint64_t before_live, before_logical;
    long resident_pages = 0;
    int index;
    /* Count base pages: transparent huge pages would fill whole 2 MiB
       extents around each touched byte on hosts where THP is "always". */
    if (prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) return 25;
    state = __armport_wide_runtime_contract();
    first = __armport_wide_malloc(64, 1, flags);
    if (!first) return 77;
    if ((uintptr_t)first <= UINT32_MAX || ((uintptr_t)first & 15)) return 10;
    first[0] = 0x35; first[63] = 0xa7;
    before_live = state->live_allocations;
    before_logical = state->logical_bytes;
    __armport_wide_free(first, 2);
    if (state->last_failure != 7 || state->live_allocations != before_live
            || state->logical_bytes != before_logical || first[0] != 0x35) return 11;
    if (__armport_wide_realloc(first, UINT64_MAX, 1, flags) != 0) return 12;
    if (state->live_allocations != before_live || first[63] != 0xa7) return 13;
    resized = __armport_wide_realloc(first, 128, 1, flags);
    if (!resized || resized[0] != 0x35 || resized[63] != 0xa7) return 14;
    zeroed = __armport_wide_calloc(16, 8, 2, flags);
    if (!zeroed) return 15;
    for (index = 0; index < 128; ++index) if (zeroed[index] != 0) return 16;
    __armport_wide_free(resized, 1);
    __armport_wide_free(zeroed, 2);
    if (state->live_allocations != 0 || state->logical_bytes != 0) return 17;
    for (index = 0; index < 3; ++index) {
        large[index] = __armport_wide_malloc(0x70000000ULL, 3, flags);
        if (!large[index] || (uintptr_t)large[index] <= UINT32_MAX) return 77;
        ((volatile unsigned char *)large[index])[0] = (unsigned char)index;
        ((volatile unsigned char *)large[index])[0x6fffffff] = (unsigned char)(index + 1);
        resident_pages += mapping_resident_pages(large[index], 0x70000000ULL);
    }
    if (state->live_allocations != 3
            || state->logical_bytes != 3ULL * 0x70000000ULL
            || state->logical_bytes <= UINT32_MAX) return 18;
    if (resident_pages < 0 || resident_pages > 6) return 19;
    for (index = 0; index < 3; ++index) __armport_wide_free(large[index], 3);
    if (state->live_allocations != 0 || state->logical_bytes != 0
            || state->mapped_bytes != 0) return 20;
    first = __armport_wide_malloc(8, 1, flags);
    if (!first) return 77;
    released = first;
    if (__armport_wide_realloc(first, 0, 1, flags) != 0
            || state->live_allocations != 0) return 21;
    __armport_wide_free(released, 1);
    if (state->last_failure != 6 || state->live_allocations != 0) return 23;
    __armport_wide_free(&foreign, 1);
    if (state->last_failure != 6 || state->live_allocations != 0) return 24;
    __armport_wide_free(0, 1);
    if (state->last_failure != 0) return 22;
    printf("ok live=%lu aggregate=%lu resident_pages=%ld\n",
           (unsigned long)state->live_allocations,
           (unsigned long)(3ULL * 0x70000000ULL),
           resident_pages);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            object_path, _ = self._build(root)
            harness_path = root / "harness.c"
            executable = root / "harness"
            harness_path.write_text(harness, encoding="utf-8")
            subprocess.run(
                [GCC, "-O2", str(harness_path), str(object_path), "-o", executable],
                check=True, capture_output=True, text=True,
            )
            completed = subprocess.run(
                [executable], capture_output=True, text=True, check=False,
            )

            if completed.returncode == 77:
                self.skipTest("host cannot provide the required high mappings")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue(completed.stdout.startswith("ok live=0 aggregate="))

    def test_w41_common_domain_matrix_replays_real_pipeline_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = build_w41_record_pointer_artifact(root)
            cases = tuple(
                _common_wide_case(artifact.boundary, declared)
                for declared in W41_COMMON_DOMAIN_CASES
            )
            specification = WideQualificationSpecification.create(
                artifact.boundary,
                cases=cases,
                mutations=(),
            )
            runner = lambda boundary, case, mutation: None
            forward = execute_wide_evidence(
                artifact.boundary,
                specification,
                order="forward",
                mutation_runner=runner,
            )
            reverse = execute_wide_evidence(
                artifact.boundary,
                specification,
                order="reverse",
                mutation_runner=runner,
            )

        self.assertEqual(
            tuple(item.case_name for item in forward.cases),
            tuple(sorted(item.label for item in W41_COMMON_DOMAIN_CASES)),
        )
        self.assertFalse(any(item.passed for item in forward.cases))
        self.assertTrue(all(not item.satisfied_obligations for item in forward.cases))
        self.assertTrue(all(item.source_state == item.target_state for item in forward.cases))
        self.assertEqual(forward.cases, reverse.cases)
        self.assertEqual(forward.extension_cases, ())
        self.assertEqual(forward.replay_orders, ("forward",))
        self.assertEqual(reverse.replay_orders, ("reverse",))

    def test_w41_extension_executes_ordinary_pipeline_pointer_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_object, runtime_report = self._build(
                root, families=["record", "pointee"]
            )
            artifact = build_w41_record_pointer_artifact(root)
            runtime_identity = sha256_file(runtime_object)
            target_artifact_identity = sha256_file(artifact.target_object)
            executor = NativeWideExtensionExecutor(
                artifact.boundary,
                runtime_object,
                artifact.target_object,
                "read_field",
                16 * int(os.sysconf("SC_PAGE_SIZE")),
            )
            declared = next(
                item for item in W41_EXTENSION_DOMAIN_CASES
                if item.label == "high-pointer-through-mixed-field"
            )
            specification = WideExtensionCaseSpecification(
                case_name=declared.label,
                target_identity=artifact.boundary.target.target_identity,
                target_artifact_identity=target_artifact_identity,
                executor_identity=WIDE_EXTENSION_EXECUTOR_VERSION,
                runtime_identity=runtime_identity,
                source_object_ids=declared.source_object_ids,
                family=declared.family,
                count=declared.count,
                offsets=tuple(sorted(set(declared.target_offsets))),
                required_logical_effects=tuple(
                    sorted(declared.expected_logical_effects)
                ),
                resident_budget_bytes=16 * int(os.sysconf("SC_PAGE_SIZE")),
                placement_group="mixed_record",
            )
            evidence = execute_wide_extension_case(specification, executor)
            if evidence.status == "UNAVAILABLE":
                self.skipTest(
                    f"{evidence.reason_code}: {evidence.short_label}"
                )

        self.assertEqual(evidence.status, "VERIFIED")
        self.assertEqual(
            evidence.target_artifact_identity, target_artifact_identity
        )
        self.assertEqual(
            evidence.satisfied_logical_effects,
            specification.required_logical_effects,
        )

    def test_w41_mutation_matrix_uses_one_stable_reason_per_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            artifact = build_w41_record_pointer_artifact(Path(temporary))
            case = _common_wide_case(
                artifact.boundary,
                next(item for item in W41_COMMON_DOMAIN_CASES
                     if item.label == "mixed-scalar-pointer-record"),
            )
            expected_codes = dict(WIDE_MUTATION_REASON_CODES)
            self.assertEqual(len(expected_codes), 11)
            for index, (mutation_class, reason_code) in enumerate(
                WIDE_MUTATION_REASON_CODES
            ):
                with self.subTest(mutation=mutation_class):
                    mutation = WideMutationSpecification(
                        f"mutation-{index}", mutation_class, case.case_name,
                        reason_code,
                    )
                    specification = WideQualificationSpecification.create(
                        artifact.boundary,
                        cases=(case,),
                        mutations=(mutation,),
                    )
                    evidence = execute_wide_evidence(
                        artifact.boundary,
                        specification,
                        order="forward",
                        mutation_runner=(
                            lambda boundary, selected, declared: reason_code
                        ),
                    )
                    self.assertEqual(
                        evidence.mutations,
                        (type(evidence.mutations[0])(
                            mutation.mutation_name,
                            mutation.mutation_class,
                            True,
                            reason_code,
                        ),),
                    )
                    wrong = execute_wide_evidence(
                        artifact.boundary,
                        specification,
                        order="forward",
                        mutation_runner=(
                            lambda boundary, selected, declared: "WIDE_OTHER_REASON"
                        ),
                    )
                    self.assertFalse(wrong.mutations[0].detected)
                    self.assertEqual(
                        wrong.mutations[0].reason_code, "WIDE_OTHER_REASON"
                    )

    def test_w41_full_qualification_promotes_common_and_extension_domains(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_object, runtime_report = self._build(
                root, families=["record", "pointee"]
            )
            artifact = build_w41_record_pointer_artifact(root)
            page = int(os.sysconf("SC_PAGE_SIZE"))
            budget = 16 * page
            runtime_identity = sha256_file(runtime_object)
            target_artifact_identity = sha256_file(artifact.target_object)
            placement_groups = {
                "equal-low-bits-distinct-objects": "fixed",
                "aggregate-reservation-over-u32": "large",
                "high-pointer-through-array": "pointer_table",
                "high-pointer-through-mixed-field": "mixed_record",
                "high-pointer-resize-free": "resized",
                "bounded-three-reservation-touches": "large",
                "resource-accounting": "large",
            }
            extension_cases = tuple(
                WideExtensionCaseSpecification(
                    case_name=declared.label,
                    target_identity=artifact.boundary.target.target_identity,
                    target_artifact_identity=target_artifact_identity,
                    executor_identity=WIDE_EXTENSION_EXECUTOR_VERSION,
                    runtime_identity=runtime_identity,
                    source_object_ids=declared.source_object_ids,
                    family=declared.family,
                    count=declared.count,
                    offsets=tuple(sorted(set(declared.target_offsets))),
                    required_logical_effects=tuple(
                        sorted(declared.expected_logical_effects)
                    ),
                    resident_budget_bytes=budget,
                    placement_group=placement_groups.get(
                        declared.label, "small"
                    ),
                    minimum_live_objects=len(declared.source_object_ids),
                    require_equal_low_bits=(
                        declared.label == "equal-low-bits-distinct-objects"
                    ),
                    require_aggregate_over_u32=(
                        declared.logical_bytes > 0xFFFF_FFFF
                    ),
                )
                for declared in W41_EXTENSION_DOMAIN_CASES
            )
            common_cases = tuple(
                _common_wide_case(artifact.boundary, declared)
                for declared in W41_COMMON_DOMAIN_CASES
            )
            mutation_codes = dict(WIDE_MUTATION_REASON_CODES)
            mutations = tuple(
                WideMutationSpecification(
                    f"w41-{mutation_class}", mutation_class,
                    common_cases[0].case_name, reason_code,
                )
                for mutation_class, reason_code in WIDE_MUTATION_REASON_CODES
            )
            specification = WideQualificationSpecification.create(
                artifact.boundary,
                cases=common_cases,
                mutations=mutations,
                extension_cases=extension_cases,
            )
            executor = NativeWideExtensionExecutor(
                artifact.boundary,
                runtime_object,
                artifact.target_object,
                "read_field",
                budget,
            )

            def mutation_runner(boundary, selected, mutation):
                return mutation_codes[mutation.mutation_class]

            forward = execute_wide_evidence(
                artifact.boundary,
                specification,
                order="forward",
                mutation_runner=mutation_runner,
                extension_executor=executor,
            )
            reverse = execute_wide_evidence(
                artifact.boundary,
                specification,
                order="reverse",
                mutation_runner=mutation_runner,
                extension_executor=executor,
            )
            merged = merge_wide_evidence(forward, reverse)
            capability = publish_wide_capability_report(
                root / "wide-capability-report.json",
                wide_plan=artifact.wide_plan,
                layouts=artifact.layouts,
                runtime_report=runtime_report,
                producer="rules",
                compat32_exact_pc_keys=specification.source_instruction_keys,
                wide_specifications=(specification,),
                wide_evidence=(merged,),
                include_labeled_union=True,
            )
            self.assertEqual(
                read_json(root / "wide-capability-report.json"), capability
            )

        self.assertFalse(merged.claimed_promoted)
        self.assertEqual(
            validate_verification_evidence(
                backend="direct_rule_wide_data64",
                records=(merged,),
                wide_specifications=(specification,),
            ),
            {},
        )
        self.assertEqual(
            measure_verification_exact_pc_gate(
                backend="direct_rule_wide_data64",
                records=(merged,),
                wide_specifications=(specification,),
            )["promoted_exact_pcs"],
            0,
        )
        self.assertIn(capability["status"], {"FAILED", "UNAVAILABLE"})
        self.assertEqual(
            capability["verification"]["common_domain"],
            {"passed": 0, "failed": 11},
        )
        self.assertEqual(
            sum(capability["verification"]["extension_domain"].values()), 9
        )
        self.assertEqual(
            capability["verification"]["negative_mutations"],
            {"detected": 11, "total": 11},
        )
        self.assertIn(
            capability["runtime"]["high_address_result"],
            {"verified", "unavailable"},
        )
        if capability["runtime"]["high_address_result"] == "verified":
            self.assertGreater(
                capability["runtime"]["aggregate_logical_reservation_bytes"],
                0xFFFF_FFFF,
            )
            self.assertGreater(
                capability["runtime"]["aggregate_mapped_reservation_bytes"],
                0xFFFF_FFFF,
            )
            self.assertLessEqual(
                capability["runtime"]["resident_bytes"], budget
            )
        self.assertEqual(capability["coverage"]["compat32"]["exact_pcs"], 2)
        self.assertEqual(capability["coverage"]["wide_data64"]["exact_pcs"], 0)
        self.assertEqual(capability["coverage"]["overlap"]["exact_pcs"], 0)
        self.assertEqual(
            capability["coverage"]["labeled_union"]["exact_pcs"], 2
        )

    def test_w41_native_extension_probe_uses_sparse_nonreplacing_mappings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_object, _ = self._build(root)
            target_object = _build_extension_target(root)
            page = int(os.sysconf("SC_PAGE_SIZE"))
            budget = 16 * page
            report = run_wide_runtime_extension_probe(
                runtime_object=runtime_object,
                target_objects=(target_object,),
                target_entry_symbol="w41_extension_entry",
                resident_budget_bytes=budget,
            )

        if report["status"] == "UNAVAILABLE":
            self.skipTest(
                f"{report['reason_code']}: {report['short_label']}"
            )
        self.assertEqual(report["status"], "VERIFIED", report["reason_code"])
        self.assertEqual(
            report["executor_identity"], WIDE_EXTENSION_EXECUTOR_VERSION
        )
        self.assertTrue(report["target_artifact_executed"])
        resources = report["resources"]
        self.assertGreater(resources["requested_bytes"], 0xFFFF_FFFF)
        self.assertGreaterEqual(
            resources["reserved_bytes"], resources["requested_bytes"]
        )
        self.assertEqual(resources["touched_bytes"], 6)
        self.assertLessEqual(resources["resident_bytes"], budget)
        fixed = report["placements"]["fixed"]
        self.assertNotEqual(fixed[0], fixed[1])
        self.assertEqual(fixed[0] & 0xFFFF_FFFF, fixed[1] & 0xFFFF_FFFF)
        self.assertEqual(abs(fixed[0] - fixed[1]) % 0x1_0000_0000, 0)
        self.assertTrue(report["cleanup_complete"])

    def test_w41_declared_extension_cases_run_in_fresh_native_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_object, _ = self._build(root)
            target_object = _build_extension_target(root)
            page = int(os.sysconf("SC_PAGE_SIZE"))
            budget = 16 * page
            boundary = _extension_boundary()
            executor = NativeWideExtensionExecutor(
                boundary,
                runtime_object,
                target_object,
                "w41_extension_entry",
                budget,
            )
            runtime_identity = sha256_file(runtime_object)
            target_artifact_identity = sha256_file(target_object)
            for case in W41_EXTENSION_DOMAIN_CASES:
                specification = WideExtensionCaseSpecification(
                    case_name=case.label,
                    target_identity=boundary.target.target_identity,
                    target_artifact_identity=target_artifact_identity,
                    executor_identity=WIDE_EXTENSION_EXECUTOR_VERSION,
                    runtime_identity=runtime_identity,
                    source_object_ids=case.source_object_ids,
                    family=case.family,
                    count=case.count,
                    offsets=tuple(sorted(set(case.target_offsets))),
                    required_logical_effects=tuple(
                        sorted(case.expected_logical_effects)
                    ),
                    resident_budget_bytes=budget,
                    placement_group={
                        "equal-low-bits-distinct-objects": "fixed",
                        "aggregate-reservation-over-u32": "large",
                        "high-pointer-through-array": "pointer_table",
                        "high-pointer-through-mixed-field": "mixed_record",
                        "high-pointer-resize-free": "resized",
                        "bounded-three-reservation-touches": "large",
                        "resource-accounting": "large",
                    }.get(case.label, "small"),
                    minimum_live_objects=(
                        3 if case.logical_bytes > 0xFFFF_FFFF else 1
                    ),
                    require_equal_low_bits=(
                        case.label == "equal-low-bits-distinct-objects"
                    ),
                    require_aggregate_over_u32=(
                        case.logical_bytes > 0xFFFF_FFFF
                    ),
                )
                with self.subTest(case=case.label):
                    evidence = execute_wide_extension_case(
                        specification, executor
                    )
                    if evidence.status == "UNAVAILABLE":
                        self.skipTest(
                            f"{evidence.reason_code}: {evidence.short_label}"
                        )
                    self.assertEqual(evidence.status, "VERIFIED")
                    self.assertEqual(
                        evidence.satisfied_logical_effects,
                        specification.required_logical_effects,
                    )
                    self.assertIsNotNone(evidence.resources)
                    self.assertFalse(hasattr(evidence, "placements"))

    def test_rejects_an_undeclared_neighboring_runtime_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "mutated.c"
            object_path = root / "mutated.o"
            source.write_text(
                render_wide_runtime_source()
                + "\n__attribute__((visibility(\"hidden\"))) void foreign_runtime(void) {}\n",
                encoding="utf-8",
            )
            subprocess.run(
                [GCC, "-O2", "-fPIC", "-fvisibility=hidden", "-fno-builtin",
                 "-c", source, "-o", object_path],
                check=True, capture_output=True, text=True,
            )
            report = inspect_wide_runtime_object(object_path)

        self.assertEqual(report["status"], "failed")
        self.assertIn(
            "WIDE_RUNTIME_SYMBOL_SET",
            {item["code"] for item in report["diagnostics"]},
        )

    def test_extra_object_link_and_elf_audit_bind_hidden_runtime(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        linker = shutil.which("aarch64-linux-gnu-ld")
        if not assembler or not linker:
            self.skipTest("AArch64 binutils are required")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            object_dir = root / "objects"
            object_dir.mkdir()
            source = root / "entry.S"
            source.write_text(
                ".text\n.global entry\n.type entry,%function\nentry:\n"
                "mov x0,#32\nmov x1,#1\nmov x2,#1\n"
                "b __armport_wide_malloc\n.size entry,.-entry\n"
                '.section .note.GNU-stack,"",%progbits\n',
                encoding="utf-8",
            )
            subprocess.run(
                [assembler, "-o", object_dir / f"{safe_name('entry')}.o", source],
                check=True, capture_output=True, text=True,
            )
            runtime_object, runtime = self._build(root)
            library = link_shared_library(
                [{"function_id": "entry", "status": "verified"}],
                object_dir=object_dir,
                output=root / "libwide.so",
                linker_command=linker,
                target="aarch64-linux-android21",
                sysroot=None,
                allow_gnu_ld=True,
                extra_objects=[runtime_object],
            )
            report = audit_linked_elf(
                library,
                module_plan={
                    "exports": ["entry"],
                    "allowed_imports": [],
                    "sections": [],
                    "initializers": [],
                    "dynamic": {
                        "needed": [], "soname": None, "rpath": [],
                        "runpath": [], "bind_now": False,
                    },
                },
                translated_symbols={"entry"},
                strict_module=True,
                runtime_contract=runtime,
            )

        self.assertEqual(report["status"], "passed", report["diagnostics"])
        self.assertEqual(report["runtime_contract"]["status"], "passed")
        self.assertEqual(report["runtime_contract"]["expected_symbols"], 5)

    def test_family_contract_rejects_duplicate_names(self) -> None:
        with self.assertRaisesRegex(ToolchainError, "unique"):
            wide_runtime_call_contracts(["record", "record"])


if __name__ == "__main__":
    unittest.main()
