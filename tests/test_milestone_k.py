from __future__ import annotations

import json
import os
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from armport.analyze import analyze_functions
from armport.extract import scan_elf
from armport.io import sha256_file
from armport.mproj_bridge import (
    MPROJ_FORMAT_VERSION,
    MPROJ_HEADER_SIZE,
    MprojBindingProfile,
    MprojCache,
    MprojCacheError,
    MprojFragment,
    MprojTranslationEngine,
    _source_instruction_mappings,
    build_mproj_guest_isa_state_evidence,
    parse_mproj_cache,
    run_mproj_pretranslator,
)
from armport.translate import translate_functions
from armport.verify import resolve_assembler, verify_translations

from .helpers import write_arm_ehabi_only_elf, write_arm_elf


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LINUX_PRETRANSLATOR = (
    PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_pretranslator"
)
X86_PRETRANSLATOR = (
    PROJECT_ROOT
    / "mproj/integration-package/android-15/mproj-core/vendor/amanieu/mproj/prebuilts/mproj_pretranslator.x86_64"
)
SAMPLE_LIBRARY = PROJECT_ROOT / "samples/armeabi-v7a/libsurface_util_jni.so"


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def _write_portable_cache(
    path: Path,
    source: Path,
    *,
    native_code: bytes | None = None,
    guest_id: int = 0,
) -> None:
    """Write the observed v15 tables around one self-contained native leaf."""

    source_stat = source.stat()
    source_name = str(source.resolve()).encode("utf-8")
    path_offset = MPROJ_HEADER_SIZE
    bindings_offset = _align(path_offset + len(source_name), 4)
    bindings_count = 64
    fragments_offset = bindings_offset + bindings_count * 4
    # Reserve room for a second fragment so the back-reference fixture can
    # extend the table without moving subsequent observed sections.
    futures_offset = fragments_offset + 32
    binding_profiles_offset = futures_offset
    metadata_offset = binding_profiles_offset + 48
    code_offset = _align(metadata_offset, 4096)
    # One prefix word followed by `mov w0, w0; ret`. The imported function is
    # ARM `yield; bx lr`, so this preserves its observable identity behavior.
    native_code = native_code or bytes.fromhex("0000002ac0035fd6")
    code_image = b"\0" * 4 + native_code
    image = bytearray(code_offset + len(code_image))
    image[:4] = b"MX64"
    struct.pack_into("<I", image, 4, MPROJ_FORMAT_VERSION)
    struct.pack_into("<I", image, 8, 3)
    struct.pack_into("<Q", image, 0x10, source_stat.st_ino)
    struct.pack_into("<Q", image, 0x18, source_stat.st_dev)
    struct.pack_into("<Q", image, 0x30, source_stat.st_mtime_ns // 1_000_000_000)
    struct.pack_into("<Q", image, 0x38, source_stat.st_mtime_ns % 1_000_000_000)
    struct.pack_into("<Q", image, 0x40, source_stat.st_size)
    struct.pack_into("<II", image, 0x48, path_offset, len(source_name))
    struct.pack_into("<Q", image, 0x58, _align(source_stat.st_size, 4096))
    struct.pack_into("<II", image, 0x60, bindings_offset, bindings_count)
    struct.pack_into("<II", image, 0x68, fragments_offset, 1)
    struct.pack_into("<II", image, 0x70, futures_offset, 0)
    struct.pack_into("<II", image, 0x78, binding_profiles_offset, 1)
    struct.pack_into("<II", image, 0x80, metadata_offset, 0)
    struct.pack_into("<II", image, 0x88, code_offset, len(code_image))
    struct.pack_into("<I", image, 0x90, len(code_image))
    struct.pack_into("<I", image, 0x94, 4096)
    image[0xC4:0xD8] = bytes.fromhex(
        "759753161ed4a42487490518bedf33fa071e9011"
    )
    image[path_offset:path_offset + len(source_name)] = source_name
    for ordinal in range(bindings_count):
        struct.pack_into("<I", image, bindings_offset + ordinal * 4, 0xFFFF_FFFF)
    # Header 0x60 is the fragment hash table, not a register-binding table.
    struct.pack_into("<I", image, bindings_offset, 0)
    descriptor = (1 << 24) | 1
    struct.pack_into(
        "<IIII", image, fragments_offset, guest_id, 0, descriptor, 0xFFFF_FFFF
    )
    # Binding profile zero is retained as opaque 48-byte observed state.
    image[binding_profiles_offset:binding_profiles_offset + 48] = b"\0" * 48
    image[code_offset:] = code_image
    path.write_bytes(image)


def _write_metadata_backref_cache(path: Path, source: Path) -> None:
    _write_portable_cache(path, source)
    image = bytearray(path.read_bytes())
    fragment_hash_offset = struct.unpack_from("<I", image, 0x60)[0]
    fragments_offset = struct.unpack_from("<I", image, 0x68)[0]
    futures_offset = struct.unpack_from("<I", image, 0x70)[0]
    binding_profiles_offset = struct.unpack_from("<I", image, 0x78)[0]
    metadata_offset = struct.unpack_from("<I", image, 0x80)[0]
    struct.pack_into("<I", image, fragment_hash_offset + 4, 1)
    struct.pack_into("<II", image, 0x68, fragments_offset, 2)
    struct.pack_into("<II", image, 0x70, futures_offset, 0)
    struct.pack_into("<II", image, 0x78, binding_profiles_offset, 1)
    struct.pack_into("<II", image, 0x80, metadata_offset, 2)
    struct.pack_into("<I", image, fragments_offset + 12, 0)
    struct.pack_into(
        "<IIII", image, fragments_offset + 16, 4, 0, (1 << 24) | 2, 0xFFFF_FFFF
    )
    image[metadata_offset:metadata_offset + 2] = b"\x00\x00"
    path.write_bytes(image)


class MilestoneKTests(unittest.TestCase):
    def test_hash_bound_guest_pc_state_admits_only_an_existing_ehabi_boundary(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "ehabi-only.o"
            cache_path = root / "ehabi-only.mproj"
            write_arm_ehabi_only_elf(source)
            _write_portable_cache(cache_path, source)

            without_cache, without_cache_rejected = scan_elf(source)
            evidence = build_mproj_guest_isa_state_evidence(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
            )
            with_cache, with_cache_rejected = scan_elf(
                source,
                isa_state_evidence=evidence,
            )

        self.assertEqual(without_cache, [])
        self.assertTrue(
            any("ISA state is unknown" in item["reason"] for item in without_cache_rejected)
        )
        self.assertEqual(with_cache_rejected, [])
        self.assertEqual(len(with_cache), 1)
        extraction = with_cache[0]["extraction_evidence"]
        self.assertEqual(extraction["identity"]["seed_sources"], ["arm_exidx"])
        self.assertEqual(
            extraction["entry_mode_proof"]["selected_mode"], "arm"
        )
        entry = extraction["entry_mode_proof"]["entries"][0]
        self.assertIn("hash_bound_mproj_guest_pc", entry["sources"])
        self.assertEqual(
            entry["state_proofs"][0]["cache_sha256"],
            evidence["cache"]["sha256"],
        )
        self.assertFalse(evidence["policy"]["seeds_function_boundaries"])

    def test_guest_pc_state_disagreement_quarantines_a_known_arm_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "known-arm.o"
            cache_path = root / "thumb-disagreement.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source, guest_id=1)
            evidence = build_mproj_guest_isa_state_evidence(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
            )

            functions, rejected = scan_elf(
                source,
                isa_state_evidence=evidence,
            )

        self.assertEqual(functions, [])
        self.assertTrue(
            any("mproj_guest_pc_isa_state" in item["reason"] for item in rejected)
        )

    def test_guest_pc_fragment_does_not_seed_a_new_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "one-symbol.o"
            cache_path = root / "interior-fragment.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source, guest_id=4)
            evidence = build_mproj_guest_isa_state_evidence(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
            )

            functions, rejected = scan_elf(
                source,
                isa_state_evidence=evidence,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        self.assertEqual(
            functions[0]["extraction_evidence"]["ownership"]["entry_count"], 1
        )

    def test_alternate_binding_marker_does_not_replace_binding_zero_span(self) -> None:
        packet = {
            "function_id": "fixture.so:binding_paths",
            "instructions": [
                {"offset": 0, "size": 4, "mnemonic": "mov"},
                {"offset": 4, "size": 4, "mnemonic": "add"},
                {"offset": 8, "size": 4, "mnemonic": "bx"},
            ],
        }
        fragments = (
            MprojFragment(0x1000, 0, 1, 0, 0, code=b"\0" * 4),
            MprojFragment(0x1004, 1, 1, 1, 0, code=b"\0" * 4),
        )
        cache = MprojCache(
            path=Path("fixture.mproj"),
            sha256="0" * 64,
            size=0,
            signature_version=3,
            source_inode=0,
            source_device=0,
            source_mtime_seconds=0,
            source_mtime_nanoseconds=0,
            source_size=0,
            source_mapping_base=0,
            source_mapping_size=0,
            recorded_source_path="fixture.so",
            fragment_hash_slots=(0, 1),
            fragments=fragments,
            futures=(),
            binding_profiles=(
                MprojBindingProfile(b"\0" * 48),
                MprojBindingProfile(b"\1" * 48),
            ),
            metadata_size=0,
            code_offset=0,
            code_size=8,
            code_image_size=8,
            code=b"\0" * 8,
            code_image=b"\0" * 8,
            source_signature_kind="filesystem_identity",
            source_signature_offset=0,
            source_signature_size=0,
            source_crc32=None,
            source_build_id="",
            producer_build_id="",
        )

        mappings = _source_instruction_mappings(
            cache=cache,
            packet=packet,
            function_start=0x1000,
            fragments=list(enumerate(fragments)),
            futures=[],
        )

        self.assertEqual([item["status"] for item in mappings], ["mapped"] * 3)
        self.assertEqual(mappings[1]["mapped_bindings_indices"], [0, 1])
        self.assertEqual(mappings[2]["bindings_index"], 0)

    def test_real_linux_pretranslator_cache_is_parsed_as_reference_evidence(self) -> None:
        if platform.machine() != "aarch64" or not LINUX_PRETRANSLATOR.is_file():
            self.skipTest("bundled native Linux pretranslator is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache_path = root / "surface.mproj"
            execution = run_mproj_pretranslator(
                binary=LINUX_PRETRANSLATOR,
                source_path=SAMPLE_LIBRARY,
                output_path=cache_path,
            )
            cache = parse_mproj_cache(cache_path)
            packets, rejected = scan_elf(SAMPLE_LIBRARY)
            engine = MprojTranslationEngine(
                cache=cache,
                source_path=SAMPLE_LIBRARY,
                packets=packets,
                producer_execution=execution,
            )

            self.assertTrue(packets)
            self.assertTrue(
                all(item["status"] == "unsupported_decode" for item in rejected)
            )
            self.assertEqual(cache.size, cache_path.stat().st_size)
            self.assertEqual(len(cache.fragments), 11)
            self.assertEqual(len(cache.futures), 1)
            self.assertEqual(len(cache.binding_profiles), 1)
            self.assertEqual(len(cache.binding_profiles[0].raw), 48)
            self.assertEqual(
                sorted(
                    item
                    for item in cache.fragment_hash_slots
                    if item != 0xFFFF_FFFF
                ),
                list(range(11)),
            )
            self.assertEqual(
                engine.report["status"], "native_fragments_available"
            )
            self.assertGreater(
                engine.report["native_admission_audit"][
                    "standalone_admission_ready_functions"
                ],
                0,
            )
            self.assertGreater(
                engine.report["source_mapping"][
                    "cache_mapped_source_instruction_percent"
                ],
                70.0,
            )
            boundary_audit = engine.report["cache"][
                "paired_source_boundary_audit"
            ]
            self.assertFalse(boundary_audit["semantic_equivalence_inferred"])
            self.assertEqual(
                boundary_audit["fragments"][
                    "inside_extracted_function_not_on_boundary"
                ],
                0,
            )
            self.assertEqual(
                engine.report["cache"]["disassembly"]["fragments_inspected"], 11
            )
            safety = engine.report["cache"]["disassembly"]
            self.assertTrue(safety["exact_exit_audit"]["complete"])
            self.assertTrue(safety["fixed_address_audit"]["complete"])
            self.assertTrue(
                engine.report["native_admission_audit"][
                    "unresolved_multi_fragment_stack_and_call_cases_remain_fail_closed"
                ]
            )
            self.assertGreater(
                engine.report["cache"]["disassembly"]["runtime_feature_counts"].get(
                    "private_register_convention", 0
                ),
                0,
            )
            self.assertEqual(
                execution["binary_sha256"], sha256_file(LINUX_PRETRANSLATOR)
            )
            self.assertIn("v2.1.0", execution["reported_version"])
            self.assertFalse(execution["command_policy"]["cross_arch_emulation"])
            function_statuses = {
                item["status"] for item in engine.functions.values()
            }
            self.assertIn("native", function_statuses)
            self.assertLessEqual(
                function_statuses, {"native", "reference_only"}
            )
            if X86_PRETRANSLATOR.is_file():
                with self.assertRaisesRegex(MprojCacheError, "MPROJ_BINARY_MACHINE"):
                    run_mproj_pretranslator(
                        binary=X86_PRETRANSLATOR,
                        source_path=SAMPLE_LIBRARY,
                        output_path=root / "wrong-machine.mproj",
                    )

    def test_corrupt_cache_set_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(
                source, text=bytes.fromhex("01f020e31eff2fe1")
            )
            valid = root / "valid.mproj"
            _write_portable_cache(valid, source)
            original = valid.read_bytes()

            def changed(offset: int, value: bytes) -> bytes:
                result = bytearray(original)
                result[offset:offset + len(value)] = value
                return bytes(result)

            corruptions = {
                "magic": changed(0, b"NOPE"),
                "version": changed(4, struct.pack("<I", 14)),
                "count": changed(0x6C, struct.pack("<I", 0xFFFF_FFFF)),
                "table_bounds": changed(0x68, struct.pack("<I", len(original) - 4)),
                "code_size": changed(0x8C, struct.pack("<I", len(original))),
                "code_alignment": changed(
                    0x8C,
                    struct.pack(
                        "<I", struct.unpack_from("<I", original, 0x8C)[0] - 1
                    ),
                ),
                "fragment_offset": changed(
                    struct.unpack_from("<I", original, 0x68)[0] + 8,
                    struct.pack("<I", 0x01FF_FFFF),
                ),
                "fragment_hash": changed(
                    struct.unpack_from("<I", original, 0x60)[0],
                    struct.pack("<I", 7),
                ),
                "binding_index": changed(
                    struct.unpack_from("<I", original, 0x68)[0] + 4,
                    struct.pack("<I", 1),
                ),
            }
            for name, content in corruptions.items():
                with self.subTest(name=name):
                    candidate = root / f"{name}.mproj"
                    candidate.write_bytes(content)
                    with self.assertRaises(MprojCacheError):
                        parse_mproj_cache(candidate)

    def test_metadata_back_reference_resolves_to_owning_fragment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "metadata.mproj"
            _write_metadata_backref_cache(cache_path, source)

            cache = parse_mproj_cache(cache_path)

            self.assertEqual(len(cache.fragments), 2)
            self.assertEqual(cache.fragments[0].metadata_owner_index, 0)
            self.assertEqual(cache.fragments[1].metadata_owner_index, 0)
            self.assertEqual(cache.fragments[1].metadata, b"\x00\x00")

            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            analyzed, _, _ = analyze_functions(packets)
            engine = MprojTranslationEngine(
                cache=cache,
                source_path=source,
                packets=analyzed,
            )
            evidence = next(iter(engine.functions.values()))
            audit = evidence["native_admission_audit"]
            self.assertTrue(audit["exact_exit_classification_complete"])
            self.assertTrue(audit["fixed_address_classification_complete"])
            self.assertTrue(audit["multi_fragment"])
            self.assertEqual(
                audit["exit_classification_counts"][
                    "same_function_fragment_entry"
                ],
                1,
            )
            self.assertEqual(evidence["status"], "native")
            self.assertEqual(
                evidence["reason_code"], "MPROJ_NATIVE_LINEAR_FRAGMENT_FUNCTION"
            )
            self.assertEqual(
                evidence["fragment_composition"]["kind"],
                "linear_exact_fragment_chain",
            )

    def test_v15_shared_fragment_code_start_is_bounded_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "shared-code.mproj"
            _write_metadata_backref_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            fragments_offset = struct.unpack_from("<I", image, 0x68)[0]
            first_descriptor = struct.unpack_from(
                "<I", image, fragments_offset + 8
            )[0]
            struct.pack_into(
                "<I", image, fragments_offset + 16 + 8, first_descriptor
            )
            cache_path.write_bytes(image)

            cache = parse_mproj_cache(cache_path)

            self.assertEqual(cache.fragments[0].code, cache.fragments[1].code)
            self.assertEqual(
                len(cache.fragments[0].code),
                cache.code_size - cache.fragments[0].code_offset_instructions * 4,
            )

    def test_v15_future_may_not_share_a_code_start(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "future-collision.mproj"
            _write_metadata_backref_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            fragment_hash_offset = struct.unpack_from("<I", image, 0x60)[0]
            fragments_offset = struct.unpack_from("<I", image, 0x68)[0]
            descriptor = struct.unpack_from("<I", image, fragments_offset + 8)[0]
            futures_offset = fragments_offset + 16
            struct.pack_into("<I", image, fragment_hash_offset + 4, 0xFFFF_FFFF)
            struct.pack_into("<II", image, 0x68, fragments_offset, 1)
            struct.pack_into("<II", image, 0x70, futures_offset, 1)
            struct.pack_into("<III", image, futures_offset, 8, 0, descriptor)
            cache_path.write_bytes(image)

            with self.assertRaisesRegex(MprojCacheError, "involves a Future"):
                parse_mproj_cache(cache_path)

    def test_v15_accepts_32_byte_build_id_and_superseded_fragment_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "superseded.mproj"
            _write_metadata_backref_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            fragment_hash_offset = struct.unpack_from("<I", image, 0x60)[0]
            fragments_offset = struct.unpack_from("<I", image, 0x68)[0]
            # Both records name the same lookup key; only the current record is
            # indexed.  This shape occurs in the expanded real sample corpus.
            struct.pack_into("<II", image, fragments_offset + 16, 0, 0)
            struct.pack_into("<I", image, fragment_hash_offset, 1)
            struct.pack_into("<I", image, fragment_hash_offset + 4, 0xFFFF_FFFF)
            struct.pack_into("<I", image, 0x98, 1)
            struct.pack_into("<I", image, 0xA0, 32)
            image[0xA4:0xC4] = bytes(range(32))
            cache_path.write_bytes(image)

            cache = parse_mproj_cache(cache_path)

            self.assertEqual(cache.source_build_id, bytes(range(32)).hex())
            self.assertEqual(cache.source_signature_kind, "gnu_build_id")
            self.assertEqual(len(cache.fragments), 2)

    def test_v15_bounded_crc_source_signature_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "crc.mproj"
            _write_portable_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            source_bytes = source.read_bytes()
            offset = 16
            size = min(64, len(source_bytes) - offset)
            struct.pack_into("<III", image, 0x98, 2, offset, size)
            struct.pack_into(
                "<I", image, 0xA4, zlib.crc32(source_bytes[offset:offset + size])
            )
            cache_path.write_bytes(image)

            cache = parse_mproj_cache(cache_path)
            packets, _ = scan_elf(source)
            MprojTranslationEngine(cache=cache, source_path=source, packets=packets)
            self.assertEqual(cache.source_signature_kind, "bounded_crc32")

            changed = bytearray(source_bytes)
            changed[offset] ^= 0xFF
            source.write_bytes(changed)
            with self.assertRaisesRegex(MprojCacheError, "MPROJ_SOURCE_CRC"):
                MprojTranslationEngine(cache=cache, source_path=source, packets=packets)

    def test_unindexed_distinct_fragment_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "unindexed.mproj"
            _write_metadata_backref_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            fragment_hash_offset = struct.unpack_from("<I", image, 0x60)[0]
            struct.pack_into("<I", image, fragment_hash_offset + 4, 0xFFFF_FFFF)
            cache_path.write_bytes(image)

            with self.assertRaisesRegex(
                MprojCacheError, "fragment key has no indexed representative"
            ):
                parse_mproj_cache(cache_path)

    def test_fixed_cache_addresses_calls_and_stack_stay_fail_closed(self) -> None:
        fixtures = {
            "fixed": (
                bytes.fromhex("20000010c0035fd6"),
                "MPROJ_CACHE_ADDRESS_RELOCATION_REQUIRED",
                "local_instruction",
            ),
            "call": (
                bytes.fromhex("01000094c0035fd6"),
                "MPROJ_CALL_REQUIRES_NATIVE_PLAN",
                None,
            ),
            "stack": (
                bytes.fromhex("ff4300d1ff430091c0035fd6"),
                "MPROJ_STACK_MODEL_REQUIRES_NATIVE_PLAN",
                None,
            ),
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            analyzed, _, _ = analyze_functions(packets)
            for name, (native_code, reason, fixed_kind) in fixtures.items():
                with self.subTest(name=name):
                    cache_path = root / f"{name}.mproj"
                    _write_portable_cache(
                        cache_path, source, native_code=native_code
                    )
                    engine = MprojTranslationEngine(
                        cache=parse_mproj_cache(cache_path),
                        source_path=source,
                        packets=analyzed,
                    )
                    evidence = next(iter(engine.functions.values()))
                    self.assertEqual(evidence["status"], "reference_only")
                    self.assertEqual(evidence["reason_code"], reason)
                    audit = evidence["native_admission_audit"]
                    self.assertTrue(audit["exact_exit_classification_complete"])
                    self.assertTrue(audit["fixed_address_classification_complete"])
                    self.assertTrue(
                        audit[
                            "unresolved_multi_fragment_stack_and_call_cases_remain_fail_closed"
                        ]
                    )
                    if fixed_kind is not None:
                        self.assertEqual(
                            audit["fixed_address_classification_counts"][fixed_kind],
                            1,
                        )

    def test_native_admission_requires_paired_semantic_match(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            cache_path = root / "wrong-result.mproj"
            _write_portable_cache(cache_path, source)
            image = bytearray(cache_path.read_bytes())
            code_offset = struct.unpack_from("<I", image, 0x88)[0]
            # `mov w0, #1; ret` is portable by shape but not equivalent to the
            # paired source's `yield; bx lr` no-op leaf.
            image[code_offset + 4:code_offset + 12] = bytes.fromhex(
                "20008052c0035fd6"
            )
            cache_path.write_bytes(image)
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            analyzed, _, _ = analyze_functions(packets)

            engine = MprojTranslationEngine(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
                packets=analyzed,
            )

            evidence = next(iter(engine.functions.values()))
            self.assertEqual(evidence["status"], "reference_only")
            self.assertEqual(
                evidence["reason_code"], "MPROJ_PAIRED_SEMANTICS_MISMATCH"
            )

    def test_mproj_route_improves_fixture_and_native_output_needs_no_cache(self) -> None:
        if platform.machine() != "aarch64" or shutil.which("cc") is None:
            self.skipTest("native AArch64 compiler is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.o"
            write_arm_elf(source, text=bytes.fromhex("01f020e31eff2fe1"))
            raw_packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            raw_packets[0]["exported"] = True
            packets, context, candidates = analyze_functions(raw_packets)
            cache_path = root / "input-cache" / "leaf.mproj"
            cache_path.parent.mkdir()
            _write_portable_cache(cache_path, source)
            engine = MprojTranslationEngine(
                cache=parse_mproj_cache(cache_path),
                source_path=source,
                packets=packets,
            )
            self.assertEqual(
                engine.report["source_mapping"][
                    "cache_mapped_source_instruction_percent"
                ],
                100.0,
            )
            self.assertEqual(
                next(iter(engine.functions.values()))["paired_source_semantics"],
                "canonical_match",
            )
            context["mproj_evidence"] = engine.evidence()

            manifests, failures = translate_functions(
                packets,
                provider=None,
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules", "mproj"],
                artifact_dir=root,
                engines={"mproj": engine},
            )
            self.assertEqual(failures, [])
            self.assertEqual(manifests[0]["engine"]["name"], "mproj")
            self.assertEqual(
                [
                    item["engine"]
                    for item in manifests[0]["engine_attempts"]
                    if item["status"] == "translated"
                ],
                ["mproj"],
            )
            coverage = [
                json.loads(line)
                for line in (root / "translation-coverage.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual({item["engine"] for item in coverage}, {"mproj"})

            verified, verification_failures = verify_translations(
                packets,
                manifests,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=root / "objects",
                manifest_dir=root / "manifests",
                module_context=context,
                layout_candidates=candidates,
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(verification_failures, [])
            self.assertEqual(verified[0]["status"], "verified")

            runtime = root / "runtime-without-mproj"
            runtime.mkdir()
            library = runtime / "libleaf.so"
            built = subprocess.run(
                [
                    "cc",
                    "-shared",
                    "-fPIC",
                    str(verified[0]["output_file"]),
                    "-o",
                    str(library),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(built.returncode, 0, built.stderr)
            harness = runtime / "main.c"
            harness.write_text(
                "extern int add_one(int);\n"
                "int main(void) { return add_one(41) == 41 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = runtime / "check"
            linked = subprocess.run(
                [
                    "cc",
                    str(harness),
                    "-L",
                    str(runtime),
                    "-lleaf",
                    "-Wl,-rpath,$ORIGIN",
                    "-o",
                    str(executable),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(linked.returncode, 0, linked.stderr)
            self.assertEqual(list(runtime.glob("*.mproj")), [])
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
