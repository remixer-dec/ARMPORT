from __future__ import annotations

import struct
import subprocess
import tempfile
import unittest
import gzip
import json
from pathlib import Path

from armport.errors import InputError
from armport.sr_device_oracle import (
    SR_ORACLE_FLAG_FULL_OBSERVATIONS,
    SR_ORACLE_INPUT_MAGIC,
    SR_ORACLE_OK,
    SR_ORACLE_OUTPUT_MAGIC,
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_VECTOR_ISA_A32,
    SR_VECTOR_ISA_T16,
    SrOracleInstance,
    SrOracleLanding,
    SrOraclePage,
    _TRAMPOLINE_BYTES,
    encode_oracle_batch,
    load_oracle_census_instances,
    parse_oracle_output,
)


class SrDeviceOracleTests(unittest.TestCase):
    def test_batch_encoding_is_deterministic_and_fixed_width(self) -> None:
        instance = SrOracleInstance(
            instance_id=7,
            guest_pc=0x1000_1000,
            isa=SR_VECTOR_ISA_A32,
            encoding=bytes.fromhex("0000a0e1"),
            vector_seed=11,
            vector_count=64,
        )
        page = SrOraclePage(
            guest_address=0x1000_0000,
            contents=bytes(4096),
            permissions=SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_EXECUTE,
        )
        encoded = encode_oracle_batch((instance,), (page,), full_observations=True)
        self.assertEqual(encoded, encode_oracle_batch((instance,), (page,), full_observations=True))
        header = struct.unpack_from("<16I", encoded)
        self.assertEqual(header[0], SR_ORACLE_INPUT_MAGIC)
        self.assertEqual(header[2], 64)
        self.assertEqual(header[4], SR_ORACLE_FLAG_FULL_OBSERVATIONS)
        self.assertEqual(header[5:8], (1, 1, 0))
        self.assertEqual(header[3], len(encoded))
        self.assertEqual(header[14:16], (len(_TRAMPOLINE_BYTES), len(_TRAMPOLINE_BYTES)))
        self.assertEqual(
            encoded[header[13] : header[11]],
            _TRAMPOLINE_BYTES + _TRAMPOLINE_BYTES,
        )

    def test_memory_vector_profile_is_bound_in_instance_record(self) -> None:
        instance = SrOracleInstance(
            7, 0x1000_1000, SR_VECTOR_ISA_A32, bytes.fromhex("000091e5"),
            11, 64, memory_profile_kind=1, memory_base_register=1,
            memory_index_register=2, memory_index_value=4,
        )
        page = SrOraclePage(0x1000_0000, bytes(4096), 5)
        encoded = encode_oracle_batch((instance,), (page,))
        fields = struct.unpack_from("<4I4s4BQII", encoded, 64)
        self.assertEqual(fields[7:9], (1, 1))
        self.assertEqual(fields[11], 2 | (1 << 8) | (4 << 16))

        aligned = SrOracleInstance(
            10, 0x1000_100C, SR_VECTOR_ISA_A32, bytes.fromhex("000091e5"),
            11, 64, memory_profile_kind=1, memory_base_register=1,
            memory_minimum_alignment=16,
        )
        aligned_encoded = encode_oracle_batch((aligned,), (page,))
        aligned_fields = struct.unpack_from("<4I4s4BQII", aligned_encoded, 64)
        self.assertEqual(aligned_fields[11], 0xFF | (16 << 8))
        with self.assertRaisesRegex(InputError, "memory alignment"):
            SrOracleInstance(
                11, 0x1000_1010, SR_VECTOR_ISA_A32, bytes.fromhex("000091e5"),
                11, 64, memory_profile_kind=1, memory_base_register=1,
                memory_minimum_alignment=32,
            )

        exclusive = SrOracleInstance(
            8, 0x1000_1004, SR_VECTOR_ISA_A32, bytes.fromhex("901f82e1"),
            11, 64, memory_profile_kind=1, memory_base_register=2,
            memory_minimum_alignment=4, seed_exclusive_monitor=True,
        )
        exclusive_encoded = encode_oracle_batch((exclusive,), (page,))
        exclusive_fields = struct.unpack_from("<4I4s4BQII", exclusive_encoded, 64)
        self.assertEqual(exclusive_fields[7], 0x81)
        with self.assertRaisesRegex(InputError, "requires STREX"):
            SrOracleInstance(
                9, 0x1000_1008, SR_VECTOR_ISA_A32, bytes.fromhex("000091e5"),
                11, 64, memory_profile_kind=1, memory_base_register=1,
                seed_exclusive_monitor=True,
            )


    def test_shipped_trampoline_is_the_local_assembler_output(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="sr-oracle-trampoline-") as temporary:
            object_path = Path(temporary) / "trampoline.o"
            binary_path = Path(temporary) / "trampoline.bin"
            subprocess.run(
                [
                    "arm-linux-gnueabihf-as", "-march=armv7-a", "-mfpu=neon",
                    "-o", str(object_path),
                    str(root / "native/sr_oracle/instance_oracle_trampoline.S"),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "arm-linux-gnueabihf-objcopy", "-O", "binary", "--only-section=.text",
                    str(object_path), str(binary_path),
                ],
                check=True,
                capture_output=True,
            )
            self.assertEqual(binary_path.read_bytes(), _TRAMPOLINE_BYTES)
            disassembly = subprocess.run(
                ["arm-linux-gnueabihf-objdump", "-d", str(object_path)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertRegex(disassembly, r"msr\s+CPSR_fs,\s*r1")

    def test_thumb_it_requires_complete_context(self) -> None:
        with self.assertRaisesRegex(InputError, "IT context"):
            SrOracleInstance(
                1, 0x1000_1000, SR_VECTOR_ISA_T16, b"\0\xbf", 0, 1,
                it_condition=0, it_mask=0,
            )

    def test_pages_are_ordered_nonoverlapping_and_in_reserved_ranges(self) -> None:
        instance = SrOracleInstance(1, 0x1000_0000, SR_VECTOR_ISA_A32, b"\0\0\xa0\xe1", 0, 1)
        high = SrOraclePage(0x1000_1000, bytes(4096), 5)
        low = SrOraclePage(0x1000_0000, bytes(4096), 5)
        with self.assertRaisesRegex(InputError, "address order"):
            encode_oracle_batch((instance,), (high, low))
        with self.assertRaisesRegex(InputError, "outside"):
            SrOraclePage(0x0200_0000, bytes(4096), 1)

    def test_control_landing_contract_rejects_noncontrol_outcome(self) -> None:
        with self.assertRaisesRegex(InputError, "control kind"):
            SrOracleLanding(0x1000_2000, SR_VECTOR_ISA_A32, 2)

    def test_fallback_census_instances_stay_separate_from_accepted_gate(self) -> None:
        records = [
            {
                "instance_key": {"isa": "A32", "encoding": "0000a0e1", "it_cond": None},
                "library": "libfmodex.so",
                "exemplar_pcs": [4],
                "ownership_pc_counts": {"fallback_lookup_qualified": 3},
                "pc_count": 3,
            },
            {
                "instance_key": {"isa": "A32", "encoding": "010080e2", "it_cond": None},
                "library": "libfmodex.so",
                "exemplar_pcs": [8],
                "ownership_pc_counts": {"fallback_lookup_qualified": 2, "owned_packet": 5},
                "pc_count": 7,
            },
        ]
        with tempfile.TemporaryDirectory(prefix="sr-oracle-census-") as temporary:
            path = Path(temporary) / "instances.jsonl.gz"
            with gzip.open(path, "wt", encoding="utf-8", newline="\n") as output:
                for record in records:
                    output.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            all_instances = load_oracle_census_instances(path)
            accepted = load_oracle_census_instances(path, accepted_only=True)
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0].qualification_class, "accepted_and_fallback")
        self.assertEqual((accepted[0].accepted_pc_count, accepted[0].fallback_pc_count), (5, 2))
        self.assertEqual(all_instances[0].qualification_class, "fallback_held_out")

    def test_failure_output_cannot_publish_evidence(self) -> None:
        failed = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64, 2,
            0, 0, 0, 0, 64, 64, 64, 10, 7, 0,
        )
        parsed = parse_oracle_output(failed)
        self.assertEqual(parsed.status, 2)
        self.assertEqual(parsed.failure_instance_id, 7)
        evidence = struct.pack("<6I32s", 7, SR_ORACLE_OK, 0, 0, 0, 0, bytes(32))
        bad = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64 + len(evidence), 2,
            1, 0, 0, 0, 64, 64 + len(evidence), 64 + len(evidence), 10, 7, 0,
        ) + evidence
        with self.assertRaisesRegex(InputError, "reusable evidence"):
            parse_oracle_output(bad)

    def test_nondeterminism_failure_preserves_vector_coordinate(self) -> None:
        detail = ((1 << 0 | 1 << 3) << 20) | 9
        failed = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64, 6,
            0, 0, 0, 0, 64, 64, 64, 10, 77, detail,
        )
        parsed = parse_oracle_output(failed)
        self.assertEqual(parsed.failure_instance_id, 77)
        self.assertEqual(parsed.failure_vector_index, 8)
        self.assertEqual(parsed.failure_difference_categories, ("core", "vectors"))

    def test_nondeterminism_failure_rejects_unknown_difference_category(self) -> None:
        detail = (1 << 31) | 9
        failed = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64, 6,
            0, 0, 0, 0, 64, 64, 64, 10, 77, detail,
        )
        with self.assertRaisesRegex(InputError, "nondeterminism diagnostic"):
            parse_oracle_output(failed)

    def test_legacy_nondeterminism_coordinate_remains_compatible(self) -> None:
        failed = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64, 6,
            0, 0, 0, 0, 64, 64, 64, 10, 77, 82,
        )
        parsed = parse_oracle_output(failed)
        self.assertEqual(parsed.failure_vector_index, 81)
        self.assertEqual(parsed.failure_difference_categories, ())

    def test_digest_only_success_parses_without_exposing_digest_in_diagnostics(self) -> None:
        digest = bytes(range(32))
        result = struct.pack("<6I32s", 9, SR_ORACLE_OK, 0, 1, 0, 0, digest)
        output = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, 64 + len(result), SR_ORACLE_OK,
            1, 0, 0, 2, 64, 64 + len(result), 64 + len(result), 100, 0, 0,
        ) + result
        parsed = parse_oracle_output(output)
        self.assertEqual(parsed.vector_runs, 2)
        self.assertEqual(parsed.instances[0].observation_count, 1)
        self.assertEqual(parsed.instances[0].observation_digest, digest)

    def test_full_observation_binds_owner_and_memory_delta(self) -> None:
        fixed = struct.pack(
            "<20I256s10I",
            *range(16), 1, 0x60000000, 0, 0, bytes(256),
            1, 4, 0, 0, 0xFFFFFFFF, 0x10001004, 0, 1, 0, 0,
        )
        observation = struct.pack("<II", 12, 0) + fixed
        change = struct.pack("<IB3x", 0x28000010, 0xA5)
        result = struct.pack("<6I32s", 12, 0, 0, 1, 0, 1, bytes(32))
        total = 64 + len(result) + len(observation) + len(change)
        output = struct.pack(
            "<12IQII",
            SR_ORACLE_OUTPUT_MAGIC, 1, 64, total, 0, 1, 1, 1, 2,
            64, 64 + len(result), 64 + len(result) + len(observation), 100, 0, 0,
        ) + result + observation + change
        parsed = parse_oracle_output(output)
        self.assertEqual(parsed.observations[0].instance_id, 12)
        self.assertEqual(parsed.observations[0].observation.memory_delta, ((0x28000010, 0xA5),))


if __name__ == "__main__":
    unittest.main()
