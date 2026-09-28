from __future__ import annotations

import ctypes
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_target_exec import SR_STATE_BYTES, _NativeState
from armport.sr_vectors import (
    NativeVectorGenerator,
    SrMemoryVectorProfile,
    SrVectorInstance,
    build_native_vector_generator,
)


class _Instance(ctypes.Structure):
    _fields_ = [
        ("isa", ctypes.c_uint32),
        ("encoding_size", ctypes.c_uint32),
        ("encoding", ctypes.c_uint8 * 4),
        ("it_condition", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8 * 3),
    ]


class SrVectorGeneratorTests(unittest.TestCase):
    def test_memory_profile_constrains_base_index_and_schedules_faults(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(
                build_native_vector_generator(Path(temporary) / "vectors.so")
            )
            instance = SrVectorInstance(1, bytes.fromhex("000091e5"))
            states = generator.generate(
                instance, 7, 0, 16,
                memory_profile=SrMemoryVectorProfile(1, 2, 1),
            )
            aliased = generator.generate(
                instance, 7, 0, 1,
                memory_profile=SrMemoryVectorProfile(1, 1, 0, True),
            )[0]
            aligned = generator.generate(
                instance, 7, 0, 16,
                memory_profile=SrMemoryVectorProfile(1, minimum_alignment=4),
            )
            aligned_sixteen = generator.generate(
                instance, 7, 0, 16,
                memory_profile=SrMemoryVectorProfile(1, minimum_alignment=16),
            )
        self.assertTrue(all(state.core[2] == 1 for state in states))
        self.assertEqual(states[7].core[1], 0x01000000)
        self.assertEqual(states[15].core[1], 0x01000000)
        self.assertTrue(all(
            state.core[1] == 0x01000000 or 0x28002000 <= state.core[1] <= 0x28002FFC
            for state in states
        ))
        self.assertEqual(aliased.core[1], 0)
        self.assertTrue(all(
            state.core[1] == 0x01000000 or state.core[1] % 4 == 0
            for state in aligned
        ))
        self.assertTrue(all(
            state.core[1] == 0x01000000 or state.core[1] % 16 == 0
            for state in aligned_sixteen
        ))

    def test_generator_is_counter_deterministic_and_instance_bound(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            library_path = Path(temporary) / "libsr_vectors.so"
            subprocess.run(
                [
                    "gcc", "-shared", "-fPIC", "-O2", "-std=c11",
                    "-Wall", "-Wextra", "-Werror", "-march=armv8-a",
                    str(root / "native/sr_vectors/sr_vectors.c"),
                    "-o", str(library_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            library = ctypes.CDLL(str(library_path))
            generate = library.sr_generate_vector_v1
            generate.argtypes = [
                ctypes.POINTER(_Instance), ctypes.c_uint64, ctypes.c_uint64,
                ctypes.POINTER(_NativeState),
            ]
            generate.restype = ctypes.c_int
            instance = _Instance(1, 4, (ctypes.c_uint8 * 4)(1, 0, 0x80, 0xE2), 0xFF)
            first = _NativeState()
            repeated = _NativeState()
            changed = _NativeState()
            self.assertEqual(generate(ctypes.byref(instance), 7, 19, ctypes.byref(first)), 0)
            self.assertEqual(generate(ctypes.byref(instance), 7, 19, ctypes.byref(repeated)), 0)
            instance.encoding[0] ^= 1
            self.assertEqual(generate(ctypes.byref(instance), 7, 19, ctypes.byref(changed)), 0)
        self.assertEqual(bytes(first), bytes(repeated))
        self.assertNotEqual(bytes(first), bytes(changed))
        self.assertEqual(len(bytes(first)), SR_STATE_BYTES)

    def test_first_vectors_cover_edges_and_all_nzcv_states(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            library_path = Path(temporary) / "libsr_vectors.so"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-O2", "-std=c11", "-march=armv8-a",
                 str(root / "native/sr_vectors/sr_vectors.c"), "-o", str(library_path)],
                check=True,
            )
            library = ctypes.CDLL(str(library_path))
            generate = library.sr_generate_vector_v1
            generate.argtypes = [ctypes.POINTER(_Instance), ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(_NativeState)]
            instance = _Instance(2, 2, (ctypes.c_uint8 * 4)(0, 0xBF, 0, 0), 0xFF)
            states = []
            for index in range(16):
                state = _NativeState()
                self.assertEqual(generate(ctypes.byref(instance), 11, index, ctypes.byref(state)), 0)
                states.append(state)
        edges = {0, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFF, 0x10000, 31, 32, 33, 255}
        self.assertTrue(edges.issubset({value for state in states[:11] for value in state.core}))
        self.assertEqual({state.nzcv for state in states}, set(range(16)))

    def test_a4_profiles_cover_fp_fpscr_and_memory_edges(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            library_path = Path(temporary) / "libsr_vectors.so"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-O2", "-std=c11", "-march=armv8-a",
                 str(root / "native/sr_vectors/sr_vectors.c"), "-o", str(library_path)],
                check=True,
            )
            library = ctypes.CDLL(str(library_path))
            generate = library.sr_generate_vector_v1
            generate.argtypes = [ctypes.POINTER(_Instance), ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(_NativeState)]
            instance = _Instance(1, 4, (ctypes.c_uint8 * 4)(0, 0, 1, 0xE0), 0xFF)
            states = []
            for index in range(64):
                state = _NativeState()
                self.assertEqual(generate(ctypes.byref(instance), 13, index, ctypes.byref(state)), 0)
                states.append(state)
        fp32 = {
            value
            for state in states[16:32]
            for value in struct.unpack("<64I", bytes(state.vectors))
        }
        fp64 = {
            value
            for state in states[32:48]
            for value in struct.unpack("<32Q", bytes(state.vectors))
        }
        self.assertTrue({0, 0x80000000, 0x7F800000, 0xFF800000, 1, 0x7F7FFFFF} <= fp32)
        self.assertTrue({0, 0x8000000000000000, 0x7FF0000000000000,
                         0xFFF0000000000000, 1, 0x7FEFFFFFFFFFFFFF} <= fp64)
        self.assertEqual({state.fpscr & 0x03C00000 for state in states[:16]}, {
            0x00000000, 0x00400000, 0x00800000, 0x00C00000,
            0x01000000, 0x01400000, 0x01800000, 0x01C00000,
            0x02000000, 0x02400000, 0x02800000, 0x02C00000,
            0x03000000, 0x03400000, 0x03800000, 0x03C00000,
        })
        addresses = {value for state in states[48:64] for value in state.core}
        self.assertTrue({0x28001000, 0x28001001, 0x28001FFF,
                         0x28002FFC, 0x01000000} <= addresses)

    def test_a6_profiles_cover_each_base_and_seed_word_exclusive_success(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            library_path = Path(temporary) / "libsr_vectors.so"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-O2", "-std=c11", "-march=armv8-a",
                 str(root / "native/sr_vectors/sr_vectors.c"), "-o", str(library_path)],
                check=True,
            )
            library = ctypes.CDLL(str(library_path))
            generate = library.sr_generate_vector_v1
            generate.argtypes = [ctypes.POINTER(_Instance), ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(_NativeState)]
            # STREXEQ r2, r3, [r1]: the passing profile must set Z.
            instance = _Instance(1, 4, (ctypes.c_uint8 * 4)(0x93, 0x2F, 0x81, 0x01), 0xFF)
            states = []
            for index in range(64, 79):
                state = _NativeState()
                self.assertEqual(generate(ctypes.byref(instance), 17, index, ctypes.byref(state)), 0)
                states.append(state)
        for register, state in enumerate(states):
            self.assertEqual(state.core[register], 0x28002000)
            self.assertEqual(state.nzcv, 4)
            self.assertEqual(state.exclusive_address, 0x28002000)
            self.assertEqual(state.exclusive_value, 0x714C2702)
            self.assertEqual((state.exclusive_width, state.exclusive_valid), (4, 1))


if __name__ == "__main__":
    unittest.main()
