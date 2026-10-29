from __future__ import annotations

import ctypes
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_target_exec import SR_STATE_BYTES, _NativeState
from armport.errors import InputError
from armport.sr_vectors import (
    NativeVectorGenerator,
    SrFunctionVectorProfile,
    SrMemoryVectorProfile,
    SrVectorInstance,
    build_native_vector_generator,
    _execution_state,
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
    def test_scalar_edge_schedule_matches_the_existing_native_profile_cycle(self):
        from armport.sr_vectors import function_scalar_edge_indices, SR_FUNCTION_BOUNDED_SCALAR_EDGES
        with tempfile.TemporaryDirectory() as raw:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(raw)/'vectors.so'))
            profile = SrFunctionVectorProfile(0x14012000, 0x18010000, 0x18020000,
                                              0x28000000, 0x28010000, 0x10000)
            for policy in ('bounded-object-v1', 'bounded-arguments-v1'):
                indices = function_scalar_edge_indices(policy)
                states = [generator.generate_function(profile, 17, index, 1,
                          input_profile=policy)[0] for index in indices]
                for reg in (1, 2, 3):
                    self.assertEqual(states[reg-1].core[reg], 0)
                    self.assertEqual({s.core[reg] for s in states}, set(SR_FUNCTION_BOUNDED_SCALAR_EDGES))
                    for index, state in zip(indices, states):
                        self.assertEqual(state.core[reg], SR_FUNCTION_BOUNDED_SCALAR_EDGES[
                            (index + reg - 1) % len(SR_FUNCTION_BOUNDED_SCALAR_EDGES)])
            self.assertEqual(function_scalar_edge_indices('seeded'), ())

    def test_bounded_stack_arguments_preserve_registers_and_seeded_bytes_outside_aapcs_window(self):
        with tempfile.TemporaryDirectory() as raw:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(raw)/'vectors.so'))
            for entry,seed,index in ((0x14012000,17,0),(0x15001001,0,1),(0x16001000,2**64-1,2**64-1)):
                profile = SrFunctionVectorProfile(entry,0x18010000,0x18020000,0x28000000,0x28010000,0x10000)
                old = generator.generate_function(profile,seed,index,1,input_profile='bounded-object-v1')[0]
                new = generator.generate_function(profile,seed,index,1,input_profile='bounded-arguments-v1')[0]
                self.assertEqual(old,new)
                common = dict(seed=seed,vector_index=index,guest_address=new.core[13]-32,size=128,
                              heap_low=profile.heap_low,heap_high=profile.heap_high)
                baseline = generator.fill_function_memory(**common,input_profile='bounded-object-v1')
                bounded = generator.fill_function_memory(**common,input_profile='bounded-arguments-v1',initial_sp=new.core[13])
                self.assertEqual(bounded[:32],baseline[:32])
                self.assertEqual(bounded[96:],baseline[96:])
                words = struct.unpack('<16I',bounded[32:96])
                self.assertTrue(all(0 <= word <= 255 for word in words))
                if index == 0:self.assertEqual(words,(0,)*16)
                left = generator.fill_function_memory(**{**common,'size':35},input_profile='bounded-arguments-v1',initial_sp=new.core[13])
                right = generator.fill_function_memory(**{**common,'guest_address':common['guest_address']+35,'size':93},
                                                       input_profile='bounded-arguments-v1',initial_sp=new.core[13])
                # Legacy seeded fills are chunk-address dependent. Only the
                # new argument overlay is invariant across split spans.
                self.assertEqual(left[32:],bounded[32:35])
                self.assertEqual(right[:61],bounded[35:96])
                with self.assertRaises(InputError):
                    generator.fill_function_memory(**common,input_profile='bounded-arguments-v1')
                for sp in (new.core[13]+1,0xfffffff8):
                    with self.assertRaises(InputError):
                        generator.fill_function_memory(**common,input_profile='bounded-arguments-v1',initial_sp=sp)

    def test_bounded_object_profile_preserves_legacy_and_bounds_arguments_generally(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(temporary) / "vectors.so"))
            for entry, seed, index in ((0x14012000, 17, 0), (0x15001001, 0, 9),
                                       (0x16001000, 0xffffffffffffffff, 0xffffffffffffffff)):
                profile = SrFunctionVectorProfile(entry, 0x18010000, 0x18020000,
                                                 0x28000000, 0x28010000, 0x10000)
                legacy = generator.generate_function(profile, seed, index, 1)[0]
                bounded = generator.generate_function(profile, seed, index, 1,
                                                      input_profile="bounded-object-v1")[0]
                self.assertEqual(bounded.core[4:], legacy.core[4:])
                self.assertEqual(bounded.vectors, legacy.vectors)
                self.assertEqual((bounded.nzcv, bounded.fpscr), (legacy.nzcv, legacy.fpscr))
                self.assertTrue(profile.heap_low + 48 <= bounded.core[0] <= profile.heap_high - 64)
                self.assertEqual(bounded.core[0] % 16, 0)
                self.assertTrue(all(0 <= value <= 255 for value in bounded.core[1:4]))
                state = _NativeState()
                self.assertEqual(generator._generate_function_profile(0, entry, seed, index,
                    profile.stack_low, profile.stack_high, profile.heap_low, profile.heap_high,
                    profile.return_sentinel, ctypes.byref(state)), 0)
                self.assertEqual(_execution_state(state), legacy)
                self.assertNotEqual(generator._generate_function_profile(3, entry, seed, index,
                    profile.stack_low, profile.stack_high, profile.heap_low, profile.heap_high,
                    profile.return_sentinel, ctypes.byref(state)), 0)
                with self.assertRaises(InputError):
                    generator.generate_function(profile, seed, index, 1, input_profile="unknown")

    def test_bounded_memory_is_zero_only_for_heap_and_rejects_straddling_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(temporary) / "vectors.so"))
            kw = dict(seed=17, vector_index=9, size=4096)
            fixture = dict(input_profile="bounded-object-v1", heap_low=0x28000000, heap_high=0x28002000)
            self.assertEqual(generator.fill_function_memory(guest_address=0x28000000, **kw, **fixture), bytes(4096))
            self.assertEqual(generator.fill_function_memory(guest_address=0x18010000, **kw, **fixture),
                             generator.fill_function_memory(guest_address=0x18010000, **kw))
            output = (ctypes.c_uint8 * 4096)()
            for kind, address, low, high in ((3, 0x28000000, 0x28000000, 0x28002000),
                                             (1, 0x27fff800, 0x28000000, 0x28002000),
                                             (1, 0x28001800, 0x28000000, 0x28002000),
                                             (1, 0x28000000, 0x28002000, 0x28000000)):
                self.assertNotEqual(generator._fill_function_profile(kind, 17, 9, address,
                                    output, 4096, low, high), 0)

    def test_function_callee_results_mix_scalar_edges_and_random_for_all_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(build_native_vector_generator(Path(temporary) / "vectors.so"))
            profile = SrFunctionVectorProfile(0x14012000, 0x18010000, 0x18020000,
                                             0x28000000, 0x28010000, 0x10000)
            before = generator.generate_function(profile, 17, 0, 1)[0]
            edges = {0, 1, 0xffffffffffffffff, 0xffffffff,
                     0x8000000000000000, 0x7fffffffffffffff}
            for seed in (0, 17, 0xffffffffffffffff):
                for vector in (0, 19, 0xffffffffffffffff):
                    for target in (0x10000, 0x14012000, 0x20000001):
                        for kind in ("call", "tail_call", "import", "svc"):
                            values = []
                            for event in range(8):
                                after = generator.apply_abstract_callee(before, seed=seed,
                                    vector_index=vector, event_index=event, event_kind=kind, target=target)
                                values.append(after.core[0] | after.core[1] << 32)
                                self.assertEqual(after.core[4:12], before.core[4:12])
                                self.assertEqual(after.core[13], before.core[13])
                                self.assertEqual(after.vectors[64:128], before.vectors[64:128])
                            self.assertTrue(edges.issubset(values))
                            self.assertEqual(sum(v not in edges for v in values), 2)
                            repeated = generator.apply_abstract_callee(before, seed=seed,
                                vector_index=vector, event_index=7, event_kind=kind, target=target)
                            self.assertEqual(values[-1], repeated.core[0] | repeated.core[1] << 32)

    def test_memory_profile_batch_is_scalar_byte_equivalent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(
                build_native_vector_generator(Path(temporary) / "vectors.so")
            )
            native = generator._native
            generate = native.sr_generate_vector_batch_v1
            generate.argtypes = [
                ctypes.POINTER(_Instance), ctypes.c_uint64, ctypes.c_uint64,
                ctypes.c_uint32, ctypes.POINTER(_NativeState),
            ]
            scalar = native.sr_apply_memory_vector_profile_v1
            scalar.argtypes = [
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64,
                ctypes.POINTER(_NativeState),
            ]
            batch = native.sr_apply_memory_vector_profile_batch_v1
            batch.argtypes = [
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64,
                ctypes.c_uint32, ctypes.POINTER(_NativeState),
            ]
            instance = _Instance(
                1, 4, (ctypes.c_uint8 * 4)(0x93, 0x2F, 0x81, 0xE1), 0xFF,
            )
            count = 96
            scalar_states = (_NativeState * count)()
            batch_states = (_NativeState * count)()
            self.assertEqual(generate(
                ctypes.byref(instance), 19, 64, count, scalar_states,
            ), 0)
            self.assertEqual(generate(
                ctypes.byref(instance), 19, 64, count, batch_states,
            ), 0)
            for offset in range(count):
                self.assertEqual(scalar(
                    1, 1, 0xFFFF_FFFF, 0, 4, 64 + offset,
                    ctypes.byref(scalar_states[offset]),
                ), 0)
            self.assertEqual(batch(
                1, 1, 0xFFFF_FFFF, 0, 4, 64, count, batch_states,
            ), 0)
        self.assertEqual(bytes(scalar_states), bytes(batch_states))

    def test_function_vectors_and_abstract_callee_obey_aapcs_partition(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(
                build_native_vector_generator(Path(temporary) / "vectors.so")
            )
            profile = SrFunctionVectorProfile(
                function_entry=0x14012000,
                stack_low=0x18010000,
                stack_high=0x18020000,
                heap_low=0x28000000,
                heap_high=0x28010000,
                return_sentinel=0x10000,
            )
            first = generator.generate_function(profile, 17, 0, 16)
            repeated = generator.generate_function(profile, 17, 0, 16)
            before = first[9]
            after = generator.apply_abstract_callee(
                before,
                seed=17,
                vector_index=9,
                event_index=2,
                event_kind="call",
                target=0x14014000,
            )
            memory = generator.fill_function_memory(
                seed=17,
                vector_index=9,
                guest_address=profile.heap_low,
                size=4096,
            )
            repeated_memory = generator.fill_function_memory(
                seed=17,
                vector_index=9,
                guest_address=profile.heap_low,
                size=4096,
            )
        self.assertEqual(first, repeated)
        self.assertEqual(memory, repeated_memory)
        self.assertEqual(len(memory), 4096)
        self.assertTrue(all(profile.stack_low <= state.core[13] < profile.stack_high for state in first))
        self.assertTrue(all(
            any(profile.heap_low <= state.core[index] < profile.heap_high for index in range(4))
            for state in first
        ))
        self.assertEqual(before.core[4:12], after.core[4:12])
        self.assertEqual(before.core[13], after.core[13])
        self.assertEqual(before.vectors[64:128], after.vectors[64:128])
        self.assertEqual((before.fpscr, before.q_flag, before.ge_bits),
                         (after.fpscr, after.q_flag, after.ge_bits))
        self.assertNotEqual(before.core[:4], after.core[:4])
        self.assertNotEqual(before.core[12], after.core[12])
        self.assertNotEqual(before.core[14], after.core[14])
        self.assertNotEqual(before.vectors[:64], after.vectors[:64])
        self.assertNotEqual(before.vectors[128:], after.vectors[128:])

    def test_function_vector_profile_and_return_event_fail_closed(self) -> None:
        with self.assertRaisesRegex(Exception, "mapped ranges"):
            SrFunctionVectorProfile(1, 2, 2, 3, 4, 5)
        with tempfile.TemporaryDirectory() as temporary:
            generator = NativeVectorGenerator(
                build_native_vector_generator(Path(temporary) / "vectors.so")
            )
            profile = SrFunctionVectorProfile(
                0x1000, 0x18000000, 0x18001000,
                0x28000000, 0x28001000, 0x10000,
            )
            state = generator.generate_function(profile, 1, 0, 1)[0]
            with self.assertRaisesRegex(Exception, "not a callee"):
                generator.apply_abstract_callee(
                    state, seed=1, vector_index=0, event_index=0,
                    event_kind="return", target=0x10000,
                )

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
