import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import unicorn

from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign import (
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
)
from armport.mproj_dispatcher import MprojDispatchKey
from armport.mproj_emulator import (
    PAGE_SIZE,
    MprojUnicornBoundaryRunner,
    _add_page_region,
)
from armport.mproj_unicorn_resources import (
    ExecutionPageGeometry,
    _OwnedEngine,
    UnicornMeasurements,
)


class RecordingMemory:
    def __init__(self):
        self.maps = []
        self.writes = []
        self.protections = []

    def mem_map(self, address, size, permissions):
        self.maps.append((address, size, permissions))

    def mem_write(self, address, data):
        self.writes.append((address, bytes(data)))

    def mem_protect(self, address, size, permissions):
        self.protections.append((address, size, permissions))


class MprojMemoryMappingTests(unittest.TestCase):
    @staticmethod
    def _runner(page_images, page_permissions, *, host_page_size=None):
        runner = object.__new__(MprojUnicornBoundaryRunner)
        runner._elf_page_templates = {
            address: bytes(data) for address, data in page_images.items()
        }
        runner._elf_page_permissions = dict(page_permissions)
        runner.elf_regions = ()
        runner.page_geometry = ExecutionPageGeometry(
            host_page_size=host_page_size or 4096
        )
        runner.measurements = UnicornMeasurements(page_geometry=runner.page_geometry)
        runner._validate_elf_memory_patches = lambda _state: None
        return runner

    @staticmethod
    def _empty_state():
        return SimpleNamespace(memory=(), elf_memory_patches=())

    def test_file_bytes_and_large_zero_fill_map_as_final_permission_runs(self):
        page_images = {}
        page_permissions = {}
        file_bytes = b"ELF-backed-bytes"
        bss_pages = 2048
        _add_page_region(
            page_images,
            page_permissions,
            start=0x2000,
            data=file_bytes,
            memory_size=bss_pages * PAGE_SIZE,
            permissions="rw",
            materialize_zero_fill=False,
        )
        raw = RecordingMemory()
        memory = _OwnedEngine(raw, UnicornMeasurements())

        self._runner(page_images, page_permissions)._map_shared_memory(
            memory, self._empty_state()
        )

        self.assertEqual(
            raw.maps,
            [
                (
                    0x2000,
                    PAGE_SIZE,
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
                ),
            ],
        )
        self.assertEqual(len(page_images), 1)
        self.assertEqual(len(page_permissions), bss_pages)
        self.assertEqual(raw.writes[0][1][: len(file_bytes)], file_bytes)
        self.assertEqual(
            raw.writes[0][1][len(file_bytes) :],
            bytes(PAGE_SIZE - len(file_bytes)),
        )
        lazy_page = 0x2000 + (bss_pages - 1) * PAGE_SIZE
        self.assertTrue(
            self._runner(page_images, page_permissions)._materialize_sparse_elf_access(
                memory,
                unicorn.UC_MEM_READ_UNMAPPED,
                lazy_page + 8,
                4,
            )
        )
        self.assertEqual(
            raw.maps[-1],
            (
                lazy_page,
                PAGE_SIZE,
                unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
            ),
        )
        self.assertEqual(memory.baselines[lazy_page], bytes(PAGE_SIZE))
        self.assertEqual(raw.protections, [])

    def test_mapping_does_not_cross_permission_boundaries(self):
        page_images = {}
        page_permissions = {}
        for start, permissions in (
            (0x4000, "r"),
            (0x5000, "r"),
            (0x6000, "rw"),
        ):
            _add_page_region(
                page_images,
                page_permissions,
                start=start,
                data=bytes([start // PAGE_SIZE]),
                memory_size=PAGE_SIZE,
                permissions=permissions,
            )
        memory = RecordingMemory()

        self._runner(page_images, page_permissions)._map_shared_memory(
            memory, self._empty_state()
        )

        self.assertEqual(
            memory.maps,
            [
                (0x4000, 2 * PAGE_SIZE, unicorn.UC_PROT_READ),
                (
                    0x6000,
                    PAGE_SIZE,
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
                ),
            ],
        )

    def test_mapping_does_not_fill_an_unmapped_gap(self):
        page_images = {}
        page_permissions = {}
        for start in (0x8000, 0xA000):
            _add_page_region(
                page_images,
                page_permissions,
                start=start,
                data=b"x",
                memory_size=PAGE_SIZE,
                permissions="rw",
            )
        memory = RecordingMemory()

        self._runner(page_images, page_permissions)._map_shared_memory(
            memory, self._empty_state()
        )

        self.assertEqual(len(memory.maps), 2)
        self.assertEqual(
            [address for address, _, _ in memory.maps],
            [0x8000, 0xA000],
        )

    def test_host_geometry_preserves_guest_faults_and_restore(self):
        from unicorn import arm_const

        for host_page_size in (4096, 16384):
            with self.subTest(host_page_size=host_page_size):
                first = 0x8000
                runner = self._runner(
                    {
                        first: b"R" * PAGE_SIZE,
                        first + PAGE_SIZE: b"W" * PAGE_SIZE,
                    },
                    {
                        first: unicorn.UC_PROT_READ,
                        first + PAGE_SIZE: unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
                        first + 3 * PAGE_SIZE: unicorn.UC_PROT_READ,
                    },
                    host_page_size=host_page_size,
                )
                raw = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                memory = _OwnedEngine(raw, runner.measurements)
                state = self._empty_state()
                runner._map_shared_memory(memory, state)
                index = runner._guest_index_for_state(state)
                self.assertIsNone(index.first_denied(first + PAGE_SIZE, 4, unicorn.UC_PROT_WRITE))
                self.assertEqual(
                    index.first_denied(first + PAGE_SIZE - 1, 2, unicorn.UC_PROT_WRITE),
                    (first + PAGE_SIZE - 1, "permission"),
                )
                self.assertEqual(
                    index.first_denied(first + 2 * PAGE_SIZE - 1, 2, unicorn.UC_PROT_READ),
                    (first + 2 * PAGE_SIZE, "unmapped"),
                )
                self.assertTrue(runner._materialize_sparse_elf_access(
                    memory,
                    unicorn.UC_MEM_READ_UNMAPPED,
                    first + 3 * PAGE_SIZE,
                    4,
                ))
                self.assertFalse(runner._materialize_sparse_elf_access(
                    memory,
                    unicorn.UC_MEM_READ_UNMAPPED,
                    first + 2 * PAGE_SIZE,
                    4,
                ))

                raw.mem_map(0x1000, PAGE_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
                raw.mem_write(0x1000, bytes.fromhex("002080e5002090e5"))
                raw.reg_write(arm_const.UC_ARM_REG_R2, 0x12345678)
                faults = []
                raw.hook_add(
                    unicorn.UC_HOOK_MEM_INVALID,
                    lambda _uc, access, address, size, _value, _user: (
                        faults.append((access, address, size)) or False
                    ),
                )
                raw.hook_add(
                    unicorn.UC_HOOK_MEM_WRITE,
                    lambda _uc, _access, address, size, _value, _user: memory.mark_write(address, size),
                )
                raw.reg_write(arm_const.UC_ARM_REG_R0, first + 4)
                with self.assertRaises(unicorn.UcError):
                    raw.emu_start(0x1000, 0x1004, count=1)
                self.assertEqual(faults[-1][:2], (unicorn.UC_MEM_WRITE_PROT, first + 4))

                raw.reg_write(arm_const.UC_ARM_REG_R0, first + 2 * PAGE_SIZE + 4)
                with self.assertRaises(unicorn.UcError):
                    raw.emu_start(0x1004, 0x1008, count=1)
                self.assertEqual(
                    faults[-1][:2],
                    (unicorn.UC_MEM_READ_UNMAPPED, first + 2 * PAGE_SIZE + 4),
                )
                raw.reg_write(arm_const.UC_ARM_REG_R0, first + PAGE_SIZE + 4)
                raw.emu_start(0x1000, 0x1004, count=1)
                self.assertEqual(raw.mem_read(first + PAGE_SIZE + 4, 4), bytes.fromhex("78563412"))
                runner._restore_shared_memory(memory, state, dirty=set(), prior_overlays=set())
                self.assertEqual(raw.mem_read(first + PAGE_SIZE + 4, 4), b"W" * 4)
                self.assertEqual(runner._permissions_for_address(state, first), unicorn.UC_PROT_READ)
                self.assertEqual(
                    runner._permissions_for_address(state, first + PAGE_SIZE),
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
                )

    def test_overlapping_concrete_regions_remain_unsupported(self):
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey.from_guest_id(0x1000, 0),
            recipe=generate_mproj_state_recipes(master_seed=89)[0],
        )
        left, right = state.memory
        overlapping_right = replace(
            right,
            start=left.start + 0x800,
            data=bytes(len(right.data)),
        )
        memory = (left, overlapping_right)

        with self.assertRaisesRegex(
            MprojCacheError,
            r"MPROJ_(?:STATE|EMULATOR)_MEMORY: regions overlap",
        ):
            replace(
                state,
                memory=memory,
                boundary=replace(
                    state.boundary,
                    memory=tuple(item.state_record() for item in memory),
                ),
            )

    def test_restore_skips_unchanged_permissions_and_repairs_fault_pages(self):
        first = 0x10000
        pages = {first + i * PAGE_SIZE: bytes(PAGE_SIZE) for i in range(128)}
        perms = {address: unicorn.UC_PROT_READ for address in pages}
        runner = self._runner(pages, perms)
        raw = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        memory = _OwnedEngine(raw, runner.measurements)
        state = self._empty_state()
        runner._map_shared_memory(memory, state)
        fault_page = first + 73 * PAGE_SIZE
        with (
            patch.object(raw, "mem_protect", wraps=raw.mem_protect) as protect,
            patch.object(memory, "restore", wraps=memory.restore) as restore,
        ):
            for _ in range(3):
                runner._restore_shared_memory(memory, state, dirty=set(), prior_overlays=set())
            protect.assert_not_called()
            restore.assert_not_called()
            memory.mem_write(first + PAGE_SIZE - 2, b"dirty")
            memory.mem_protect(fault_page, PAGE_SIZE, unicorn.UC_PROT_NONE)
            runner._restore_shared_memory(memory, state, dirty=set(), prior_overlays=set())
            self.assertEqual(restore.call_count, 3)
            self.assertEqual(protect.call_count, 2)
            protect.assert_called_with(fault_page, PAGE_SIZE, unicorn.UC_PROT_READ)
            self.assertEqual(raw.mem_read(first + PAGE_SIZE - 2, 5), bytes(5))
            runner._restore_shared_memory(memory, state, dirty=set(), prior_overlays=set())
            self.assertEqual(restore.call_count, 3)
            self.assertEqual(protect.call_count, 2)
        self.assertTrue(all(perms == unicorn.UC_PROT_READ for _, _, perms in raw.mem_regions()))

    def test_restore_reuses_unchanged_large_writable_elf_baseline(self):
        first = 0x10000
        pages = 256
        runner = self._runner(
            {first: b"A" * PAGE_SIZE},
            {
                first + index * PAGE_SIZE: (
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE
                )
                for index in range(pages)
            },
        )
        runner.elf_regions = (
            SimpleNamespace(
                name="writable",
                start=first,
                data=b"A" * PAGE_SIZE,
                memory_size=pages * PAGE_SIZE,
                permissions="rw",
            ),
        )
        raw = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        memory = _OwnedEngine(raw, runner.measurements)
        state = self._empty_state()
        with patch.object(
            runner,
            "_elf_writable_image",
            wraps=runner._elf_writable_image,
        ) as build_baseline:
            runner._map_shared_memory(memory, state)
            self.assertEqual(build_baseline.call_count, 1)
            for _ in range(3):
                runner._restore_shared_memory(
                    memory, state, dirty=set(), prior_overlays=set()
                )
            self.assertEqual(build_baseline.call_count, 1)

            patched = SimpleNamespace(
                memory=(),
                elf_memory_patches=(
                    SimpleNamespace(address=first + 8, data=b"patch"),
                ),
            )
            runner._restore_shared_memory(
                memory, patched, dirty=set(), prior_overlays=set()
            )
            runner._restore_shared_memory(
                memory, patched, dirty=set(), prior_overlays=set()
            )
            self.assertEqual(build_baseline.call_count, 2)

    def test_unknown_failed_and_remapped_permissions_require_native_validation(self):
        raw = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        first = 0x20000
        # An externally established mapping has unknown permissions to its owner.
        raw.mem_map(first, 2 * PAGE_SIZE, unicorn.UC_PROT_ALL)
        memory = _OwnedEngine(raw, UnicornMeasurements())
        with patch.object(raw, "mem_protect", wraps=raw.mem_protect) as protect:
            memory.restore_permissions(first, 2 * PAGE_SIZE, unicorn.UC_PROT_READ)
            self.assertEqual(protect.call_count, 1)
            memory.restore_permissions(first, 2 * PAGE_SIZE, unicorn.UC_PROT_READ)
            self.assertEqual(protect.call_count, 1)
            with self.assertRaises(unicorn.UcError):
                memory.restore_permissions(first + 1, PAGE_SIZE, unicorn.UC_PROT_READ)
            self.assertEqual(protect.call_count, 2)
            memory.restore_permissions(first, 2 * PAGE_SIZE, unicorn.UC_PROT_READ)
            self.assertEqual(protect.call_count, 3)
            # Failed cross-gap operations must never leave stale permission facts.
            with self.assertRaises(unicorn.UcError):
                memory.mem_protect(first, 3 * PAGE_SIZE, unicorn.UC_PROT_NONE)
            self.assertFalse(memory.page_permissions)
            memory.restore_permissions(first, 2 * PAGE_SIZE, unicorn.UC_PROT_READ)
            memory.mem_unmap(first, PAGE_SIZE)
            with self.assertRaises(unicorn.UcError):
                memory.restore_permissions(first, PAGE_SIZE, unicorn.UC_PROT_READ)
            memory.mem_map(first, PAGE_SIZE, unicorn.UC_PROT_ALL)
            memory.restore_permissions(first, PAGE_SIZE, unicorn.UC_PROT_READ)
        self.assertTrue(all(perms == unicorn.UC_PROT_READ for _, _, perms in raw.mem_regions()))

    def test_lazy_zero_fill_page_permissions_are_restored_after_fault(self):
        first = 0x40000
        runner = self._runner({first: bytes(PAGE_SIZE)}, {
            first: unicorn.UC_PROT_READ,
            first + PAGE_SIZE: unicorn.UC_PROT_READ,
        })
        raw = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        memory = _OwnedEngine(raw, runner.measurements)
        state = self._empty_state()
        runner._map_shared_memory(memory, state)
        lazy = first + PAGE_SIZE
        self.assertTrue(runner._materialize_sparse_elf_access(
            memory, unicorn.UC_MEM_READ_UNMAPPED, lazy, 4,
        ))
        memory.mem_write(lazy, b"lazy")
        memory.mem_protect(lazy, PAGE_SIZE, unicorn.UC_PROT_NONE)
        runner._restore_shared_memory(memory, state, dirty=set(), prior_overlays=set())
        self.assertEqual(raw.mem_read(lazy, 4), bytes(4))
        self.assertTrue(all(perms == unicorn.UC_PROT_READ for _, _, perms in raw.mem_regions()))

    def test_memory_fault_artifacts_match_unconditional_permission_reset(self):
        from armport.io import _canonical_json
        from armport.mproj_unit_campaign import execute_mproj_verification_unit_campaign
        from tests import test_mproj_memory_faults as memory_faults

        def compare(**arguments):
            arguments["units"] = tuple(arguments["units"])
            arguments["anchors"] = tuple(arguments["anchors"])
            optimized = execute_mproj_verification_unit_campaign(**arguments)
            with patch.object(_OwnedEngine, "restore_permissions", _OwnedEngine.mem_protect):
                legacy = execute_mproj_verification_unit_campaign(**arguments)
            self.assertTrue(_canonical_json(optimized.report) == _canonical_json(legacy.report))
            for field in ("executions", "witnesses", "mutation_proofs", "evidence"):
                self.assertTrue(
                    _canonical_json([item.as_record() for item in getattr(optimized, field)])
                    == _canonical_json([item.as_record() for item in getattr(legacy, field)]),
                    f"permission reset changed {field}",
                )
            self.assertEqual(optimized.execution_errors, legacy.execution_errors)
            return optimized

        with patch.object(memory_faults, "execute_mproj_verification_unit_campaign", compare):
            memory_faults.MprojMemoryFaultTests(
                "test_verification_unit_single_memory_fault_executes_both_boundaries"
            ).debug()


if __name__ == "__main__":
    unittest.main()
