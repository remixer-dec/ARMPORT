from __future__ import annotations

import hashlib
import json
import re
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_boundary import BoundaryImage, build_boundary_ledger
from armport.sr_image import SrBoundaryBinding, SrGuestImageSpec, build_guest_images
from armport.sr_support import (
    FAMILY_ATEXIT,
    FAMILY_FIND_EXIDX,
    FAMILY_MEMCPY,
    FAMILY_STACK_CHECK,
    SR_SUPPORT_ORACLE_OUTPUT_MAGIC,
    SR_SUPPORT_TABLE_BYTES,
    SR_SUPPORT_TABLE_MAGIC,
    SrSupportHttpClient,
    SupportExport,
    SupportFamilyRequest,
    SupportLoadRange,
    SupportOracleResult,
    SupportRequirements,
    audit_support_image,
    c1_gate_report,
    derive_support_requirements,
    encode_support_batch,
    equivalence_family_plan,
    fill_support_image_table,
    layout_dependent_support_batch,
    locate_support_image_table,
    merge_support_results,
    parse_readelf_symbols,
    parse_support_output,
    provider_diff,
    support_build_report,
    support_equivalence_report,
    support_exports,
    SR_EH_BOUNDARY_RANGE,
    support_image_table_ranges,
    write_support_plan,
)


ROOT = Path(__file__).resolve().parents[1]
SUPPORT_SOURCES = ROOT / "native" / "sr_guest_support"
ARM_AS = shutil.which("arm-linux-gnueabihf-as")
ARM_LD = shutil.which("arm-linux-gnueabihf-ld")
GCC = shutil.which("gcc")

REQUIRED = ("__aeabi_memcpy", "__cxa_atexit", "__cxa_finalize", "__gnu_Unwind_Find_exidx")


def _shared_object(directory: Path, name: str, source: str, *,
                   version_script: str | None = None) -> Path:
    obj = directory / f"{name}.o"
    out = directory / name
    subprocess.run([ARM_AS, "-march=armv7-a", "-mfloat-abi=softfp", "-o", str(obj), "-"],
                   input=source, text=True, check=True, capture_output=True)
    command = [ARM_LD, "-shared", "-soname", name, "-z", "relro", "-z", "now",
               "--hash-style=both", "-o", str(out), str(obj)]
    if version_script is not None:
        script = directory / f"{name}.map"
        script.write_text(version_script, encoding="ascii")
        command[1:1] = ["--version-script", str(script)]
    subprocess.run(command, check=True, capture_output=True, text=True)
    return out


def _functions(names: tuple[str, ...], body: str = "bx lr") -> str:
    lines = [".syntax unified", ".arm", ".text"]
    for name in names:
        lines += [".p2align 2", f".globl {name}", f".type {name}, %function", f"{name}:",
                  body, f".size {name}, . - {name}"]
    return "\n".join(lines) + "\n"


PRODUCT_A = _functions(("product_a_entry",), "push {r4, lr}\nbl __cxa_atexit\n"
                       "bl __aeabi_memcpy\nbl memcpy\nbl __aeabi_idiv\npop {r4, pc}")
PRODUCT_B = _functions(("__aeabi_idiv",)) + _functions(
    ("product_b_entry",), "push {r4, lr}\nbl __cxa_finalize\nbl __gnu_Unwind_Find_exidx\n"
    "bl __cxa_atexit\npop {r4, pc}")
TABLE = (
    ".section .sr_image_table, \"aw\", %progbits\n.p2align 4\n"
    f".word 0x{SR_SUPPORT_TABLE_MAGIC:08x}, 1, 64, 0\n.space 1024\n"
)
SUPPORT_MAP = "{\n  global:\n" + "".join(f"    {name};\n" for name in REQUIRED) + \
    "  local:\n    *;\n};\n"


def _support_source(names: tuple[str, ...] = REQUIRED, *, table: bool = True) -> str:
    text = _functions(names[:1], "b memcpy") + _functions(names[1:])
    return text + (TABLE if table else "")


@unittest.skipUnless(ARM_AS and ARM_LD, "ARM32 GNU binutils are required")
class SupportElfTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name)
        self.product_a = _shared_object(self.root, "libA.so", PRODUCT_A)
        self.product_b = _shared_object(self.root, "libB.so", PRODUCT_B)
        self.ledger = build_boundary_ledger([
            BoundaryImage("libA.so", self.product_a), BoundaryImage("libB.so", self.product_b),
        ])
        self.images = {"libA.so": self.product_a, "libB.so": self.product_b}

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _support(self, source: str | None = None, *, script: str = SUPPORT_MAP) -> Path:
        return _shared_object(self.root, "libsr_guest_support.so",
                              source if source is not None else _support_source(),
                              version_script=script)

    def test_requirements_derive_from_ledger_and_exclude_other_image_exports(self) -> None:
        requirements = derive_support_requirements(self.ledger, self.images)
        self.assertEqual(requirements.symbols, REQUIRED)
        self.assertEqual(requirements.importers["__cxa_atexit"], ("libA.so", "libB.so"))
        self.assertNotIn("__aeabi_idiv", requirements.symbols)  # G2G to libB.so
        plan = write_support_plan(requirements, self.root / "plan")
        self.assertEqual((self.root / "plan" / "required-symbols.txt").read_text().split(),
                         list(REQUIRED))
        self.assertEqual(plan["boundary_ledger_id"], self.ledger["boundary_ledger_id"])

    def test_requirements_fail_closed_on_foreign_or_mismatched_images(self) -> None:
        with self.assertRaisesRegex(InputError, "differ from the ledger sources"):
            derive_support_requirements(self.ledger, {"libA.so": self.product_a})
        other = _shared_object(self.root, "libC.so", PRODUCT_B)
        with self.assertRaisesRegex(InputError, "differs from the ledger source"):
            derive_support_requirements(self.ledger, {"libA.so": self.product_a, "libB.so": other})
        tampered = dict(self.ledger, entries=list(self.ledger["entries"][1:]))
        with self.assertRaisesRegex(InputError, "SR_BOUNDARY_LEDGER"):
            derive_support_requirements(tampered, self.images)

    def test_audit_accepts_exact_export_set_and_unfilled_table(self) -> None:
        requirements = derive_support_requirements(self.ledger, self.images)
        audit = audit_support_image(self._support(), requirements, ledger=self.ledger)
        self.assertEqual(audit["decision"], "PASS", audit["failed_checks"])
        self.assertEqual(audit["checks"]["imports_classified"]["imports"], ["memcpy"])
        self.assertEqual(audit["checks"]["image_table"]["size"], SR_SUPPORT_TABLE_BYTES)
        self.assertEqual(audit["checks"]["symbol_versions"]["status"], "passed")

    def test_audit_rejects_extra_export_missing_table_and_unclassified_import(self) -> None:
        requirements = derive_support_requirements(self.ledger, self.images)
        extra = REQUIRED + ("sr_debug_hook",)
        script = SUPPORT_MAP.replace("  local:", "    sr_debug_hook;\n  local:")
        audit = audit_support_image(self._support(_support_source(extra), script=script),
                                    requirements, ledger=self.ledger)
        self.assertIn("export_set", audit["failed_checks"])
        audit = audit_support_image(self._support(_support_source(table=False)),
                                    requirements, ledger=self.ledger)
        self.assertIn("image_table", audit["failed_checks"])
        source = _support_source().replace("b memcpy", "b sr_unknown_import")
        audit = audit_support_image(self._support(source), requirements, ledger=self.ledger)
        self.assertIn("imports_classified", audit["failed_checks"])

    def test_c2_prelink_fills_support_table_with_every_guest_load_range(self) -> None:
        support = self._support()
        specs = [
            SrGuestImageSpec("sr_guest_support", support, 0x1600_0000),
            SrGuestImageSpec("libA.so", self.product_a, 0x1000_0000),
        ]
        bindings = {
            "memcpy": SrBoundaryBinding("memcpy", "IMPORT", 0x0001_0000, 8),
            "__cxa_atexit": SrBoundaryBinding("__cxa_atexit", "G2G", 0, 0, b"",
                                              "sr_guest_support", "__cxa_atexit"),
            "__aeabi_memcpy": SrBoundaryBinding("__aeabi_memcpy", "G2G", 0, 0, b"",
                                                "sr_guest_support", "__aeabi_memcpy"),
            "__aeabi_idiv": SrBoundaryBinding("__aeabi_idiv", "IMPORT", 0x0001_0008, 8),
        }
        build_guest_images(specs, bindings, self.root / "prelinked")
        image = (self.root / "prelinked" / "sr_guest_support.srimg").read_bytes()
        rva, _ = locate_support_image_table(support)
        magic, version, capacity, count = struct.unpack_from("<4I", image, rva)
        expected = support_image_table_ranges(
            [(spec.name, spec.source, spec.guest_base) for spec in specs])
        self.assertEqual((magic, version, capacity, count),
                         (SR_SUPPORT_TABLE_MAGIC, 1, 64, len(expected)))
        first = struct.unpack_from("<4I", image, rva + 16)
        self.assertEqual(first, (expected[0].start, expected[0].end,
                                 expected[0].exidx, expected[0].exidx_count))
        self.assertTrue(all(item.start >= 0x1000_0000 for item in expected))
        self.assertEqual(expected[-1], SR_EH_BOUNDARY_RANGE)
        last = struct.unpack_from("<4I", image, rva + 16 * len(expected))
        self.assertEqual(last, (0xFFFF_FF00, 0xFFFF_FFFF, 0x00FF_0000, 1))
        manifest = json.loads(
            (self.root / "prelinked" / "sr_guest_support.srimg.json").read_text()
        )
        self.assertIn("relro", manifest)

    def test_eh_boundary_range_matches_the_runtime_header(self) -> None:
        header = Path("native/sr_runtime/sr_runtime.h").read_text()
        values = {name: int(value, 16) for name, value in re.findall(
            r"#define (SR_EH_BOUNDARY_RANGE_LO|SR_EH_BOUNDARY_RANGE_HI|"
            r"SR_GUEST_RUNTIME_EH_BASE) (0x[0-9A-Fa-f]+)", header)}
        self.assertEqual(
            (SR_EH_BOUNDARY_RANGE.start, SR_EH_BOUNDARY_RANGE.end, SR_EH_BOUNDARY_RANGE.exidx),
            (values["SR_EH_BOUNDARY_RANGE_LO"], values["SR_EH_BOUNDARY_RANGE_HI"],
             values["SR_GUEST_RUNTIME_EH_BASE"]))

    def test_c2_never_publishes_partial_image_after_late_failure(self) -> None:
        support = self._support()
        bad = _shared_object(
            self.root, "libbad.so", _functions(("bad_entry",), "b sr_missing"),
        )
        output = self.root / "failed"
        bindings = {"memcpy": SrBoundaryBinding("memcpy", "IMPORT", 0x0001_0000, 8)}
        with self.assertRaisesRegex(InputError, "UNRESOLVED"):
            build_guest_images(
                [
                    SrGuestImageSpec("sr_guest_support", support, 0x1600_0000),
                    SrGuestImageSpec("libbad.so", bad, 0x1700_0000),
                ],
                bindings,
                output,
            )
        self.assertFalse(tuple(output.glob("*.srimg")))
        self.assertTrue((output / ".sr-c2-staging").is_dir())

    def test_c2_rejects_overlapping_fixed_guest_spans(self) -> None:
        support = self._support()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "overlap"
            with self.assertRaisesRegex(InputError, "spans overlap"):
                build_guest_images(
                    [
                        SrGuestImageSpec("one.so", support, 0x1600_0000),
                        SrGuestImageSpec("two.so", support, 0x1600_0000),
                    ],
                    {},
                    output,
                )

    def test_build_report_combines_provider_diff_audit_and_determinism(self) -> None:
        requirements = derive_support_requirements(self.ledger, self.images)
        build = self.root / "build"
        build.mkdir()
        shutil.copy(self._support(), build / "libsr_guest_support.so")
        (build / "exports.map").write_text(SUPPORT_MAP, encoding="ascii")
        (build / "symbols-shims.txt").write_text("".join(
            f"     {index + 1}: 00000000     4 FUNC    GLOBAL DEFAULT     2 {name}\n"
            for index, name in enumerate(REQUIRED)))
        (build / "symbols-builtins.txt").write_text(
            "File: libclang_rt.builtins-arm-android.a(aeabi_memcpy.S.o)\n"
            "     2: 00000000     4 FUNC    GLOBAL HIDDEN      2 __aeabi_memcpy\n")
        (build / "symbols-libunwind.txt").write_text("")
        (build / "toolchain.txt").write_text(
            "ndk_revision=23.0.7599858\nclang=clang 14\nlld=LLD 14\ntarget=armv7a\n"
            "builtins_sha256=00\nlibunwind_sha256=00\n")
        report = support_build_report(build, requirements, ledger=self.ledger,
                                      determinism_peer=build)
        self.assertEqual(report["decision"], "PASS")
        self.assertEqual(report["provider_diff"]["provider_counts"], {"shim": 4})
        self.assertEqual(report["provider_diff"]["hidden_archive_symbols"], 1)
        self.assertEqual(report["determinism"]["decision"], "PASS")
        gate = c1_gate_report(build_report=report)
        self.assertEqual(gate["decision"], "PENDING")
        self.assertEqual(gate["components"]["f_tier"]["status"], "BLOCKED_ON_SR_A9")
        f_tier = {
            "decision": "PASS",
            "gate": "sr-a9-f-tier-publication",
            "exact_pc": {"published_pcs": 4, "scope_pcs": 4},
            "f_tier_exact_pcs": 4,
            "trap_gate": {"exact_pcs": 0},
        }
        with_f_tier = c1_gate_report(build_report=report, f_tier_summary=f_tier)
        self.assertEqual(with_f_tier["components"]["f_tier"]["status"], "PASS")

    def test_equivalence_batch_binds_exports_table_and_image(self) -> None:
        requirements = derive_support_requirements(self.ledger, self.images)
        support = self._support()
        exports = support_exports(support, requirements)
        self.assertEqual({item.name for item in exports}, set(REQUIRED))
        rva, _ = locate_support_image_table(support)
        image = support.read_bytes()
        families = [SupportFamilyRequest(FAMILY_ATEXIT, 7, 0, 10)]
        batch = encode_support_batch(image, table_rva=rva, exports=exports, families=families)
        header = struct.unpack_from("<16I32s", batch)
        self.assertEqual(header[3], len(batch))
        self.assertEqual(header[8], rva)
        self.assertEqual(header[16], hashlib.sha256(image).digest())
        self.assertEqual(batch[header[6]:], image)
        with self.assertRaisesRegex(InputError, "lacks its exports"):
            encode_support_batch(image, table_rva=rva, exports=exports,
                                 families=[SupportFamilyRequest(FAMILY_STACK_CHECK, 7, 0, 4)])


class SupportDiffAndResultTests(unittest.TestCase):
    requirements = SupportRequirements(
        symbols=("__aeabi_memcpy", "__stack_chk_fail"),
        importers={"__aeabi_memcpy": ("a",), "__stack_chk_fail": ("a",)},
        boundary_ledger_id="ledger", product_images=("a",),
    )

    def test_provider_diff_prefers_exportable_archives_and_rejects_shadowing(self) -> None:
        hidden = parse_readelf_symbols(
            "File: x.a(m.o)\n     1: 00000000 4 FUNC GLOBAL HIDDEN 2 __aeabi_memcpy\n",
            default_source="builtins")
        exported = parse_readelf_symbols(
            "     1: 00000000 4 FUNC GLOBAL DEFAULT 2 __stack_chk_fail\n", default_source="u")
        shims = parse_readelf_symbols(
            "     1: 00000000 4 FUNC GLOBAL DEFAULT 2 __aeabi_memcpy\n"
            "     2: 00000000 4 FUNC GLOBAL DEFAULT 2 __stack_chk_fail\n"
            "     3: 00000000 0 NOTYPE GLOBAL DEFAULT UND memcpy\n", default_source="shims")
        diff = provider_diff(self.requirements, shims=shims, builtins=hidden, libunwind=exported)
        status = {item["symbol"]: item["status"] for item in diff["symbols"]}
        self.assertEqual(status, {"__aeabi_memcpy": "provided",
                                  "__stack_chk_fail": "shim_shadows_archive"})
        self.assertEqual(diff["decision"], "FAIL")
        diff = provider_diff(self.requirements, shims=shims[:1], builtins=hidden, libunwind=[])
        self.assertEqual(diff["status_counts"], {"missing": 1, "provided": 1})

    def _output(self, families: list[tuple[int, int, int, int, int, int]], *,
                status: int = 0, digest: bytes = b"\x11" * 32,
                mismatches: list[tuple[int, int]] = ()) -> bytes:
        body = b"".join(struct.pack("<IIQQQQ32s", family, fstatus, first, count, run,
                                    bad, b"\x22" * 32)
                        for family, fstatus, first, count, run, bad in families)
        records = b"".join(struct.pack("<IIQ8I8I", family, 0, trial, *(1,) * 8, *(2,) * 8)
                           for family, trial in mismatches)
        total = 104 + len(body) + len(records)
        header = struct.pack("<12I32sQ4I", SR_SUPPORT_ORACLE_OUTPUT_MAGIC, 1, 104, total, status,
                             0, len(families), 104, len(mismatches), 104 + len(body), 9, 0,
                             digest, 5_000_000, 0, 0, 0, 0)
        return header + body + records

    def _client(self, cache: Path, policy: str, outputs: list[bytes]) -> tuple[SrSupportHttpClient, list[str]]:
        client = SrSupportHttpClient.__new__(SrSupportHttpClient)
        client.cache_dir, client.cache_read_policy = cache, policy
        client.capabilities = {
            "provider_identity": "provider", "capability_identity": "capability",
            "worker_session_generation": 1,
            "limits": {"max_batch_bytes": 1 << 20, "max_output_bytes": 1 << 20,
                       "max_wall_time_ms": 1000},
        }
        calls: list[str] = []
        submitted: dict[str, str] = {}

        def request(method: str, path: str, value: object = None, **_: object) -> dict:
            calls.append(path)
            if path == "/v1/sr-support/jobs":
                submitted["identity"] = value["request_identity"]
                return {"request_identity": value["request_identity"], "job_id": "support-1"}
            if path.endswith("/wait"):
                raw = outputs.pop(0)
                return {"request_identity": submitted["identity"], "job_id": "support-1",
                        "status": "completed", "output_hex": raw.hex(), "output_bytes": len(raw)}
            return {}
        client._request_idempotent = request
        return client, calls

    def test_layout_dependent_results_are_never_cached_or_replay_compared(self) -> None:
        # find_exidx answers with live module addresses: a reboot between
        # fresh runs changes the bytes without any semantic change.
        exidx = encode_support_batch(
            b"\x7fELF-image", table_rva=0x100,
            exports=[SupportExport(FAMILY_FIND_EXIDX, 1, 0x200, "__gnu_Unwind_Find_exidx")],
            families=[SupportFamilyRequest(FAMILY_FIND_EXIDX, 7, 0, 5)])
        memcpy = encode_support_batch(
            b"\x7fELF-image", table_rva=0x100,
            exports=[SupportExport(FAMILY_MEMCPY, 1, 0x200, "__aeabi_memcpy")],
            families=[SupportFamilyRequest(FAMILY_MEMCPY, 7, 0, 5)])
        self.assertTrue(layout_dependent_support_batch(exidx))
        self.assertFalse(layout_dependent_support_batch(memcpy))
        before = self._output([(FAMILY_FIND_EXIDX, 0, 0, 5, 5, 0)], digest=b"\x11" * 32)
        after = self._output([(FAMILY_FIND_EXIDX, 0, 0, 5, 5, 0)], digest=b"\x33" * 32)
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            for policy in ("fresh", "reuse"):
                client, calls = self._client(cache, policy, [before, after])
                first, first_hit, _ = client.execute(exidx, run_label="exidx")
                second, second_hit, _ = client.execute(exidx, run_label="exidx")
                self.assertFalse(first_hit or second_hit)
                self.assertNotEqual(first, second)
                self.assertEqual(calls.count("/v1/sr-support/jobs"), 2)
            self.assertFalse((cache / "accepted").exists())
            # Batch-determined families keep the cache and its replay guard.
            plain = [self._output([(FAMILY_MEMCPY, 0, 0, 5, 5, 0)], digest=d)
                     for d in (b"\x11" * 32, b"\x33" * 32)]
            client, calls = self._client(cache, "reuse", [plain[0]])
            client.execute(memcpy, run_label="memcpy")
            self.assertTrue(client.execute(memcpy, run_label="memcpy")[1])
            self.assertEqual(calls.count("/v1/sr-support/jobs"), 1)
            client, _ = self._client(cache, "fresh", [plain[1]])
            with self.assertRaisesRegex(InputError, "fresh replay differs"):
                client.execute(memcpy, run_label="memcpy")

    def test_equivalence_report_requires_complete_matching_trials(self) -> None:
        requests = [SupportFamilyRequest(FAMILY_MEMCPY, 1, 0, 100_000),
                    SupportFamilyRequest(FAMILY_STACK_CHECK, 1, 0, 64)]
        good = parse_support_output(self._output(
            [(FAMILY_MEMCPY, 0, 0, 100_000, 100_000, 0), (FAMILY_STACK_CHECK, 0, 0, 64, 64, 0)]))
        report = support_equivalence_report(good, requirements=self.requirements,
                                            image_sha256=("11" * 32), families=requests)
        self.assertEqual(report["decision"], "PASS", report["reasons"])
        bad = parse_support_output(self._output(
            [(FAMILY_MEMCPY, 0, 0, 100_000, 100_000, 1), (FAMILY_STACK_CHECK, 0, 0, 64, 64, 0)],
            mismatches=[(FAMILY_MEMCPY, 42)]))
        report = support_equivalence_report(bad, requirements=self.requirements,
                                            image_sha256=("11" * 32), families=requests)
        self.assertIn("family_mismatches:memcpy", report["reasons"])
        self.assertEqual(report["mismatch_records"][0]["trial"], 42)
        report = support_equivalence_report(good, requirements=self.requirements,
                                            image_sha256=("33" * 32), families=requests)
        self.assertIn("image_identity_differs", report["reasons"])
        short = parse_support_output(self._output(
            [(FAMILY_MEMCPY, 0, 0, 10, 10, 0), (FAMILY_STACK_CHECK, 0, 0, 64, 64, 0)]))
        report = support_equivalence_report(
            short, requirements=self.requirements, image_sha256=("11" * 32),
            families=[SupportFamilyRequest(FAMILY_MEMCPY, 1, 0, 10), requests[1]])
        self.assertIn("insufficient_trials:__aeabi_memcpy", report["reasons"])

    def test_output_parser_rejects_inconsistent_layouts(self) -> None:
        raw = bytearray(self._output([(FAMILY_MEMCPY, 0, 0, 5, 5, 0)]))
        struct.pack_into("<I", raw, 12, len(raw) + 1)
        with self.assertRaisesRegex(InputError, "header is invalid"):
            parse_support_output(bytes(raw))
        with self.assertRaisesRegex(InputError, "layout is invalid"):
            parse_support_output(self._output([(FAMILY_MEMCPY, 0, 0, 5, 5, 0)], status=3))
        with self.assertRaisesRegex(InputError, "family result is invalid"):
            parse_support_output(self._output([(FAMILY_MEMCPY, 0, 0, 5, 6, 0)]))

    def test_family_plan_and_merge_cover_every_required_family(self) -> None:
        shards = equivalence_family_plan(self.requirements, seed=3, trials=100_000,
                                         shard_trials=40_000)
        memcpy = [shard[0] for shard in shards if shard[0].family == FAMILY_MEMCPY]
        self.assertEqual([(item.first_trial, item.trial_count) for item in memcpy],
                         [(0, 40_000), (40_000, 40_000), (80_000, 20_000)])
        self.assertTrue(any(shard[0].family == FAMILY_STACK_CHECK for shard in shards))
        first = parse_support_output(self._output([(FAMILY_MEMCPY, 0, 0, 5, 5, 0)]))
        second = parse_support_output(self._output([(FAMILY_FIND_EXIDX, 0, 0, 5, 5, 0)]))
        merged = merge_support_results([first, second])
        self.assertIsInstance(merged, SupportOracleResult)
        self.assertEqual([item.family for item in merged.families],
                         [FAMILY_MEMCPY, FAMILY_FIND_EXIDX])
        with self.assertRaisesRegex(InputError, "different images"):
            merge_support_results([first, parse_support_output(
                self._output([(FAMILY_MEMCPY, 0, 0, 5, 5, 0)], digest=b"\x44" * 32))])

    def test_image_table_fill_refuses_a_filled_or_overfull_table(self) -> None:
        image = bytearray(4096)
        struct.pack_into("<4I", image, 64, SR_SUPPORT_TABLE_MAGIC, 1, 64, 0)
        ranges = [SupportLoadRange(0x1000_0000, 0x1000_1000, 0x1000_0800, 4)]
        fill_support_image_table(image, 64, ranges)
        self.assertEqual(struct.unpack_from("<4I", image, 64)[3], 1)
        self.assertEqual(struct.unpack_from("<4I", image, 80), (0x1000_0000, 0x1000_1000,
                                                                0x1000_0800, 4))
        with self.assertRaisesRegex(InputError, "unfilled v1 table"):
            fill_support_image_table(image, 64, ranges)
        fresh = bytearray(4096)
        struct.pack_into("<4I", fresh, 0, SR_SUPPORT_TABLE_MAGIC, 1, 64, 0)
        with self.assertRaisesRegex(InputError, "capacity"):
            fill_support_image_table(fresh, 0, ranges * 65)


# ---------------------------------------------------------------------------
# Host-compiled shims against an independent model of bionic (Android 11).


class _BionicAtexit:
    """libc/stdlib/atexit.c (OpenBSD-derived), flattened to one list."""

    def __init__(self) -> None:
        self.entries: list[list[object]] = []
        self.generation = 0
        self.depth = 0

    def register(self, function, argument, dso) -> int:
        if function is None:
            return -1
        self.entries.append([function, argument, dso])
        self.generation += 1
        return 0

    def finalize(self, dso) -> None:
        self.depth += 1
        generation = self.generation
        again = True
        while again:
            again = False
            index = len(self.entries) - 1
            while index >= 0:
                entry = self.entries[index]
                if entry[0] is not None and (dso is None or entry[2] == dso):
                    function, argument = entry[0], entry[1]
                    entry[0] = None
                    function(argument)
                    if generation != self.generation:
                        generation = self.generation
                        again = True
                        break
                index -= 1
        self.depth -= 1
        if dso is None and self.depth == 0:
            self.entries = []


class _ModelRunner:
    """Mirrors the harness: handlers always act on the current scenario, so a
    handler registered by an earlier scenario runs against the current one."""

    def __init__(self, model: _BionicAtexit) -> None:
        self.model = model
        self.actions: list[tuple[int, int, int, int, int]] = []
        self.events: list[int] = []
        self.depth = 0
        self.handlers = [self._handler(number) for number in range(8)]

    def _handler(self, number: int):
        def call(argument: int) -> None:
            self.events.append(0x2000_0000 | number << 20 | (argument & 0xFFFFF))
            if argument < len(self.actions) and self.depth < 8:
                self.depth += 1
                self.execute(self.actions[argument])
                self.depth -= 1
        return call

    def run(self, actions: list, ops: list) -> list[int]:
        self.actions = actions
        self.events = []
        self.depth = 0
        for op in ops:
            self.execute(op)
        return self.events

    def execute(self, action: tuple[int, int, int, int, int]) -> None:
        kind, via, handler, token, argument = action
        dso = None if token >= 4 else token
        if kind == 1:
            function = None if handler >= 8 else self.handlers[handler]
            result = self.model.register(function, argument, dso)
            self.events.append(0x1000_0000 | via << 20 | (result & 0xFFFFF))
        else:
            self.model.finalize(dso)
            self.events.append(0x3000_0000 | token << 20)


def _random_action(rng: random.Random, null_scenario: bool, first: int, count: int,
                   nested: bool) -> tuple[int, int, int, int, int]:
    if rng.randrange(100) < (30 if nested else 35):
        token = 4 if null_scenario and rng.randrange(8) == 0 else rng.randrange(4)
        return (2, 0, 0, token, 0xFFFF)
    argument = first + rng.randrange(count - first) if first < count and rng.randrange(3) else 0xFFFF
    return (1, rng.randrange(2), 8 if rng.randrange(32) == 0 else rng.randrange(8),
            4 if rng.randrange(10) == 0 else rng.randrange(4), argument)


@unittest.skipUnless(GCC, "a host C compiler is required")
class SupportShimHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory()
        root = Path(cls._temporary.name)
        (root / "android").mkdir()
        (root / "android" / "log.h").write_text(
            "#define ANDROID_LOG_FATAL 7\n"
            "int __android_log_write(int, const char *, const char *);\n")
        renames = [f"-D{name}=sr_test_{target}" for name, target in (
            ("__cxa_atexit", "cxa_atexit"), ("__aeabi_atexit", "aeabi_atexit"),
            ("__cxa_finalize", "cxa_finalize"), ("__gnu_Unwind_Find_exidx", "find_exidx"),
            ("__stack_chk_fail", "stack_chk_fail"))]
        cls.harness = root / "host_shim_harness"
        subprocess.run([
            GCC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-DSR_GUEST_SUPPORT_HOST_TEST", *renames, f"-I{root}", f"-I{SUPPORT_SOURCES}",
            str(SUPPORT_SOURCES / "shims.c"),
            str(SUPPORT_SOURCES / "tests" / "host_shim_harness.c"),
            "-o", str(cls.harness),
        ], check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _run(self, text: str) -> list[str]:
        completed = subprocess.run([str(self.harness)], input=text, text=True,
                                   capture_output=True, check=True)
        return completed.stdout.splitlines()

    def _compare(self, scenarios: list[tuple[list, list]]) -> list[list[int]]:
        lines = ["atexit"]
        for actions, ops in scenarios:
            lines.append(f"S {len(ops)} {len(actions)}")
            lines += [f"A {' '.join(map(str, item))}" for item in actions]
            lines += [f"O {' '.join(map(str, item))}" for item in ops]
        observed = [
            [int(value, 16) for value in line.split()[2:]]
            for line in self._run("\n".join(lines) + "\n")
        ]
        runner = _ModelRunner(_BionicAtexit())
        expected = [runner.run(actions, ops) for actions, ops in scenarios]
        self.assertEqual(observed, expected)
        return observed

    def test_nested_finalize_preserves_each_call_generation(self) -> None:
        # t0 handler (action 0) finalizes t1; the t1 handler (action 1)
        # registers a t0 handler.  Both active scans observe the generation
        # change independently, so the outer t0 scan calls the new handler.
        actions = [(2, 0, 0, 1, 0xFFFF), (1, 0, 5, 0, 0xFFFF)]
        ops = [(1, 0, 3, 1, 1), (1, 1, 2, 0, 0), (2, 0, 0, 0, 0xFFFF)]
        events = self._compare([(actions, ops)])[0]
        called = [event for event in events if event >> 28 == 2]
        self.assertEqual(called, [0x2020_0000, 0x2030_0001, 0x2050_FFFF])

    def test_null_handler_is_rejected_without_registration(self) -> None:
        events = self._compare([([], [(1, 0, 8, 0, 0xFFFF),
                                      (2, 0, 0, 0, 0xFFFF)])])[0]
        self.assertEqual(events, [0x100F_FFFF, 0x3000_0000])

    def test_randomized_scenarios_match_the_bionic_model(self) -> None:
        rng = random.Random(0x5352_4331)
        scenarios = []
        for _ in range(400):
            null_scenario = rng.randrange(16) == 0
            count = rng.randrange(17)
            actions = [_random_action(rng, null_scenario, index + 1, count, True)
                       for index in range(count)]
            ops = [_random_action(rng, null_scenario, 0, count, False)
                   for _ in range(2 + rng.randrange(11))]
            if null_scenario:
                ops[-1] = (2, 0, 0, 4, 0xFFFF)
            scenarios.append((actions, ops))
        self._compare(scenarios)

    def test_find_exidx_matches_first_containing_range(self) -> None:
        rng = random.Random(7)
        ranges = []
        base = 0x1000_0000
        for _ in range(12):
            start = base + rng.randrange(0x1000, 0x8000)
            end = start + rng.randrange(1, 0x20000)
            exidx = 0 if rng.randrange(4) == 0 else start + 0x100
            ranges.append((start, end, exidx, 0 if exidx == 0 else rng.randrange(1, 900)))
            base = end
        queries = [rng.randrange(1 << 32) for _ in range(200)]
        for start, end, _, _ in ranges:
            queries += [start, end - 1, end, start - 1]
        text = ["exidx", f"T {len(ranges)}"]
        text += [" ".join(f"{value:x}" for value in item) for item in ranges]
        text += [f"Q {len(queries)}"] + [f"{value:x}" for value in queries]
        observed = [tuple(int(value, 16) for value in line.split()[1:])
                    for line in self._run("\n".join(text) + "\n")]
        expected = []
        for pc in queries:
            match = next((item for item in ranges if item[0] <= pc < item[1]), None)
            expected.append((0, 0) if match is None else (match[2], match[3]))
        self.assertEqual(observed, expected)


if __name__ == "__main__":
    unittest.main()
