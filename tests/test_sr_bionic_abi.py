"""Runtime guest/host layouts must equal Bionic's own ARM32 and AArch64 ABI."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sr_bionic_abi_check as abi  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class SrBionicAbiTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("ARMPORT_WORKER_HOST"), "remote NDK builder")
    def test_runtime_layouts_match_bionic(self):
        result = abi.run(os.environ["ARMPORT_WORKER_HOST"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["decision"], "PASS")
        # The two ABIs really differ where the runtime converts.
        arm32, arm64 = result["arm32"], result["arm64"]
        self.assertEqual((arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"]), (20, 24))
        self.assertEqual((arm32["passwd32.size"], arm64["passwd.gecos"]), (24, 24))
        self.assertEqual((arm32["sigaction.size"], arm32["sigaction.flags"]), (16, 8))
        self.assertEqual((arm32["ifreq.size"], arm64["ifreq.size"]), (32, 40))
        self.assertEqual((arm32["cmsghdr.size"], arm64["cmsghdr.size"]), (12, 16))

    def test_checker_rejects_glibc_addrinfo_order(self):
        """The check compares fields, so a swapped declaration cannot pass."""
        names = abi.row_names()
        with tempfile.TemporaryDirectory(prefix="sr-bionic-abi-") as temporary:
            root = Path(temporary)
            for relative in ("native/sr_hle/tests/bionic_abi_rows.inc",
                             "native/sr_marshal/sr_marshal_wide.c"):
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / relative, root / relative)
            arm32 = {name: 0 for name in names}
            arm64 = {name: 0 for name in names}
            families = abi.wide_families(root)
            for name, family in families.items():
                arm32[f"{name}.size"] = family["source_size"]
                arm64[f"{name}.size"] = family["target_size"]
                for index, (so, to, sw, tw, _kind) in enumerate(family["fields"]):
                    for values, offset, width in ((arm32, so, sw), (arm64, to, tw)):
                        values[f"{name}.{index}.off"] = offset
                        values[f"{name}.{index}.width"] = width
            for member in abi.KEY_FAMILIES["pthread32"]:
                arm32[f"pthread32.{member}.size"] = 4
            self.assertEqual(abi.check(arm32, arm64, root), [])
            # Bionic puts ai_canonname at 20 and ai_addr at 24; swap the truth.
            arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"] = 24, 20
            problems = abi.check(arm32, arm64, root)
            self.assertTrue(any(p.startswith("addrinfo32 field 5") for p in problems), problems)
            arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"] = 20, 24
            arm64["const.O_DIRECTORY"] = arm32["const.O_DIRECTORY"] + 1
            self.assertTrue(any(p.startswith("const.O_DIRECTORY") for p in abi.check(arm32, arm64, root)))


if __name__ == "__main__":
    unittest.main()


class SrPrototypeProbeTests(unittest.TestCase):
    """Catalog prototypes against header declarations (plan §1 P1/P2)."""

    def compile_local(self, headers: dict[str, str], prototypes) -> str:
        import subprocess
        with tempfile.TemporaryDirectory(prefix="sr-proto-") as temporary:
            root = Path(temporary)
            for name, text in headers.items():
                (root / name).write_text(text)
            source, _ = abi.prototype_probe(prototypes)
            (root / "probe.c").write_text(source)
            return subprocess.run(["cc", "-std=gnu11", "-fsyntax-only", "-I", str(root), "-w",
                                   "-Werror=incompatible-pointer-types", str(root / "probe.c")],
                                  capture_output=True, text=True).stderr

    @unittest.skipUnless(shutil.which("cc"), "requires a C compiler")
    def test_correct_width_mismatch_and_absent_prototypes(self):
        from armport.sr_import_contracts import Prototype
        header = "int good(int);\nlong wide(int);\nint vary(const char *, ...);\n"
        rows = {"good": Prototype("fixture.h", "int", (("int", "a"),)),
                "vary": Prototype("fixture.h", "int", (("const char *", "a"),), True),
                "wide": Prototype("fixture.h", "int", (("int", "a"),)),     # header returns long
                "gone": Prototype("fixture.h", "int", ()),
                "kept": Prototype("fixture.h", "int", ())}
        _, at = abi.prototype_probe(rows)
        diagnostics = self.compile_local({"fixture.h": header}, rows)
        problems, explained = abi.prototype_problems(diagnostics, at, {"kept": "reason"})
        self.assertEqual(problems, ["prototype wide: differs from its header declaration",
                                    "prototype gone: not declared by the headers"])
        self.assertEqual(explained, 1)
        # A stale reason for a declared or uncatalogued symbol also fails.
        problems, _ = abi.prototype_problems(diagnostics, at, {"good": "x", "none": "y", "gone": "z", "kept": "r"})
        self.assertEqual(problems, ["prototype wide: differs from its header declaration",
                                    "prototype none: absent reason but not catalogued",
                                    "prototype good: absent reason but declared"])

    def test_non_assignment_proofs_are_not_header_probed(self):
        from armport.sr_import_contracts import Prototype
        source, at = abi.prototype_probe({"a": Prototype("x.h", "int", ()),
                                          "b": Prototype("y.h", "int", (), proof="bionic_definition")})
        self.assertEqual(sorted(at.values()), ["a"])
        self.assertNotIn("y.h", source)

    def test_pass_through_pointees_need_identical_layouts(self):
        rows = [("f", "0", "int"), ("g", "1", "struct pair"), ("h", "return", "struct hidden")]
        pointees = ["int", "struct pair", "struct hidden"]
        dump = ("*** Dumping AST Record Layout\n         0 | struct sr_pointee_{n}\n"
                "         0 |   {body}\n           | [sizeof={size}, align={size}]\n\n")
        arm32 = dump.format(n=0, body="int value", size=4) + dump.format(n=1, body="long value", size=4)
        arm64 = dump.format(n=0, body="int value", size=4) + dump.format(n=1, body="long value", size=8)
        layouts = {"arm32": abi.record_layouts(arm32), "arm64": abi.record_layouts(arm64)}
        self.assertEqual(sorted(layouts["arm32"]), [0, 1])
        self.assertEqual(abi.pointer_problems(layouts, rows, pointees), [
            "pointer g.1: struct pair layout differs between ARM32 and AArch64 and has no family or adapter",
            "pointer h.return: struct hidden has no complete layout and no handle, family or adapter"])

    def test_pointer_rows_skip_declared_classes_and_adapters(self):
        from armport.sr_import_contracts import PROTOTYPES, Prototype
        rows, problems = abi.pointer_rows({
            "strlen": PROTOTYPES["strlen"],                                        # bytes
            "glGetIntegerv": PROTOTYPES["glGetIntegerv"],                          # GLint *
            "stat": PROTOTYPES["stat"],                                            # struct family
            "fixture_slots": Prototype("x.h", "int", (("long *", "a"), ("char **", "b"))),
            "fixture_array": Prototype("x.h", "int", (("const char * const *", "a"),)),
        })
        self.assertEqual(rows, [("glGetIntegerv", "1", "GLint")])
        self.assertEqual(len(problems), 1)
        self.assertIn("fixture_array.0", problems[0])


class SrBionicAbiRemoteTests(unittest.TestCase):
    def _identity_with(self, returncode, stderr):
        import subprocess
        from unittest import mock
        result = subprocess.CompletedProcess([], returncode, b"", stderr)
        builder = mock.Mock(execute=mock.Mock(return_value=result))
        with mock.patch.object(abi.RemoteBuilder, "from_env", return_value=builder):
            return abi.inputs_identity("builder.invalid")

    def test_unreachable_builder_reports_ssh_failure_not_ndk_release(self):
        from armport.errors import InputError
        with self.assertRaisesRegex(InputError, "SR_BIONIC_ABI_REMOTE: .*No route to host"):
            self._identity_with(255, b"ssh: connect to host 192.0.2.1 port 2222: No route to host\n")

    def test_missing_ndk_on_reachable_builder_stays_ndk_release_unknown(self):
        with self.assertRaisesRegex(RuntimeError, "NDK release unknown"):
            self._identity_with(1, b"cat: source.properties: No such file or directory\n")
