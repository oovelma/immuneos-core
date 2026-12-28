#!/usr/bin/env python3
"""Tests for optional linking between local check-up envelopes."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS))
import run_checkup
import verify


class TestChainedCheckup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.home = self.work / "home"
        self.home.mkdir()
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        PYTHONDONTWRITEBYTECODE="1")
        (self.work / "ACCEPTANCE.txt").write_text("approved\n", encoding="utf-8")
        (self.work / "manifest.json").write_text('{"version": "0.1.0"}', encoding="utf-8")
        self.current = self.work / "run-out" / "envelope.json"
        self.first = self.work / "first-envelope.json"
        self.pub = self.home / ".immuneos-core" / "keys" / "device-local.pub"
        self.ok(self.tool("run_checkup.py"))
        self.first.write_bytes(self.current.read_bytes())

    def tool(self, name, *args):
        return subprocess.run([sys.executable, str(TOOLS / name), *map(str, args)],
                              cwd=self.work, env=self.env, capture_output=True, text=True)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["status"], "pass")
        return data

    def assertClearedFailure(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "fail")
        out = self.work / "run-out"
        self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

    def reset_output(self):
        self.ok(self.tool("run_checkup.py"))

    def test_default_remains_unchained(self):
        self.assertIsNone(json.loads(self.first.read_text())["prev_envelope_sha256"])
        self.reset_output()
        self.assertIsNone(json.loads(self.current.read_text())["prev_envelope_sha256"])

    def test_chained_checkup_verifies(self):
        first = json.loads(self.first.read_text(encoding="utf-8"))
        # Formatting changes must not change the canonical hash.
        self.first.write_text(json.dumps(first, separators=(",", ":")), encoding="utf-8")
        self.ok(self.tool("run_checkup.py", "--previous", self.first))
        second = json.loads(self.current.read_text(encoding="utf-8"))
        expected = verify.sha256_hex(verify.canonical_json(first).encode("utf-8"))
        self.assertEqual(second["prev_envelope_sha256"], expected)

        result = self.ok(self.tool("verify.py", self.current, self.pub, "--previous", self.first))
        self.assertTrue(result["signature_verified"])
        self.assertTrue(result["chain_verified"])
        self.ok(self.tool("verify.py", self.current, self.pub, "--previous", self.first,
                          "--manifest", "manifest.json", "--acceptance", "ACCEPTANCE.txt",
                          "--log", "run-out/checkup.log"))

    def test_missing_previous_fails_and_clears_output(self):
        self.assertClearedFailure(self.tool("run_checkup.py", "--previous", self.work / "missing.json"))

    def test_malformed_previous_fails_and_clears_output(self):
        cases = [b"", b"{not json", b"\xff", b"[]", b"null",
                 b'{"a": 1, "a": 2}', b'{"a": NaN}']
        previous = self.work / "bad.json"
        for content in cases:
            with self.subTest(content=content):
                self.reset_output()
                previous.write_bytes(content)
                self.assertClearedFailure(self.tool("run_checkup.py", "--previous", previous))

    def test_unreadable_previous_fails_and_clears_output(self):
        self.assertClearedFailure(self.tool("run_checkup.py", "--previous", self.work))

        self.reset_output()
        cwd = os.getcwd()
        try:
            os.chdir(self.work)
            with mock.patch.dict(os.environ, self.env), \
                 mock.patch.object(sys, "argv", ["run_checkup.py", "--previous", str(self.first)]), \
                 mock.patch.object(verify, "_open_regular", side_effect=PermissionError("permission denied")), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                code = run_checkup.main()
            self.assertNotEqual(code, 0)
            self.assertIn("permission denied", output.getvalue())
            self.assertEqual(list((self.work / "run-out").iterdir()), [])
        finally:
            os.chdir(cwd)

    def test_tampered_previous_fails_and_clears_output(self):
        first = json.loads(self.first.read_text())
        first["package_version"] = "tampered"
        self.first.write_text(json.dumps(first))
        self.assertClearedFailure(self.tool("run_checkup.py", "--previous", self.first))

    def test_previous_inside_output_is_preserved_and_rejected(self):
        original = self.current.read_bytes()
        link = self.work / "link.json"
        link.symlink_to(self.current)
        for path in (Path("run-out/envelope.json"), self.current, link):
            with self.subTest(path=str(path)):
                result = self.tool("run_checkup.py", "--previous", path)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("copy it outside", result.stdout)
                self.assertEqual(self.current.read_bytes(), original)

    def test_chained_checkup_still_requires_approval(self):
        (self.work / "ACCEPTANCE.txt").unlink()
        self.assertClearedFailure(self.tool("run_checkup.py", "--previous", self.first))

    def test_missing_previous_argument_fails(self):
        for args in (["--previous"], ["--previous="], ["--unknown"]):
            with self.subTest(args=args):
                result = self.tool("run_checkup.py", *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout)["status"], "fail")


if __name__ == "__main__":
    unittest.main()
