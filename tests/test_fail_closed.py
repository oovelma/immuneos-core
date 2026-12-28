#!/usr/bin/env python3
"""Fail-closed verification, key storage and offline checks."""
import ast
import contextlib
import copy
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ed25519

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import generate_envelope as gen
import run_checkup
import signer
import verify


class TestFailClosed(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.work = self.tmp / "work"
        self.work.mkdir()
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        PYTHONDONTWRITEBYTECODE="1")
        (self.work / "ACCEPTANCE.txt").write_text("approved for local test\n", encoding="utf-8")
        (self.work / "manifest.json").write_text('{"version": "0.1.0"}', encoding="utf-8")
        result = self.run_tool("run_checkup.py")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.key_dir = self.home / ".immuneos-core" / "keys"
        self.priv = self.key_dir / "device-local.priv"
        self.pub = self.key_dir / "device-local.pub"
        self.private_key = ed25519.Ed25519PrivateKey.from_private_bytes(self.priv.read_bytes())
        self.path = self.work / "run-out" / "envelope.json"
        self.envelope = json.loads(self.path.read_text(encoding="utf-8"))

    def run_tool(self, name, *args):
        return subprocess.run([sys.executable, str(TOOLS / name), *map(str, args)],
                              cwd=self.work, env=self.env, capture_output=True, text=True)

    def check(self, *args, key=True):
        cli = [self.path]
        if key:
            cli.append(self.pub)
        result = self.run_tool("verify.py", *cli, *args)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def assertPass(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "pass")
        return json.loads(result.stdout)

    def assertFail(self, result, reason=None):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["status"], "fail")
        if reason:
            self.assertIn(reason, data["reason"])

    def save(self, data, sign=False, path=None):
        data = copy.deepcopy(data)
        if sign:
            gen.sign_envelope(data, self.private_key)
        (path or self.path).write_text(json.dumps(data), encoding="utf-8")
        return data

    def bound_args(self):
        return ["--manifest", self.work / "manifest.json",
                "--acceptance", self.work / "ACCEPTANCE.txt",
                "--log", self.work / "run-out" / "checkup.log"]

    def test_valid_envelope_and_bound_files(self):
        data = self.assertPass(self.check(*self.bound_args()))
        self.assertTrue(data["signature_verified"])
        self.assertFalse(data["expired"])
        expected = verify.sha256_hex(verify.canonical_json(self.envelope).encode("utf-8"))
        self.assertEqual(data["envelope_sha256"], expected)

    def test_modified_payload(self):
        data = copy.deepcopy(self.envelope)
        data["package_version"] = "0.1.1"
        self.save(data)
        self.assertFail(self.check(), "signature invalid")

    def test_bad_signature(self):
        data = copy.deepcopy(self.envelope)
        sig = data["signatures"][0]["sig"]
        data["signatures"][0]["sig"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        self.save(data)
        self.assertFail(self.check(), "signature invalid")

    def test_wrong_public_key(self):
        _, _ = gen.generate_keypair(str(self.tmp / "other"))
        result = self.run_tool("verify.py", self.path, self.tmp / "other.pub")
        self.assertFail(result, "signature invalid")

    def test_missing_key(self):
        self.assertFail(self.check(key=False), "public key required")
        self.pub.unlink()
        self.assertFail(self.check(), "public key")

    def test_invalid_public_key_format(self):
        for content in (b"", b"abc", b"x" * 31, b"x" * 33, b"-----BEGIN PUBLIC KEY-----"):
            with self.subTest(content=content):
                self.pub.write_bytes(content)
                self.assertFail(self.check(), "32-byte")

    def test_public_key_permissions_and_symlink(self):
        self.pub.chmod(0o666)
        self.assertFail(self.check(), "writable")
        self.pub.chmod(0o644)
        link = self.tmp / "link.pub"
        link.symlink_to(self.pub)
        self.assertFail(self.run_tool("verify.py", self.path, link), "symbolic link")

    def test_unsupported_or_extra_bad_signature(self):
        for alg in ("ecdsa-p256", "ml-dsa-65", "ml-dsa-87", "none"):
            with self.subTest(alg=alg):
                data = copy.deepcopy(self.envelope)
                data["signatures"].append(dict(data["signatures"][0], alg=alg))
                self.save(data)
                self.assertFail(self.check(), "unsupported signature algorithm")
        data = copy.deepcopy(self.envelope)
        data["signatures"].append(dict(data["signatures"][0], sig="00" * 64))
        self.save(data)
        self.assertFail(self.check(), "signature invalid")

    def test_malformed_signatures(self):
        for signatures in ([], None, "abc", [None], [{}],
                           [{"alg": "ed25519", "key_id": "device-local-001", "sig": "zz"}]):
            with self.subTest(signatures=signatures):
                data = copy.deepcopy(self.envelope)
                data["signatures"] = signatures
                self.save(data)
                self.assertFail(self.check())

    def test_expired_envelope(self):
        data = copy.deepcopy(self.envelope)
        data["policy_envelope"]["valid_until"] = "2020-01-01T00:00:00Z"
        self.save(data, sign=True)
        self.assertFail(self.check(), "envelope expired")
        allowed = self.assertPass(self.check("--allow-expired"))
        self.assertTrue(allowed["expired"])
        data["package_version"] = "changed"
        self.save(data)
        self.assertFail(self.check("--allow-expired"), "signature invalid")

    def test_exact_expiry_fails(self):
        expiry = datetime.fromisoformat(self.envelope["policy_envelope"]["valid_until"].replace("Z", "+00:00"))
        with mock.patch.object(verify, "datetime") as clock:
            clock.now.return_value = expiry
            clock.fromisoformat.side_effect = datetime.fromisoformat
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = verify.verify_envelope(self.path, self.pub)
        self.assertEqual(code, 1)
        self.assertIn("expired", out.getvalue())

    def test_invalid_expiry_fails_even_with_allow_expired(self):
        for value in (None, "", False, 0, [], "tomorrow", "2030-01-01",
                      "2030-01-01T00:00:00", "2030-02-30T00:00:00Z",
                      "2030-01-01T00:00:00+99:00"):
            with self.subTest(value=value):
                data = copy.deepcopy(self.envelope)
                data["policy_envelope"]["valid_until"] = value
                self.save(data, sign=True)
                self.assertFail(self.check(), "invalid timestamp")
                self.assertFail(self.check("--allow-expired"), "invalid timestamp")

    def test_timezone_offset_expiry(self):
        future = datetime.now(timezone(timedelta(hours=2))) + timedelta(hours=2)
        data = copy.deepcopy(self.envelope)
        data["policy_envelope"]["valid_until"] = future.isoformat(timespec="seconds")
        self.save(data, sign=True)
        self.assertPass(self.check())

    def chain(self):
        previous = self.tmp / "previous.json"
        previous.write_text(json.dumps(self.envelope), encoding="utf-8")
        digest = verify.sha256_hex(verify.canonical_json(self.envelope).encode("utf-8"))
        data = copy.deepcopy(self.envelope)
        data["prev_envelope_sha256"] = digest
        self.save(data, sign=True)
        return previous

    def test_valid_chain(self):
        previous = self.chain()
        data = self.assertPass(self.check("--previous", previous))
        self.assertTrue(data["chain_verified"])

    def test_broken_chain(self):
        previous = self.chain()
        self.assertFail(self.check(), "previous envelope required")
        data = json.loads(self.path.read_text())
        data["prev_envelope_sha256"] = "0" * 64
        self.save(data, sign=True)
        self.assertFail(self.check("--previous", previous), "chain mismatch")

    def test_tampered_or_missing_previous(self):
        previous = self.chain()
        prior = copy.deepcopy(self.envelope)
        prior["package_version"] = "tampered"
        self.save(prior, path=previous)
        self.assertFail(self.check("--previous", previous), "previous envelope invalid")
        previous.unlink()
        self.assertFail(self.check("--previous", previous), "previous envelope invalid")

    def test_unexpected_previous_for_first_envelope(self):
        previous = self.tmp / "previous.json"
        previous.write_text(json.dumps(self.envelope))
        self.assertFail(self.check("--previous", previous), "chain mismatch")

    def test_expired_historical_predecessor(self):
        prior = copy.deepcopy(self.envelope)
        prior["policy_envelope"]["valid_until"] = "2020-01-01T00:00:00Z"
        prior = self.save(prior, sign=True, path=self.tmp / "previous.json")
        data = copy.deepcopy(self.envelope)
        data["prev_envelope_sha256"] = verify.sha256_hex(verify.canonical_json(prior).encode())
        self.save(data, sign=True)
        self.assertPass(self.check("--previous", self.tmp / "previous.json"))

    def test_bound_files_changed_or_missing(self):
        files = {
            "--manifest": self.work / "manifest.json",
            "--acceptance": self.work / "ACCEPTANCE.txt",
            "--log": self.work / "run-out" / "checkup.log",
        }
        for flag, path in files.items():
            with self.subTest(flag=flag):
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                self.assertFail(self.check(flag, path), "hash mismatch")
                path.unlink()
                self.assertFail(self.check(flag, path), "could not be read")
                self.assertFail(self.check(flag, self.work), "could not be read")
                path.write_bytes(original)

    def test_schema_violations(self):
        schema = json.loads((ROOT / "schema" / "envelope.schema.json").read_text())
        self.assertEqual(set(schema["required"]), set(verify.REQUIRED))
        self.assertEqual(set(schema["properties"]), set(verify.REQUIRED + verify.OPTIONAL))
        for field in schema["required"]:
            with self.subTest(missing=field):
                data = copy.deepcopy(self.envelope)
                del data[field]
                self.save(data, sign=(field != "signatures"))
                self.assertFail(self.check(), "missing field")
        changes = [
            ("schema_version", "2.0"),
            ("timestamp_utc", "invalid"),
            ("package_version", 1),
            ("manifest_sha256", "ABC"),
            ("prev_envelope_sha256", "bad"),
            ("verification_result", "fail"),
            ("verification_result", "not-run"),
            ("hash_alg", "md5"),
            ("policy_envelope", None),
            ("policy_envelope", {}),
            ("valid_until", "2020-01-01T00:00:00Z"),
        ]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                data = copy.deepcopy(self.envelope)
                data[field] = value
                self.save(data, sign=True)
                self.assertFail(self.check())

    def test_ambiguous_or_invalid_json(self):
        original = json.dumps(self.envelope)
        cases = [
            b"", b"[]", b"null", b"42", b'"text"', b"\xff",
            (original[:-1] + ', "schema_version": "1.0"}').encode(),
            original.replace('"purpose": "local-checkup"',
                             '"purpose": "other", "purpose": "local-checkup"').encode(),
            (original[:-1] + ', "extra": NaN}').encode(),
            (original[:-1] + ', "extra": Infinity}').encode(),
            (original[:-1] + ', "extra": 1e999}').encode(),
            (original[:-1] + ', "extra": "\\ud800"}').encode(),
            original.encode("utf-16"),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:60]):
                self.path.write_bytes(raw)
                self.assertFail(self.check())

    def test_missing_envelope(self):
        self.path.unlink()
        self.assertFail(self.check(), "parse error")

    def test_structural_only_does_not_claim_signature(self):
        data = self.assertPass(self.check("--structural-only", key=False))
        self.assertFalse(data["signature_verified"])
        self.assertFalse(data["chain_verified"])

    def test_cli_usage_error(self):
        result = self.run_tool("verify.py")
        self.assertEqual(result.returncode, 2)
        result = self.check("--unknown")
        self.assertEqual(result.returncode, 2)

    def mode(self, path):
        return stat.S_IMODE(path.stat().st_mode)

    def test_all_key_generators_create_private_mode_600(self):
        self.assertEqual(self.mode(self.priv), 0o600)
        old = os.umask(0)
        try:
            gen.generate_keypair(str(self.tmp / "generated"))
            signer.LocalFileSigner(self.tmp / "signer")
            run_checkup.load_or_generate_key(self.tmp / "checkup")
        finally:
            os.umask(old)
        for path in (self.tmp / "generated.priv", self.tmp / "signer" / "device-local.priv",
                     self.tmp / "checkup" / "device-local.priv"):
            self.assertEqual(self.mode(path), 0o600)

    def test_private_key_is_restricted_before_writing(self):
        import keys
        observed = []
        original = os.fdopen

        def inspect(fd, *args, **kwargs):
            observed.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return original(fd, *args, **kwargs)

        with mock.patch.object(keys.os, "fdopen", side_effect=inspect):
            keys._write_new(self.tmp / "new.priv", b"test", 0o600)
        self.assertEqual(observed, [0o600])

    def test_existing_keys_reused_and_not_overwritten(self):
        original = self.priv.read_bytes()
        result = self.run_tool("run_checkup.py")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.priv.read_bytes(), original)
        prefix = str(self.key_dir / "device-local")
        with self.assertRaises(FileExistsError):
            gen.generate_keypair(prefix)
        self.assertEqual(self.priv.read_bytes(), original)

    def assertCheckupFailsCleanly(self):
        result = self.run_tool("run_checkup.py")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "fail")
        self.assertFalse((self.work / "run-out" / "envelope.json").exists())
        self.assertFalse((self.work / "run-out" / "status.json").exists())

    def test_insecure_private_key_rejected_by_all_loaders(self):
        self.priv.chmod(0o644)
        self.assertCheckupFailsCleanly()
        with self.assertRaises(ValueError):
            signer.LocalFileSigner(self.key_dir)
        (self.work / "device-local.priv").write_bytes(self.priv.read_bytes())
        (self.work / "device-local.priv").chmod(0o644)
        (self.work / "device-local.pub").write_bytes(self.pub.read_bytes())
        result = self.run_tool("generate_envelope.py")
        self.assertEqual(result.returncode, 1)
        self.assertIn("0600", result.stdout)

    def test_mismatched_or_missing_public_key_stops_checkup(self):
        gen.generate_keypair(str(self.tmp / "other"))
        self.pub.write_bytes((self.tmp / "other.pub").read_bytes())
        self.assertCheckupFailsCleanly()
        self.pub.unlink()
        self.assertCheckupFailsCleanly()
        self.assertTrue(self.priv.exists())

    def test_symlink_private_key_rejected(self):
        target = self.tmp / "saved.priv"
        self.priv.rename(target)
        self.priv.symlink_to(target)
        self.assertCheckupFailsCleanly()
        target.unlink()
        self.assertCheckupFailsCleanly()
        self.assertFalse(target.exists())

    def test_invalid_manifest_stops_checkup(self):
        for content in ("not json", "[]", '{"a": 1, "a": 2}', '{"a": NaN}'):
            with self.subTest(content=content):
                (self.work / "manifest.json").write_text(content)
                self.assertCheckupFailsCleanly()

    def test_missing_manifest_stops_checkup(self):
        (self.work / "manifest.json").unlink()
        self.assertCheckupFailsCleanly()

    def test_demo_generator_requires_approval_and_creates_valid_envelope(self):
        (self.work / "examples").mkdir()
        (self.work / "ACCEPTANCE.txt").unlink()
        result = self.run_tool("generate_envelope.py")
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.work / "device-local.priv").exists())
        (self.work / "ACCEPTANCE.txt").write_text("approved\n")
        result = self.run_tool("generate_envelope.py")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(self.work / "device-local.priv"), 0o600)
        self.assertPass(self.run_tool("verify.py", self.work / "examples" / "generated-envelope.json",
                                      self.work / "device-local.pub"))


class TestOffline(unittest.TestCase):
    def test_no_network_imports(self):
        forbidden = {
            "socket", "ssl", "urllib", "http", "requests", "httpx", "aiohttp",
            "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc",
            "socketserver", "asyncio", "webbrowser", "websocket", "websockets",
            "dns", "paramiko", "grpc", "ctypes",
        }
        files = sorted(list((ROOT / "tools").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")))
        self.assertTrue(files)
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                elif isinstance(node, ast.Call):
                    func = node.func
                    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
                    if name in ("__import__", "import_module"):
                        self.fail(f"dynamic import in {path.relative_to(ROOT)}:{node.lineno}")
                for name in names:
                    with self.subTest(file=str(path.relative_to(ROOT)), module=name):
                        self.assertNotIn(name.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
