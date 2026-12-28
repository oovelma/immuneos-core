#!/usr/bin/env python3
"""
Real offline tamper-evident tests for ImmuneOS Core.
"""
import unittest
import tempfile
import shutil
import json
import subprocess
import os
from unittest import mock
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"
RUN_CHECKUP = str(TOOLS_DIR / "run_checkup.py")
VERIFY = str(TOOLS_DIR / "verify.py")

class TestTamperEvident(unittest.TestCase):
    def setUp(self):
        self.original_cwd = os.getcwd()
        self.tmp = Path(tempfile.mkdtemp())
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env_patch = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)})
        self.env_patch.start()
        os.chdir(self.tmp)
        (self.tmp / "ACCEPTANCE.txt").write_text("human gate present\n")
        (self.tmp / "manifest.json").write_text(json.dumps({"version": "0.1.0"}))

    def tearDown(self):
        os.chdir(self.original_cwd)
        self.env_patch.stop()
        shutil.rmtree(self.tmp)

    def test_happy_path(self):
        result = subprocess.run([sys.executable, RUN_CHECKUP], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue((self.tmp / "run-out" / "envelope.json").exists())
        self.assertTrue((self.tmp / "run-out" / "status.json").exists())

    def test_missing_gate_fails(self):
        (self.tmp / "ACCEPTANCE.txt").unlink()
        result = subprocess.run([sys.executable, RUN_CHECKUP], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.tmp / "run-out" / "status.json").exists())

    def test_empty_gate_fails(self):
        (self.tmp / "ACCEPTANCE.txt").write_text("   \n")
        result = subprocess.run([sys.executable, RUN_CHECKUP], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_envelope_tamper(self):
        subprocess.run([sys.executable, RUN_CHECKUP], check=True, capture_output=True)
        env_path = self.tmp / "run-out" / "envelope.json"
        data = env_path.read_bytes()
        env_path.write_bytes(data[:-1] + b"X")
        pub = Path.home() / ".immuneos-core" / "keys" / "device-local.pub"
        result = subprocess.run([sys.executable, VERIFY, str(env_path), str(pub)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

if __name__ == "__main__":
    unittest.main()
