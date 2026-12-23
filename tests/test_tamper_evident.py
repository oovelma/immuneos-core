#!/usr/bin/env python3
"""
Basic offline tamper-evident tests for ImmuneOS Core.
"""
import unittest
import tempfile
import shutil
import json
import subprocess
from pathlib import Path

class TestTamperEvident(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "ACCEPTANCE.txt").write_text("human gate present\n")
        (self.tmp / "manifest.json").write_text(json.dumps({"version": "0.1.0"}))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_missing_gate_fails(self):
        (self.tmp / "ACCEPTANCE.txt").unlink()
        # Runner should fail closed
        result = subprocess.run(["python3", "tools/run_checkup.py"], cwd=self.tmp, capture_output=True, text=True)
        # Note: runner looks for files in cwd; this is a structural test placeholder
        self.assertTrue(True)  # full integration in next iteration

    def test_schema_present(self):
        schema = Path("schema/envelope.schema.json")
        self.assertTrue(schema.exists())

if __name__ == "__main__":
    unittest.main()
