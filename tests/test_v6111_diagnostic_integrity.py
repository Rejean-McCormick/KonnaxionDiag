"""Regression tests for scanner outputs and protected recovery metadata."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

from diagcore.generated_outputs import snapshot_generated, preserve_generated
from diagcore.backup_metadata import evaluate_metadata, metadata_script


class ScannerOutputs(unittest.TestCase):
    def test_preserve_exact_original_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            (root / "backend").mkdir(parents=True)
            (root / "frontend").mkdir()
            original = root / "backend/routes.json"
            generated = root / "frontend/frontend_endpoints.csv"
            unrelated = root / "backend/settings.py"
            original.write_bytes(b"original\r\n")
            unrelated.write_bytes(b"before")
            state = snapshot_generated(root, "N04")
            original.write_bytes(b"generated")
            generated.write_bytes(b"new")
            unrelated.write_bytes(b"after")
            out = Path(tmp) / "evidence"
            self.assertEqual(len(preserve_generated(root, state, out)), 2)
            self.assertEqual(original.read_bytes(), b"original\r\n")
            self.assertFalse(generated.exists())
            self.assertEqual(unrelated.read_bytes(), b"after")
            self.assertEqual((out/"backend/routes.json").read_bytes(), b"generated")
            self.assertEqual((out/"frontend/frontend_endpoints.csv").read_bytes(), b"new")

    def test_n10_restores_before_s13(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root/"backend").mkdir()
            p = root/"backend/routes.csv"; p.write_bytes(b"original")
            state = snapshot_generated(root, "N10")
            p.write_bytes(b"other")
            preserve_generated(root, state, root/"report")
            self.assertEqual(p.read_bytes(), b"original")
            self.assertEqual(snapshot_generated(root, "S13"), {})

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"backend").mkdir()
            target=root/"external"; target.write_bytes(b"sensitive")
            try:
                (root/"backend/routes.csv").symlink_to(target)
            except OSError:
                self.assertEqual(target.read_bytes(),b"sensitive")
                return
            with self.assertRaises(RuntimeError):
                snapshot_generated(root,"N04")
            self.assertEqual(target.read_bytes(),b"sensitive")

    def test_unchanged_does_not_create_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"backend").mkdir()
            p=root/"backend/routes.csv"; p.write_bytes(b"same")
            self.assertEqual(preserve_generated(root,snapshot_generated(root,"N04"),root/"evidence"),[])
            self.assertFalse((root/"evidence").exists())


class BackupMetadata(unittest.TestCase):
    def test_all_paths_required(self):
        self.assertFalse(evaluate_metadata(["/a","/b"],"FOUND|/a|1000|10|/a/manifest.json",1001,30)[0])
        self.assertFalse(evaluate_metadata(["/a"],"",1001,30)[0])
        self.assertTrue(evaluate_metadata(["/a"],"FOUND|/a|1000|10|/a/manifest.json",1001,30)[0])

    def test_missing_empty_invalid_and_stale(self):
        for text in ("MISSING|/a","EMPTY|/a","INVALID|/a",
                     "FOUND|/a|nan|10|/a/manifest.json",
                     "FOUND|/a|1000|0|/a/manifest.json",
                     "FOUND|/a|1000|10|/outside/manifest.json",
                     "FOUND|/a|1000|10|/a/other\nFOUND|/a|1000|10|/a/other",
                     "FOUND|/a|-200000|10|/a/manifest.json",
                     "FOUND|/a|9999999|10|/a/manifest.json"):
            self.assertFalse(evaluate_metadata(["/a"],text,1001,30)[0],text)

    def test_script_is_read_only_and_propagates_failure(self):
        script=metadata_script(["/opt/konnaxion/backups/konnaxion-prod"])
        self.assertIn("set -Eeuo pipefail",script)
        self.assertNotIn("2>/dev/null",script)
        self.assertNotIn("chmod",script)
        self.assertIn("find",script)


if __name__=="__main__": unittest.main()
