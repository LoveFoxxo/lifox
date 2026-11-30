#!/usr/bin/env python3
"""Regression tests for evidence handling in linux_baseline_audit.py."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

MODULE_PATH = Path(__file__).with_name("linux_baseline_audit.py")
SPEC = importlib.util.spec_from_file_location("linux_baseline_audit", MODULE_PATH)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class TipcEvidenceTests(unittest.TestCase):
    def evaluate(self, config_text, source_present):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / ".config"
            config.write_text(config_text, encoding="utf-8")
            source = root / "source"
            kernel_source = None
            if source_present is not None:
                source.mkdir()
                if source_present:
                    (source / "net" / "tipc").mkdir(parents=True)
                kernel_source = str(source)
            audit = AUDIT.Audit(str(config), kernel_source)
            audit.tipc()
            self.assertEqual(len(audit.results), 1)
            result = audit.results[0]
            self.assertEqual(result["id"], "6.36")
            self.assertEqual(result["mode"], "read-only")
            return result["status"]

    def test_removed_symbol_and_source_tree_passes(self):
        self.assertEqual(self.evaluate("", False), "PASS")

    def test_disabled_symbol_and_removed_source_tree_passes(self):
        self.assertEqual(self.evaluate("# CONFIG_TIPC is not set\n", False), "PASS")

    def test_builtin_config_fails_even_with_removed_source_tree(self):
        self.assertEqual(self.evaluate("CONFIG_TIPC=y\n", False), "FAIL")

    def test_module_config_fails_even_with_removed_source_tree(self):
        self.assertEqual(self.evaluate("CONFIG_TIPC=m\n", False), "FAIL")

    def test_disabled_symbol_with_source_present_is_manual(self):
        self.assertEqual(self.evaluate("# CONFIG_TIPC is not set\n", True), "MANUAL")

    def test_unspecified_symbol_with_source_present_is_manual(self):
        self.assertEqual(self.evaluate("", True), "MANUAL")

    def test_disabled_symbol_without_source_evidence_is_manual(self):
        self.assertEqual(self.evaluate("# CONFIG_TIPC is not set\n", None), "MANUAL")

    def test_unspecified_symbol_without_source_evidence_is_manual(self):
        self.assertEqual(self.evaluate("", None), "MANUAL")

    def test_missing_source_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / ".config"
            config.write_text("", encoding="utf-8")
            missing = Path(temporary) / "missing-source"
            with self.assertRaisesRegex(ValueError, "not a directory"):
                AUDIT.Audit(str(config), str(missing))

    def test_missing_config_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            AUDIT.Audit("/definitely/missing/lifox.config", None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
