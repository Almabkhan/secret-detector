"""
Unit tests for secret_detector.py
Run with: python -m pytest test_secret_detector.py -v
"""

import tempfile
import unittest
from pathlib import Path

from secret_detector import (
    shannon_entropy,
    mask_secret,
    scan_file,
    scan_path,
    SECRET_PATTERNS,
)


class TestEntropy(unittest.TestCase):
    def test_repeated_char_has_zero_entropy(self):
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)

    def test_random_string_has_higher_entropy_than_repeated(self):
        low = shannon_entropy("aaaaaaaaaaaaaaaa")
        high = shannon_entropy("aB3xK9mQ2vL7wP1z")
        self.assertGreater(high, low)

    def test_empty_string_has_zero_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)


class TestMasking(unittest.TestCase):
    def test_short_value_fully_masked(self):
        self.assertEqual(mask_secret("abc"), "***")

    def test_long_value_shows_first_and_last_four(self):
        result = mask_secret("AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(result.startswith("AKIA"))
        self.assertTrue(result.endswith("MPLE"))
        self.assertNotIn("IOSFODNN7EXA", result)


class TestPatternMatching(unittest.TestCase):
    def _find_type(self, content, secret_type):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            path = Path(f.name)
        try:
            findings = scan_file(path, check_entropy=False)
        finally:
            path.unlink()
        return [f for f in findings if f["type"] == secret_type]

    def test_detects_aws_access_key(self):
        results = self._find_type('key = "AKIAIOSFODNN7EXAMPLE"', "AWS Access Key ID")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "critical")

    def test_detects_github_token(self):
        content = 'token = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"'
        results = self._find_type(content, "GitHub Personal Access Token")
        self.assertEqual(len(results), 1)

    def test_detects_private_key_block(self):
        content = "-----BEGIN RSA PRIVATE KEY-----\nfakekeydata\n-----END RSA PRIVATE KEY-----"
        results = self._find_type(content, "Private Key Block")
        self.assertEqual(len(results), 1)

    def test_detects_hardcoded_password(self):
        content = 'password = "hunter2fakepassword"'
        results = self._find_type(content, "Hardcoded Password")
        self.assertEqual(len(results), 1)

    def test_detects_database_connection_string(self):
        content = 'DB_URL = "postgres://admin:secret123@db.example.com:5432/prod"'
        results = self._find_type(content, "Database Connection String")
        self.assertEqual(len(results), 1)

    def test_clean_code_produces_no_findings(self):
        content = 'api_key = os.environ.get("API_KEY")\nname = "hello world"\ncount = 42'
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            path = Path(f.name)
        try:
            findings = scan_file(path, check_entropy=True)
        finally:
            path.unlink()
        self.assertEqual(len(findings), 0)

    def test_secret_value_is_masked_in_output(self):
        content = 'key = "AKIAIOSFODNN7EXAMPLE"'
        results = self._find_type(content, "AWS Access Key ID")
        self.assertNotIn("IOSFODNN7EXAMPLE", results[0]["masked_value"])


class TestEntropyFallback(unittest.TestCase):
    def test_catches_high_entropy_string_not_matching_known_pattern(self):
        # A random-looking 32-char string assigned to a suspicious-sounding
        # variable but not matching any specific vendor format
        content = 'custom_token = "xK9mQ2vL7wP1zR4tY6uI8oA3sD5fG0hJ"'
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            path = Path(f.name)
        try:
            findings = scan_file(path, check_entropy=True)
        finally:
            path.unlink()
        entropy_findings = [f for f in findings if f["type"] == "Possible High-Entropy Secret"]
        self.assertEqual(len(entropy_findings), 1)

    def test_no_entropy_findings_when_disabled(self):
        content = 'custom_token = "xK9mQ2vL7wP1zR4tY6uI8oA3sD5fG0hJ"'
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            path = Path(f.name)
        try:
            findings = scan_file(path, check_entropy=False)
        finally:
            path.unlink()
        self.assertEqual(len(findings), 0)


class TestDirectoryScan(unittest.TestCase):
    def test_scans_directory_recursively(self):
        findings = scan_path("sample_vulnerable_code")
        self.assertGreater(len(findings), 0)

    def test_invalid_path_raises(self):
        with self.assertRaises(ValueError):
            scan_path("this_path_does_not_exist_12345")


class TestPatternCount(unittest.TestCase):
    def test_at_least_ten_signatures_defined(self):
        # Sanity check that the signature database wasn't accidentally
        # trimmed down to nothing meaningful
        self.assertGreaterEqual(len(SECRET_PATTERNS), 10)


if __name__ == "__main__":
    unittest.main()
