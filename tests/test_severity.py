"""Tests for unified severity parser."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from severity import parse_severity


class TestParseSeverity:
    def test_standard(self):
        assert parse_severity("Severity: HIGH\n") == "HIGH"

    def test_bold(self):
        assert parse_severity("**Severity**: CRITICAL\n") == "CRITICAL"

    def test_table(self):
        assert parse_severity("| Severity | MEDIUM |\n") == "MEDIUM"

    def test_heading(self):
        assert parse_severity("## Severity\nLOW\n") == "LOW"

    def test_informational(self):
        assert parse_severity("Severity: INFORMATIONAL\n") == "INFO"

    def test_case_insensitive(self):
        assert parse_severity("severity: critical\n") == "CRITICAL"

    def test_unknown(self):
        assert parse_severity("no severity here\n") == "UNKNOWN"

    def test_empty(self):
        assert parse_severity("") == "UNKNOWN"

    def test_info(self):
        assert parse_severity("Severity: INFO\n") == "INFO"
