"""Tests for generate_report.py functions."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import generate_report


class TestDetectSeverity:
    def test_standard_format(self):
        assert generate_report.detect_severity("Severity: HIGH\n") == "HIGH"

    def test_bold_format(self):
        assert generate_report.detect_severity("**Severity**: CRITICAL\n") == "CRITICAL"

    def test_table_format(self):
        assert generate_report.detect_severity("| Severity | MEDIUM |\n") == "MEDIUM"

    def test_heading_format(self):
        text = "## Severity\nLOW\n"
        assert generate_report.detect_severity(text) == "LOW"

    def test_informational_alias(self):
        assert generate_report.detect_severity("Severity: INFORMATIONAL\n") == "INFO"

    def test_unknown(self):
        assert generate_report.detect_severity("no severity here\n") == "UNKNOWN"

    def test_empty(self):
        assert generate_report.detect_severity("") == "UNKNOWN"


class TestEsc:
    def test_html_chars(self):
        assert "&amp;" in generate_report.esc("&")
        assert "&lt;" in generate_report.esc("<")
        assert "&gt;" in generate_report.esc(">")
        assert "&quot;" in generate_report.esc('"')

    def test_single_quote(self):
        assert "&#x27;" in generate_report.esc("'")

    def test_xss_payload(self):
        result = generate_report.esc("<script>alert(1)</script>")
        assert "<script>" not in result

    def test_plain_text_unchanged(self):
        assert generate_report.esc("hello world") == "hello world"


class TestMdToHtml:
    def test_heading(self):
        result = generate_report.md_to_html_simple("## Title")
        assert "<h3>" in result

    def test_list(self):
        result = generate_report.md_to_html_simple("- item1\n- item2")
        assert "<li>" in result
        assert "<ul>" in result

    def test_escapes_html(self):
        result = generate_report.md_to_html_simple("<script>bad</script>")
        assert "<script>" not in result

    def test_truncation(self):
        long_text = "a\n" * 1000
        result = generate_report.md_to_html_simple(long_text, max_chars=100)
        assert len(result) < len(long_text)
