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


class TestLoadFindingFormats:
    """The report must understand both finding formats from finding-format.md:
    memory-safety (repro.sh + asan.log) and logical (poc.sh + evidence.log)."""

    def _finding(self, tmp_path, name, files):
        d = tmp_path / "systemd" / name
        d.mkdir(parents=True)
        (d / "description.md").write_text("Severity: LOW\n\n# " + name + "\n")
        for f in files:
            (d / f).write_text("x")
        return d

    def test_memory_safety_format(self, tmp_path):
        d = self._finding(tmp_path, "A-001", ["repro.sh", "asan.log", "fuzztarget.c"])
        f = generate_report.load_finding(d)
        assert f["has_repro"] and f["repro_name"] == "repro.sh"
        assert f["has_evidence"] and f["evidence_name"] == "asan.log"
        assert f["has_fuzztarget"]

    def test_logical_format(self, tmp_path):
        d = self._finding(tmp_path, "B-001", ["poc.sh", "evidence.log"])
        f = generate_report.load_finding(d)
        assert f["has_repro"] and f["repro_name"] == "poc.sh"
        assert f["has_evidence"] and f["evidence_name"] == "evidence.log"
        assert not f["has_fuzztarget"]

    def test_poc_py_counts_as_repro(self, tmp_path):
        d = self._finding(tmp_path, "C-001", ["poc.py"])
        f = generate_report.load_finding(d)
        assert f["has_repro"] and f["repro_name"] == "poc.py"
        assert not f["has_evidence"]

    def test_nothing_attached(self, tmp_path):
        d = self._finding(tmp_path, "D-001", [])
        f = generate_report.load_finding(d)
        assert not f["has_repro"] and not f["has_evidence"]

    def test_card_lists_artifacts(self, tmp_path):
        d = self._finding(tmp_path, "E-001", ["poc.sh", "evidence.log"])
        html = generate_report.finding_card(generate_report.load_finding(d))
        assert "poc.sh" in html and "evidence.log" in html
