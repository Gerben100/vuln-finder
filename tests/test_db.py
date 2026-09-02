"""Tests for db.py parsing and confidence functions."""
import sys
from pathlib import Path

# Allow importing db from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

import db as research_db


class TestParseDescription:
    def test_standard_description(self, sample_description):
        info = research_db._parse_description(sample_description)
        assert info["severity"] == "HIGH"
        assert info["bug_type"] == "heap-buffer-overflow"
        assert info["commit_hash"] == "abc1234def5678"
        assert info["title"] == "Heap buffer overflow in header parsing"
        assert info["conf_audit"] == 8
        assert info["conf_fuzzing"] == 7

    def test_skeptic_override_arrow(self, sample_description):
        """conf_repro: 5→9 should take the updated value (9)."""
        info = research_db._parse_description(sample_description)
        assert info["conf_repro"] == 9
        assert info["conf_evidence"] == 8

    def test_severity_case_insensitive(self):
        info = research_db._parse_description("severity: critical\n")
        assert info["severity"] == "CRITICAL"

    def test_severity_informational_alias(self):
        info = research_db._parse_description("Severity: INFORMATIONAL\n")
        assert info["severity"] == "INFO"

    def test_conf_asan_alias(self):
        info = research_db._parse_description("conf_asan: 7\n")
        assert info["conf_evidence"] == 7

    def test_empty_text(self):
        info = research_db._parse_description("")
        assert info == {}

    def test_no_severity(self):
        info = research_db._parse_description("# Title\n\nSome text\n")
        assert "severity" not in info

    def test_multiple_severity_takes_first(self):
        text = "Severity: HIGH\n\nSeverity: LOW\n"
        info = research_db._parse_description(text)
        assert info["severity"] == "HIGH"

    def test_unknown_conf_ignored(self):
        info = research_db._parse_description("conf_nonexistent: 5\n")
        assert "conf_nonexistent" not in info

    def test_partial_description(self):
        text = "Severity: MEDIUM\n\nconf_audit: 6\n"
        info = research_db._parse_description(text)
        assert info["severity"] == "MEDIUM"
        assert info["conf_audit"] == 6
        assert "bug_type" not in info


class TestWeightedAvg:
    def test_all_stages_filled(self):
        conf = {col: 8 for col in research_db.CONF_COLUMNS}
        assert research_db._weighted_avg(conf) == 8.0

    def test_single_stage(self):
        conf = {"conf_audit": 10}
        # weight 1.0, score 10 → 10.0
        assert research_db._weighted_avg(conf) == 10.0

    def test_zeros_excluded_from_denominator(self):
        conf = {"conf_audit": 10, "conf_fuzzing": 0}
        # Only conf_audit counts: 10*1.0 / 1.0 = 10.0
        assert research_db._weighted_avg(conf) == 10.0

    def test_all_zeros(self):
        conf = {col: 0 for col in research_db.CONF_COLUMNS}
        assert research_db._weighted_avg(conf) == 0.0

    def test_empty_dict(self):
        assert research_db._weighted_avg({}) == 0.0

    def test_weighted_bias(self):
        """High-weight stages (1.5) should pull average more than low-weight (0.5)."""
        # conf_guards (1.5) = 10, conf_format (0.5) = 2
        conf = {"conf_guards": 10, "conf_format": 2}
        avg = research_db._weighted_avg(conf)
        # (10*1.5 + 2*0.5) / (1.5+0.5) = 16/2 = 8.0
        assert avg == 8.0

    def test_known_calculation(self):
        conf = {"conf_audit": 8, "conf_repro": 6}
        # (8*1.0 + 6*1.5) / (1.0+1.5) = 17/2.5 = 6.8
        assert research_db._weighted_avg(conf) == 6.8
