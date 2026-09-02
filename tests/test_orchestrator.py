"""Tests for orchestrator.py parsing functions."""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import orchestrator


class TestParseActiveProjects:
    def test_standard_entries(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:qemu:4\nactive:openssl:2\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("qemu", 4), ("openssl", 2)]

    def test_default_parallelism(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:curl\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("curl", 1)]

    def test_inactive_skipped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("paused:samba\nactive:qemu\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("qemu", 1)]

    def test_comments_and_blanks(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("# comment\n\nactive:curl\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("curl", 1)]

    def test_invalid_parallelism_defaults(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:proj:abc\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("proj", 1)]

    def test_zero_parallelism_clamped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:proj:0\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("proj", 1)]

    def test_no_colon_skipped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("badline\nactive:good\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("good", 1)]

    def test_invalid_name_rejected(self, tmp_path):
        """Project names with path traversal or special chars are rejected."""
        list_file = tmp_path / "list"
        list_file.write_text("active:../../etc\nactive:good-proj.v2\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [("good-proj.v2", 1)]


class TestContainerName:
    def test_simple(self):
        assert orchestrator.container_name("qemu") == "cfuzz-qemu"

    def test_uppercase(self):
        assert orchestrator.container_name("QEMU") == "cfuzz-qemu"

    def test_slash(self):
        assert orchestrator.container_name("org/repo") == "cfuzz-org-repo"


class TestCountFindings:
    def test_standard(self, tmp_path):
        findings = tmp_path / "findings" / "proj"
        with patch.object(orchestrator, "FINDINGS_DIR", tmp_path / "findings"):
            f1 = findings / "vuln-001"
            f1.mkdir(parents=True)
            (f1 / "description.md").write_text("Severity: HIGH\n")
            f2 = findings / "vuln-002"
            f2.mkdir()
            (f2 / "description.md").write_text("Severity: CRITICAL\n")

            result = orchestrator.count_findings("proj")
        assert result["total"] == 2
        assert result["severities"]["HIGH"] == 1
        assert result["severities"]["CRITICAL"] == 1

    def test_nonexistent(self, tmp_path):
        with patch.object(orchestrator, "FINDINGS_DIR", tmp_path / "findings"):
            result = orchestrator.count_findings("nope")
        assert result == {"total": 0, "severities": {}}

    def test_no_description(self, tmp_path):
        findings = tmp_path / "findings" / "proj"
        with patch.object(orchestrator, "FINDINGS_DIR", tmp_path / "findings"):
            (findings / "empty-001").mkdir(parents=True)
            result = orchestrator.count_findings("proj")
        assert result["total"] == 1
        assert result["severities"] == {}
