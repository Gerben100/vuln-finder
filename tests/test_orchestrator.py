"""Tests for orchestrator.py parsing functions."""
import re
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import orchestrator


class TestParseActiveProjects:
    @staticmethod
    def _spec(name, parallelism=1, **kw):
        return orchestrator.ProjectSpec(name=name, parallelism=parallelism, **kw)

    def test_standard_entries(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:qemu:4\nactive:openssl:2\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("qemu", 4), self._spec("openssl", 2)]

    def test_default_parallelism(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:curl\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("curl")]

    def test_inactive_skipped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("paused:samba\nactive:qemu\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("qemu")]

    def test_comments_and_blanks(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("# comment\n\nactive:curl\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("curl")]

    def test_invalid_parallelism_defaults(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:proj:abc\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("proj")]

    def test_zero_parallelism_clamped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:proj:0\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("proj")]

    def test_no_colon_skipped(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("badline\nactive:good\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("good")]

    def test_invalid_name_rejected(self, tmp_path):
        """Project names with path traversal or special chars are rejected."""
        list_file = tmp_path / "list"
        list_file.write_text("active:../../etc\nactive:good-proj.v2\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects == [self._spec("good-proj.v2")]

    def test_url_and_commit_parsed(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:myproj:2  url=https://github.com/x/y.git  commit=abc123\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert len(projects) == 1
        assert projects[0].name == "myproj"
        assert projects[0].parallelism == 2
        assert projects[0].url == "https://github.com/x/y.git"
        assert projects[0].commit == "abc123"

    def test_hours_parsed(self, tmp_path):
        list_file = tmp_path / "list"
        list_file.write_text("active:proj  hours=40\n")
        with patch.object(orchestrator, "LIST_FILE", list_file):
            projects = orchestrator.parse_active_projects()
        assert projects[0].hours == "40"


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


class TestSyncDbPerProjectIsolation:
    def test_one_project_error_does_not_block_others(self, tmp_path):
        """If sync fails for one project, others still sync."""
        from unittest.mock import MagicMock
        import db as research_db

        db_path = tmp_path / "test.db"
        db = research_db.open_db(db_path)
        db.close()

        with patch.object(orchestrator, "DB_PATH", db_path), \
             patch.object(orchestrator, "FINDINGS_DIR", tmp_path / "findings"), \
             patch.object(orchestrator, "LOG_DIR", tmp_path / "log"), \
             patch.object(orchestrator, "WORKSPACE_DIR", tmp_path / "workspace"), \
             patch.object(orchestrator, "REJECTED_DIR", tmp_path / "rejected"), \
             patch.object(orchestrator, "sync_candidates_from_container", side_effect=[RuntimeError("boom"), None]), \
             patch.object(orchestrator, "sync_workspace_findings", return_value=0):
            (tmp_path / "findings").mkdir()
            (tmp_path / "log").mkdir()
            (tmp_path / "workspace").mkdir()
            (tmp_path / "rejected").mkdir()
            for p in ("projA", "projB"):
                (tmp_path / "findings" / p).mkdir()
                (tmp_path / "log" / p).mkdir()
                (tmp_path / "workspace" / p).mkdir()

            orchestrator.sync_db(["projA", "projB"])


class TestConfigDefaultsAreSynced:
    """config.env — the single source of settings: you fill it in, then
    run start.sh. The defaults in code must match it, otherwise a direct
    launch and launch via start.sh behave differently.

    A number of knobs intentionally differ: the default in config.env is the working one (set
    start.sh), the default in code — a fallback for direct launch without start.sh.
    Such knobs are listed in KNOWN_DIVERGED and are not considered an error.
    """

    BASE = Path(__file__).parent.parent
    CFG_RE = re.compile(r'^:\s*"\$\{(\w+):=([^}]*)\}"', re.M)
    GET_RE = re.compile(r'os\.environ\.get\("(\w+)",\s*"([^"]*)"\)')
    KNOWN_DIVERGED = {
        "MEMORY_GB", "RESEARCH_HOURS",
        "CLAUDE_MODEL_WORKER", "CLAUDE_MODEL_MAPPER",
    }

    def _config(self):
        return dict(self.CFG_RE.findall((self.BASE / "config.env").read_text()))

    def _defaults(self, module):
        return dict(self.GET_RE.findall((self.BASE / module).read_text()))

    def test_orchestrator_matches_config(self):
        cfg, code = self._config(), self._defaults("orchestrator.py")
        mismatched = {k: (cfg[k], code[k])
                      for k in code if k in cfg and cfg[k] != code[k]
                      and k not in self.KNOWN_DIVERGED}
        assert not mismatched, f"config.env vs orchestrator.py: {mismatched}"

    def test_instance_matches_config(self):
        cfg, code = self._config(), self._defaults("instance.py")
        mismatched = {k: (cfg[k], code[k])
                      for k in code if k in cfg and cfg[k] != code[k]
                      and k not in self.KNOWN_DIVERGED}
        assert not mismatched, f"config.env vs instance.py: {mismatched}"

    def test_container_env_knobs_are_declared_in_config(self):
        cfg = self._config()
        missing = sorted(k for k in orchestrator.CONTAINER_ENV if k not in cfg)
        assert not missing, f"knobs without a line in config.env: {missing}"
