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


class TestSyncFindings:
    def test_new_finding(self, tmp_path, sample_description):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        finding_dir = findings / "http-parser-001"
        finding_dir.mkdir(parents=True)
        (finding_dir / "description.md").write_text(sample_description)

        added = research_db.sync_findings(db, "qemu", findings)
        assert added == 1

        row = db.execute(
            "SELECT * FROM findings WHERE project='qemu' AND finding_id='http-parser-001'"
        ).fetchone()
        assert row["severity"] == "HIGH"
        assert row["conf_audit"] == 8
        assert row["conf_avg"] > 0

    def test_update_existing(self, tmp_path, sample_description):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        finding_dir = findings / "bug-001"
        finding_dir.mkdir(parents=True)
        (finding_dir / "description.md").write_text("Severity: LOW\nconf_audit: 3\n")

        research_db.sync_findings(db, "test", findings)
        # Update severity
        (finding_dir / "description.md").write_text("Severity: HIGH\nconf_audit: 8\n")
        added = research_db.sync_findings(db, "test", findings)
        assert added == 0  # update, not insert

        row = db.execute(
            "SELECT severity FROM findings WHERE finding_id='bug-001'"
        ).fetchone()
        assert row["severity"] == "HIGH"

    def test_no_duplicates(self, tmp_path, sample_description):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        finding_dir = findings / "bug-001"
        finding_dir.mkdir(parents=True)
        (finding_dir / "description.md").write_text(sample_description)

        research_db.sync_findings(db, "proj", findings)
        research_db.sync_findings(db, "proj", findings)
        count = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert count == 1

    def test_empty_findings_dir(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        findings.mkdir()
        assert research_db.sync_findings(db, "proj", findings) == 0

    def test_nonexistent_dir(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        assert research_db.sync_findings(db, "proj", tmp_path / "nope") == 0

    def test_finding_without_description(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        (findings / "orphan-001").mkdir(parents=True)
        added = research_db.sync_findings(db, "proj", findings)
        assert added == 1
        row = db.execute("SELECT severity FROM findings WHERE finding_id='orphan-001'").fetchone()
        assert row["severity"] is None

    def test_status_from_severity(self):
        assert research_db._status_from_severity("CRITICAL") == "confirmed"
        assert research_db._status_from_severity("HIGH") == "confirmed"
        assert research_db._status_from_severity("INFO") == "info"
        assert research_db._status_from_severity(None) == "pending"


class TestReauditQueue:
    def _insert_finding(self, db, fid, conf_avg, **stages):
        defaults = {col: 0 for col in research_db.CONF_COLUMNS}
        defaults.update(stages)
        db.execute(
            """INSERT INTO findings
               (project, finding_id, subsystem, conf_avg, status,
                conf_audit, conf_fuzzing, conf_format, conf_code_review,
                conf_guards, conf_trust, conf_repro, conf_evidence,
                conf_novelty, conf_severity)
               VALUES('proj',?,?,?,'confirmed',?,?,?,?,?,?,?,?,?,?)""",
            (fid, fid, conf_avg,
             defaults["conf_audit"], defaults["conf_fuzzing"],
             defaults["conf_format"], defaults["conf_code_review"],
             defaults["conf_guards"], defaults["conf_trust"],
             defaults["conf_repro"], defaults["conf_evidence"],
             defaults["conf_novelty"], defaults["conf_severity"]),
        )
        db.commit()

    def test_low_avg_in_queue(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        self._insert_finding(db, "low-001", 4.0, conf_audit=4, conf_fuzzing=4)
        queue = research_db.reaudit_queue(db, "proj")
        assert len(queue) == 1
        assert queue[0]["finding_id"] == "low-001"

    def test_weak_stage_in_queue(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        self._insert_finding(db, "weak-001", 7.0, conf_audit=8, conf_guards=2, conf_trust=8)
        queue = research_db.reaudit_queue(db, "proj")
        assert len(queue) == 1
        assert any(name == "guards" for name, val in queue[0]["weak_stages"])

    def test_strong_finding_not_in_queue(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        self._insert_finding(db, "good-001", 8.0, conf_audit=8, conf_fuzzing=7,
                             conf_guards=8, conf_trust=9)
        queue = research_db.reaudit_queue(db, "proj")
        assert len(queue) == 0

    def test_all_zeros_not_in_queue(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        self._insert_finding(db, "empty-001", 0.0)
        queue = research_db.reaudit_queue(db, "proj")
        assert len(queue) == 0

    def test_write_and_delete(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        ws = tmp_path / "workspace"
        ws.mkdir()
        self._insert_finding(db, "q-001", 3.0, conf_audit=3)
        n = research_db.write_reaudit_queue(db, "proj", ws)
        assert n == 1
        assert (ws / "reaudit-queue.md").exists()

        # Clear and verify deletion
        db.execute("DELETE FROM findings")
        db.commit()
        n = research_db.write_reaudit_queue(db, "proj", ws)
        assert n == 0
        assert not (ws / "reaudit-queue.md").exists()
