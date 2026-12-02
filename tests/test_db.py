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


class TestTitleParsing:
    """Regression: _TITLE_RE used to require a separator in the H1 and, not finding it,
    drifted to the next heading — a line from the skeptic's verdict ended up in the DB."""

    def test_h1_without_separator(self):
        text = (
            "Severity: LOW\n\n"
            "# NULL-pointer dereference in token plugins\n\n"
            "## Verdict\n\n"
            "# CONFIRMED, severity LOW\n"
        )
        assert (research_db._parse_description(text)["title"]
                == "NULL-pointer dereference in token plugins")

    def test_short_id_prefix_stripped(self):
        text = "# IMPORTD-001: empty response body\n"
        assert research_db._parse_description(text)["title"] == "empty response body"

    def test_long_prefix_kept(self):
        text = "# systemd-importd (OCI pull) — NULL deref\n"
        assert (research_db._parse_description(text)["title"]
                == "systemd-importd (OCI pull) — NULL deref")


class TestBugTypeHeadings:
    def test_template_heading(self):
        assert research_db._parse_description(
            "## Bug type\n\nheap-buffer-overflow\n")["bug_type"] == "heap-buffer-overflow"

    def test_class_heading(self):
        assert research_db._parse_description(
            "## Class\n\nNULL-pointer dereference\n")["bug_type"] == "NULL-pointer dereference"

    def test_truncated(self):
        info = research_db._parse_description("## Defect type\n\n" + "x" * 500 + "\n")
        assert len(info["bug_type"]) == 200


class TestCodeLocation:
    def test_first_line_form(self):
        assert (research_db._parse_code_location("src/import/pull-oci.c:211\ncommit: abc\n")
                == "src/import/pull-oci.c")

    def test_indented_legacy_form(self):
        assert (research_db._parse_code_location("PRIMARY FAULT\n  src/a/b.c:10  foo()\n")
                == "src/a/b.c")

    def test_explicit_prefix(self):
        assert research_db._parse_code_location("File: src/a/b.c:10\n") == "src/a/b.c"

    def test_nothing(self):
        assert research_db._parse_code_location("no code reference\n") is None


class TestParseRejections:
    def _log(self, tmp_path, text):
        (tmp_path / "2026-01-01_00-00-00_session001.log").write_text(text)
        return research_db.parse_rejections(tmp_path)

    def test_skill_form_with_colon(self, tmp_path):
        got = self._log(tmp_path, "candidates/foo/\nREJECTED: guard catches at a.c:8\n")
        assert got == {"foo": "guard catches at a.c:8"}

    def test_bold_dash_form(self, tmp_path):
        got = self._log(tmp_path, "candidates/foo/\n**REJECTED** — duplicate X-001\n")
        assert got == {"foo": "duplicate X-001"}

    def test_prose_is_not_a_verdict(self, tmp_path):
        assert self._log(
            tmp_path,
            "candidates/foo/\n→ **conf_format: 2** → REJECTED\n## Verdict: REJECTED\n") == {}

    def test_two_candidates_keep_own_reasons(self, tmp_path):
        got = self._log(
            tmp_path,
            "candidates/alpha/\nREJECTED: guard\n"
            "candidates/beta/\nREJECTED: duplicate\n")
        assert got == {"alpha": "guard", "beta": "duplicate"}

    def test_reason_truncated(self, tmp_path):
        got = self._log(tmp_path, "candidates/foo/\nREJECTED: " + "y" * 600 + "\n")
        assert got["foo"].endswith("…") and len(got["foo"]) == 501


class TestCandidateNaming:
    def test_project_prefix_stripped(self):
        assert research_db._candidate_subsystem("systemd", "systemd-importd") == "importd"
        assert research_db._candidate_subsystem("qemu", "qemu-virtio-net") == "virtio-net"

    def test_finding_id(self):
        assert research_db._candidate_finding_id("qemu", "qemu-virtio-net") == "VIRTIONET-CAND"

    def test_no_prefix(self):
        assert research_db._candidate_subsystem("qemu", "block") == "block"


class TestSyncCandidates:
    def _candidate(self, base, name, text):
        d = base / name
        d.mkdir(parents=True)
        (d / "description.md").write_text(text)
        return d

    def test_confirmed_finding_removes_stale_candidate(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        cand = tmp_path / "candidates"
        self._candidate(cand, "systemd-importd", "Severity: LOW\n\n# importd\n")

        assert research_db.sync_candidates(db, "systemd", cand) == 1
        assert db.execute(
            "SELECT status FROM findings WHERE finding_id='IMPORTD-CAND'"
        ).fetchone()["status"] == "pending"

        findings = tmp_path / "findings"
        (findings / "IMPORTD-001").mkdir(parents=True)
        (findings / "IMPORTD-001" / "description.md").write_text("Severity: LOW\n\n# importd\n")
        research_db.sync_findings(db, "systemd", findings)

        research_db.sync_candidates(db, "systemd", cand)
        assert db.execute(
            "SELECT id FROM findings WHERE finding_id='IMPORTD-CAND'").fetchone() is None
        db.close()

    def test_explicit_rejection_sets_rejected(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        cand = tmp_path / "candidates"
        self._candidate(cand, "systemd-importd", "Severity: LOW\n\n# importd\n")

        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        (log_dir / "001_session.log").write_text(
            "candidates/systemd-importd/description.md\n"
            "REJECTED: guard already catches this case\n"
        )

        assert research_db.sync_candidates(db, "systemd", cand, log_dir) == 1
        row = db.execute(
            "SELECT status, rejection_reason FROM findings WHERE finding_id='IMPORTD-CAND'"
        ).fetchone()
        assert row["status"] == "rejected"
        assert "guard" in row["rejection_reason"]
        db.close()

    def test_no_rejection_sets_pending(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        cand = tmp_path / "candidates"
        self._candidate(cand, "systemd-importd", "Severity: LOW\n\n# importd\n")

        assert research_db.sync_candidates(db, "systemd", cand) == 1
        row = db.execute(
            "SELECT status, rejection_reason FROM findings WHERE finding_id='IMPORTD-CAND'"
        ).fetchone()
        assert row["status"] == "pending"
        assert row["rejection_reason"] is None
        db.close()

    def test_pending_escalates_to_rejected(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        cand = tmp_path / "candidates"
        self._candidate(cand, "systemd-importd", "Severity: LOW\n\n# importd\n")

        research_db.sync_candidates(db, "systemd", cand)
        assert db.execute(
            "SELECT status FROM findings WHERE finding_id='IMPORTD-CAND'"
        ).fetchone()["status"] == "pending"

        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        (log_dir / "002_session.log").write_text(
            "candidates/systemd-importd/description.md\n"
            "REJECTED: not a real bug\n"
        )
        research_db.sync_candidates(db, "systemd", cand, log_dir)
        assert db.execute(
            "SELECT status FROM findings WHERE finding_id='IMPORTD-CAND'"
        ).fetchone()["status"] == "rejected"
        db.close()

    def test_symlink_escape_skipped(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        outside = tmp_path / "outside"
        self._candidate(outside, "evil", "Severity: HIGH\n\n# evil\n")
        cand = tmp_path / "candidates"
        cand.mkdir()
        (cand / "systemd-evil").symlink_to(outside / "evil", target_is_directory=True)
        assert research_db.sync_candidates(db, "systemd", cand) == 0
        db.close()


class TestSessionReproMetrics:
    def test_repro_row_parsed(self):
        text = (
            "=== Claude-Fuzz session 3 ===\n"
            "started : 2026-01-01T00:00:00\n"
            "[ctx-metrics]\n"
            "| lead | 1000 | 1% |\n"
            "| repro | 2000 | 2% |\n"
            "| repro 2 | 3000 | 3% |\n"
            "[session ended: natural rc=0 at 2026-01-01T00:10:00]\n"
        )
        info = research_db._parse_session_log(text)
        assert info["ctx_repro_tokens"] == 5000
        assert info["ctx_repro_pct"] == 3
        assert info.get("ctx_worker_tokens", 0) == 0

    def test_repro_persisted(self, tmp_path):
        db = research_db.open_db(tmp_path / "t.db")
        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        (log_dir / "2026-01-01_00-00-00_session001.log").write_text(
            "=== Claude-Fuzz session 1 ===\n"
            "started : 2026-01-01T00:00:00\n"
            "| repro | 4242 | 4% |\n"
            "[session ended: natural rc=0 at 2026-01-01T00:05:00]\n"
        )
        added, _ = research_db.sync_sessions(db, "systemd", log_dir)
        assert added == 1
        row = db.execute("SELECT ctx_repro_tokens, ctx_repro_pct FROM sessions").fetchone()
        assert (row["ctx_repro_tokens"], row["ctx_repro_pct"]) == (4242, 4)
        db.close()


class TestMigrationToV11:
    def test_v10_db_gains_repro_columns(self, tmp_path):
        import sqlite3
        p = tmp_path / "old.db"
        con = sqlite3.connect(str(p))
        con.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE sessions (id INTEGER PRIMARY KEY, session_id TEXT);"
            "INSERT INTO meta VALUES('schema_version','10');"
        )
        con.commit()
        con.close()

        db = research_db.open_db(p)
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        assert {"ctx_repro_pct", "ctx_repro_tokens"} <= cols
        assert int(db.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()["value"]) >= 11
        db.close()


class TestMigrationToV12:
    def test_v11_db_drops_timestamps_adds_audits(self, tmp_path):
        import sqlite3
        p = tmp_path / "old.db"
        con = sqlite3.connect(str(p))
        con.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE sessions (id INTEGER PRIMARY KEY, project TEXT,"
            "  session_id TEXT, started_at TEXT, ended_at TEXT, exit_code INTEGER);"
            "INSERT INTO meta VALUES('schema_version','11');"
            "INSERT INTO sessions VALUES(1,'proj','s1','2026-01-01','2026-01-02',0);"
        )
        con.commit()
        con.close()

        db = research_db.open_db(p)
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        assert "started_at" not in cols
        assert "ended_at" not in cols
        assert "exit_code" in cols
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
        audits_cols = {r[1] for r in db.execute("PRAGMA table_info(audits)")}
        assert {"conf_audit", "conf_fuzzing", "subsystem", "status"} <= audits_cols
        assert int(db.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()["value"]) >= 12
        db.close()


class TestSyncAudits:
    def test_parses_subsystem_files(self, tmp_path):
        subs = tmp_path / "subsystems"
        subs.mkdir()
        (subs / "journald.md").write_text(
            "## Status — COMPLETED\nconf_audit: 9\nconf_fuzzing: 6\n"
        )
        (subs / "resolved.md").write_text(
            "## Status\nconf_audit: 7\nconf_fuzzing: 5\n"
        )
        db = research_db.open_db(tmp_path / "test.db")
        n = research_db.sync_audits(db, "test", subs)
        assert n == 2
        rows = db.execute("SELECT * FROM audits ORDER BY subsystem").fetchall()
        assert rows[0]["subsystem"] == "journald"
        assert rows[0]["conf_audit"] == 9
        assert rows[0]["status"] == "closed"
        assert rows[1]["subsystem"] == "resolved"
        assert rows[1]["conf_audit"] == 7
        assert rows[1]["status"] == "in_progress"
        n2 = research_db.sync_audits(db, "test", subs)
        assert n2 == 0
        db.close()


class TestAtomicWriteReauditQueue:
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

    def test_no_tmp_file_remnant(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        ws = tmp_path / "workspace"
        ws.mkdir()
        self._insert_finding(db, "q-001", 3.0, conf_audit=3)
        research_db.write_reaudit_queue(db, "proj", ws)
        assert (ws / "reaudit-queue.md").exists()
        assert not (ws / "reaudit-queue.tmp").exists()
        db.close()

    def test_atomic_overwrite(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        ws = tmp_path / "workspace"
        ws.mkdir()
        self._insert_finding(db, "q-001", 3.0, conf_audit=3)
        research_db.write_reaudit_queue(db, "proj", ws)
        content1 = (ws / "reaudit-queue.md").read_text()

        self._insert_finding(db, "q-002", 2.0, conf_audit=2)
        research_db.write_reaudit_queue(db, "proj", ws)
        content2 = (ws / "reaudit-queue.md").read_text()
        assert "q-002" in content2
        assert content1 != content2
        db.close()


class TestIncrementalSyncSessions:
    def test_skips_old_files(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        log_file = log_dir / "2026-01-01_00-00-00_session001.log"
        log_file.write_text(
            "=== Claude-Fuzz session 1 ===\n"
            "started : 2026-01-01T00:00:00\n"
            "| lead | 1000 | 1% |\n"
            "[session ended: natural rc=0 at 2026-01-01T00:05:00]\n"
        )
        added, mtime1 = research_db.sync_sessions(db, "proj", log_dir, since_mtime=0)
        assert added == 1
        assert mtime1 > 0

        added2, mtime2 = research_db.sync_sessions(db, "proj", log_dir, since_mtime=mtime1)
        assert added2 == 0
        assert mtime2 == mtime1
        db.close()

    def test_picks_up_new_files(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        log_dir = tmp_path / "logs"
        log_dir.mkdir()

        f1 = log_dir / "2026-01-01_00-00-00_session001.log"
        f1.write_text(
            "=== Claude-Fuzz session 1 ===\n"
            "started : 2026-01-01T00:00:00\n"
            "[session ended: natural rc=0 at 2026-01-01T00:05:00]\n"
        )
        _, mtime1 = research_db.sync_sessions(db, "proj", log_dir, since_mtime=0)

        import time
        time.sleep(0.05)
        f2 = log_dir / "2026-01-02_00-00-00_session002.log"
        f2.write_text(
            "=== Claude-Fuzz session 2 ===\n"
            "started : 2026-01-02T00:00:00\n"
            "[session ended: natural rc=0 at 2026-01-02T00:05:00]\n"
        )
        added2, mtime2 = research_db.sync_sessions(db, "proj", log_dir, since_mtime=mtime1)
        assert added2 == 1
        assert mtime2 > mtime1
        db.close()

    def test_returns_tuple(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        result = research_db.sync_sessions(db, "proj", tmp_path / "nope")
        assert isinstance(result, tuple)
        assert len(result) == 2
        db.close()


class TestCrossProjectDedup:
    def test_duplicate_detected(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")

        findings_a = tmp_path / "findings_a"
        d = findings_a / "VULN-001"
        d.mkdir(parents=True)
        (d / "description.md").write_text(
            "Severity: HIGH\n\n# VULN-001: overflow\n\n"
        )
        (d / "code_location.txt").write_text("src/parser.c:42\n")
        research_db.sync_findings(db, "projectA", findings_a)

        findings_b = tmp_path / "findings_b"
        d2 = findings_b / "BUG-001"
        d2.mkdir(parents=True)
        (d2 / "description.md").write_text(
            "Severity: HIGH\n\n# BUG-001: overflow\n\n"
        )
        (d2 / "code_location.txt").write_text("src/parser.c:42\n")
        research_db.sync_findings(db, "projectB", findings_b)

        row = db.execute(
            "SELECT duplicate_of FROM findings WHERE project='projectB' AND finding_id='BUG-001'"
        ).fetchone()
        assert row["duplicate_of"] == "projectA/VULN-001"
        db.close()

    def test_no_false_positive(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")

        findings_a = tmp_path / "findings_a"
        d = findings_a / "VULN-001"
        d.mkdir(parents=True)
        (d / "description.md").write_text("Severity: HIGH\n")
        (d / "code_location.txt").write_text("src/parser.c:42\n")
        research_db.sync_findings(db, "projectA", findings_a)

        findings_b = tmp_path / "findings_b"
        d2 = findings_b / "BUG-001"
        d2.mkdir(parents=True)
        (d2 / "description.md").write_text("Severity: HIGH\n")
        (d2 / "code_location.txt").write_text("src/other.c:10\n")
        research_db.sync_findings(db, "projectB", findings_b)

        row = db.execute(
            "SELECT duplicate_of FROM findings WHERE project='projectB'"
        ).fetchone()
        assert row["duplicate_of"] is None
        db.close()

    def test_same_project_not_flagged(self, tmp_path):
        db = research_db.open_db(tmp_path / "test.db")
        findings = tmp_path / "findings"
        for fid in ("VULN-001", "VULN-002"):
            d = findings / fid
            d.mkdir(parents=True)
            (d / "description.md").write_text("Severity: HIGH\n")
            (d / "code_location.txt").write_text("src/parser.c:42\n")
        research_db.sync_findings(db, "sameproj", findings)

        rows = db.execute(
            "SELECT duplicate_of FROM findings WHERE project='sameproj'"
        ).fetchall()
        assert all(r["duplicate_of"] is None for r in rows)
        db.close()


class TestMigrationToV13:
    def test_v12_db_gains_duplicate_of(self, tmp_path):
        import sqlite3
        p = tmp_path / "old.db"
        con = sqlite3.connect(str(p))
        con.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE findings (id INTEGER PRIMARY KEY, project TEXT, finding_id TEXT);"
            "CREATE TABLE sessions (id INTEGER PRIMARY KEY, project TEXT, session_id TEXT);"
            "CREATE TABLE audits (id INTEGER PRIMARY KEY, project TEXT, subsystem TEXT);"
            "INSERT INTO meta VALUES('schema_version','12');"
        )
        con.commit()
        con.close()

        db = research_db.open_db(p)
        cols = {r[1] for r in db.execute("PRAGMA table_info(findings)")}
        assert "duplicate_of" in cols
        assert db.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone()["value"] == str(research_db.SCHEMA_VERSION)
        db.close()
