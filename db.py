"""
The research DB (SQLite).

Two tables:
  research — the investigation process (subsystem → file → status)
  findings — the lifecycle of each candidate, including rejected ones

The orchestrator is the only writer, syncs from findings/ every cycle.
Agents write the file structure into findings/, the orchestrator pulls it into the DB.
"""
import re
import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 3

SCHEMA = """\
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS research (
    id           INTEGER PRIMARY KEY,
    project      TEXT NOT NULL,
    subsystem    TEXT NOT NULL,
    file_path    TEXT NOT NULL DEFAULT '',
    status       TEXT DEFAULT 'audited',
    updated_at   TEXT,
    UNIQUE(project, subsystem, file_path)
);

CREATE TABLE IF NOT EXISTS findings (
    id               INTEGER PRIMARY KEY,
    project          TEXT NOT NULL,
    finding_id       TEXT NOT NULL,
    subsystem        TEXT,
    file_path        TEXT,
    severity         TEXT,
    bug_type         TEXT,
    title            TEXT,
    component        TEXT,
    commit_hash      TEXT,

    -- pipeline: worker → skeptic → lead
    stage            TEXT DEFAULT 'candidate',
    status           TEXT DEFAULT 'pending',
    rejection_stage  TEXT,
    rejection_reason TEXT,

    found_at         TEXT,
    verified_at      TEXT,
    updated_at       TEXT,

    UNIQUE(project, finding_id)
);
"""

# Stages of a finding's pipeline (order matters):
#   candidate     — the worker created a candidate
#   format        — step 1: file format and completeness
#   code_review   — step 2: source code review
#   guards        — step 3: guards in the call path
#   trust_boundary— step 4: trust boundary and threat model
#   repro         — step 5: clean run of repro/poc
#   evidence      — step 6: asan/evidence log verification
#   novelty       — step 7: novelty (HEAD, duplicates, CVE)
#   severity      — step 8: adequacy of severity
#   confirmed     — survived all steps
STAGES = (
    "candidate", "format", "code_review", "guards", "trust_boundary",
    "repro", "evidence", "novelty", "severity", "confirmed",
)

# Finding statuses:
#   pending   — not yet checked by the skeptic
#   checking  — the skeptic is working
#   confirmed — passed all steps
#   rejected  — rejected at a specific stage (rejection_stage + rejection_reason)
#   info      — not exploitable, recorded as INFO
STATUSES = ("pending", "checking", "confirmed", "rejected", "info")


def open_db(db_path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    db.execute(
        "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
        (str(SCHEMA_VERSION),),
    )
    db.commit()
    return db


# ─── Parsing description.md ─────────────────────────────────────────────────

_SEV_RE = re.compile(r"(?:^##\s*)?severity\s*:\s*(\w+)", re.IGNORECASE)
_TYPE_RE = re.compile(r"##\s*Error type\s*\n+(.+)", re.MULTILINE)
_COMP_RE = re.compile(r"\*\*Component[:\s]*\*\*\s*(.+)", re.IGNORECASE)
_COMMIT_RE = re.compile(
    r"\*\*Commit[:\s]*\*\*\s*`?([0-9a-f]{7,40})`?", re.IGNORECASE
)
_TITLE_RE = re.compile(r"^#\s+\S+:\s*(.+)", re.MULTILINE)


def _parse_description(text: str) -> dict:
    info: dict = {}
    m = _SEV_RE.search(text)
    if m:
        sev = m.group(1).upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO",
                    "INFORMATIONAL"):
            info["severity"] = "INFO" if sev == "INFORMATIONAL" else sev
    m = _TYPE_RE.search(text)
    if m:
        info["bug_type"] = m.group(1).strip()
    m = _COMP_RE.search(text)
    if m:
        info["component"] = m.group(1).strip().strip("`")
    m = _COMMIT_RE.search(text)
    if m:
        info["commit_hash"] = m.group(1)
    m = _TITLE_RE.search(text)
    if m:
        info["title"] = m.group(1).strip()
    return info


def _parse_code_location(text: str) -> str | None:
    m = re.search(r"File:\s*(\S+)", text)
    return m.group(1) if m else None


# ─── Sync findings ──────────────────────────────────────────────────────────

def sync_findings(db: sqlite3.Connection, project: str,
                  findings_dir: Path) -> int:
    if not findings_dir.exists():
        return 0
    added = 0
    now = datetime.utcnow().isoformat(timespec="seconds")

    for entry in sorted(findings_dir.iterdir()):
        if not entry.is_dir():
            continue
        finding_id = entry.name

        cur = db.execute(
            "SELECT id FROM findings WHERE project=? AND finding_id=?",
            (project, finding_id),
        )
        if cur.fetchone():
            continue

        subsystem = (finding_id.rsplit("-", 1)[0].lower()
                     if "-" in finding_id else finding_id)

        desc_file = entry / "description.md"
        info: dict = {}
        if desc_file.exists():
            info = _parse_description(desc_file.read_text(errors="replace"))

        loc_file = entry / "code_location.txt"
        file_path = None
        if loc_file.exists():
            file_path = _parse_code_location(
                loc_file.read_text(errors="replace"))

        found_at = None
        try:
            found_at = datetime.fromtimestamp(
                entry.stat().st_ctime
            ).isoformat(timespec="seconds")
        except OSError:
            pass

        sev = info.get("severity")
        if sev == "INFO":
            stage, status = "confirmed", "info"
        elif sev:
            stage, status = "confirmed", "confirmed"
        else:
            stage, status = "candidate", "pending"

        db.execute(
            """INSERT INTO findings
               (project, finding_id, subsystem, file_path,
                severity, bug_type, title, component, commit_hash,
                stage, status,
                found_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (project, finding_id, subsystem, file_path,
             sev, info.get("bug_type"), info.get("title"),
             info.get("component"), info.get("commit_hash"),
             stage, status,
             found_at, now),
        )
        added += 1

        # research: mark the subsystem+file as having a finding
        db.execute(
            """INSERT INTO research(project, subsystem, file_path, status, updated_at)
               VALUES(?,?,?,?,?)
               ON CONFLICT(project, subsystem, file_path)
               DO UPDATE SET status='finding', updated_at=?""",
            (project, subsystem, file_path or "", "finding", now, now),
        )

    db.commit()
    return added


def sync_project(db: sqlite3.Connection, project: str,
                 findings_dir: Path) -> dict:
    n = sync_findings(db, project, findings_dir)
    return {"new_findings": n}
