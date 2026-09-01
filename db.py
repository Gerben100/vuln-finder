"""
The research DB (SQLite).

The only writer is orchestrator.py: it syncs data from findings/,
session_health.log and container states every cycle. The DB file —
research.db at the project root.
"""
import re
import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """\
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS campaigns (
    id          INTEGER PRIMARY KEY,
    project     TEXT UNIQUE NOT NULL,
    started_at  TEXT,
    ended_at    TEXT,
    status      TEXT DEFAULT 'active',
    commit_hash TEXT
);

CREATE TABLE IF NOT EXISTS subsystems (
    id             INTEGER PRIMARY KEY,
    campaign_id    INTEGER REFERENCES campaigns(id),
    name           TEXT NOT NULL,
    status         TEXT DEFAULT 'queued',
    attack_surface TEXT,
    hours_spent    REAL DEFAULT 0,
    sessions_count INTEGER DEFAULT 0,
    UNIQUE(campaign_id, name)
);

CREATE TABLE IF NOT EXISTS findings (
    id               INTEGER PRIMARY KEY,
    campaign_id      INTEGER REFERENCES campaigns(id),
    subsystem_id     INTEGER REFERENCES subsystems(id),
    short_id         TEXT NOT NULL,
    file_path        TEXT,
    severity         TEXT,
    bug_type         TEXT,
    status           TEXT DEFAULT 'candidate',
    found_at         TEXT,
    verified_at      TEXT,
    rejection_reason TEXT,
    commit_hash      TEXT,
    component        TEXT,
    title            TEXT,
    UNIQUE(campaign_id, short_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    id           INTEGER PRIMARY KEY,
    campaign_id  INTEGER REFERENCES campaigns(id),
    session_num  INTEGER,
    started_at   TEXT,
    duration_secs REAL,
    outcome      TEXT,
    cause        TEXT,
    jsonl_bytes  INTEGER,
    UNIQUE(campaign_id, session_num)
);
"""


def open_db(db_path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    cur = db.execute("SELECT value FROM meta WHERE key='schema_version'")
    row = cur.fetchone()
    if not row:
        db.execute("INSERT INTO meta(key,value) VALUES('schema_version',?)",
                   (str(SCHEMA_VERSION),))
    db.commit()
    return db


# ─── Campaigns ───────────────────────────────────────────────────────────────

def ensure_campaign(db: sqlite3.Connection, project: str) -> int:
    cur = db.execute("SELECT id FROM campaigns WHERE project=?", (project,))
    row = cur.fetchone()
    if row:
        return row["id"]
    now = datetime.utcnow().isoformat(timespec="seconds")
    cur = db.execute(
        "INSERT INTO campaigns(project, started_at, status) VALUES(?,?,?)",
        (project, now, "active"),
    )
    db.commit()
    return cur.lastrowid


def update_campaign_status(db: sqlite3.Connection, campaign_id: int,
                           status: str, ended_at: str | None = None) -> None:
    if ended_at:
        db.execute("UPDATE campaigns SET status=?, ended_at=? WHERE id=?",
                   (status, ended_at, campaign_id))
    else:
        db.execute("UPDATE campaigns SET status=? WHERE id=?",
                   (status, campaign_id))
    db.commit()


# ─── Sessions ────────────────────────────────────────────────────────────────

_HEALTH_RE = re.compile(
    r"(?P<ts>\S+)\s+"
    r"session=(?P<num>\d+)\s+"
    r"outcome=(?P<outcome>\S+)\s+"
    r"dur=(?P<dur>[\d.]+)s\s+"
    r"rc=\d+\s+"
    r"cause=(?P<cause>\S+)\s+"
    r"jsonl=(?P<jsonl>\d+)B"
)


def sync_sessions(db: sqlite3.Connection, campaign_id: int,
                  health_log: Path) -> int:
    if not health_log.exists():
        return 0
    added = 0
    for line in health_log.read_text(errors="replace").splitlines():
        m = _HEALTH_RE.search(line)
        if not m:
            continue
        num = int(m.group("num"))
        try:
            db.execute(
                """INSERT INTO sessions
                   (campaign_id, session_num, started_at, duration_secs,
                    outcome, cause, jsonl_bytes)
                   VALUES(?,?,?,?,?,?,?)""",
                (campaign_id, num, m.group("ts"), float(m.group("dur")),
                 m.group("outcome"), m.group("cause"),
                 int(m.group("jsonl"))),
            )
            added += 1
        except sqlite3.IntegrityError:
            pass
    db.commit()
    return added


# ─── Findings ────────────────────────────────────────────────────────────────

_SEV_RE = re.compile(r"(?:^##\s*)?severity\s*:\s*(\w+)", re.IGNORECASE)
_TYPE_RE = re.compile(r"##\s*Error type\s*\n+(.+)", re.MULTILINE)
_COMP_RE = re.compile(r"\*\*Component[:\s]*\*\*\s*(.+)", re.IGNORECASE)
_COMMIT_RE = re.compile(r"\*\*Commit[:\s]*\*\*\s*`?([0-9a-f]{7,40})`?",
                        re.IGNORECASE)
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


def sync_findings(db: sqlite3.Connection, campaign_id: int,
                  findings_dir: Path) -> int:
    if not findings_dir.exists():
        return 0
    added = 0
    for entry in sorted(findings_dir.iterdir()):
        if not entry.is_dir():
            continue
        short_id = entry.name
        cur = db.execute(
            "SELECT id FROM findings WHERE campaign_id=? AND short_id=?",
            (campaign_id, short_id),
        )
        if cur.fetchone():
            continue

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
                entry.stat().st_ctime).isoformat(timespec="seconds")
        except OSError:
            pass

        # subsystem from short_id (BOOTD-001 → BOOTD → subsystem bootd)
        sub_prefix = short_id.rsplit("-", 1)[0].lower() if "-" in short_id else None
        subsystem_id = None
        if sub_prefix:
            cur = db.execute(
                "SELECT id FROM subsystems WHERE campaign_id=? AND name=?",
                (campaign_id, sub_prefix),
            )
            row = cur.fetchone()
            if row:
                subsystem_id = row["id"]

        db.execute(
            """INSERT INTO findings
               (campaign_id, subsystem_id, short_id, file_path, severity,
                bug_type, status, found_at, commit_hash, component, title)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (campaign_id, subsystem_id, short_id, file_path,
             info.get("severity"), info.get("bug_type"),
             "confirmed" if info.get("severity") else "candidate",
             found_at, info.get("commit_hash"), info.get("component"),
             info.get("title")),
        )
        added += 1
    db.commit()
    return added


# ─── Subsystems ──────────────────────────────────────────────────────────────

def ensure_subsystem(db: sqlite3.Connection, campaign_id: int,
                     name: str, **kwargs) -> int:
    cur = db.execute(
        "SELECT id FROM subsystems WHERE campaign_id=? AND name=?",
        (campaign_id, name),
    )
    row = cur.fetchone()
    if row:
        return row["id"]
    cols = "campaign_id, name"
    vals = [campaign_id, name]
    placeholders = "?,?"
    for k in ("status", "attack_surface"):
        if k in kwargs:
            cols += f", {k}"
            vals.append(kwargs[k])
            placeholders += ",?"
    cur = db.execute(
        f"INSERT INTO subsystems({cols}) VALUES({placeholders})", vals)
    db.commit()
    return cur.lastrowid


def _infer_subsystems_from_findings(db: sqlite3.Connection,
                                    campaign_id: int,
                                    findings_dir: Path) -> None:
    """Creates subsystem records from findings' short_id (BOOTD-001 → bootd)."""
    if not findings_dir.exists():
        return
    for entry in sorted(findings_dir.iterdir()):
        if not entry.is_dir() or "-" not in entry.name:
            continue
        prefix = entry.name.rsplit("-", 1)[0].lower()
        ensure_subsystem(db, campaign_id, prefix)


# ─── Top-level sync ─────────────────────────────────────────────────────────

def sync_project(db: sqlite3.Connection, project: str,
                 findings_dir: Path, log_dir: Path,
                 is_done: bool = False) -> dict:
    cid = ensure_campaign(db, project)
    _infer_subsystems_from_findings(db, cid, findings_dir)
    n_findings = sync_findings(db, cid, findings_dir)
    n_sessions = sync_sessions(db, cid, log_dir / "session_health.log")

    if is_done:
        now = datetime.utcnow().isoformat(timespec="seconds")
        update_campaign_status(db, cid, "done", ended_at=now)

    return {"campaign_id": cid, "new_findings": n_findings,
            "new_sessions": n_sessions}
