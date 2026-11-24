"""
The research DB (SQLite).

Five tables:
  meta     — schema version
  findings — each candidate with the confidence for each stage (weighted)
  sessions — per-session context metrics (lead/worker/repro/mapper/skeptic)
  audits   — the subsystem's audit result (conf_audit/conf_fuzzing, status)
  research — subsystem → file → status; a historical snapshot, no readers

The orchestrator is the only writer, syncs from findings/ every cycle.
Agents write the file structure into findings/, the orchestrator pulls it into the DB.
"""
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from severity import parse_severity

SCHEMA_VERSION = 15
_MAX_DESC_SIZE = 1 << 20  # 1 MiB — protection against DoS via a giant description.md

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
    status       TEXT DEFAULT 'queued',
    confidence   INTEGER DEFAULT 0,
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
    commit_hash      TEXT,

    -- confidence per stage (0 = not scored, 1-10)
    -- research stages (worker)
    conf_audit       INTEGER DEFAULT 0,
    conf_fuzzing     INTEGER DEFAULT 0,
    -- verification stages (skeptic, updates repro/evidence from worker)
    conf_format      INTEGER DEFAULT 0,
    conf_code_review INTEGER DEFAULT 0,
    conf_guards      INTEGER DEFAULT 0,
    conf_trust       INTEGER DEFAULT 0,
    conf_repro       INTEGER DEFAULT 0,
    conf_evidence    INTEGER DEFAULT 0,
    conf_deployability INTEGER DEFAULT 0,
    conf_novelty     INTEGER DEFAULT 0,
    conf_severity    INTEGER DEFAULT 0,

    conf_avg         REAL DEFAULT 0,

    status           TEXT DEFAULT 'pending',
    rejection_reason TEXT,

    found_at         TEXT,
    updated_at       TEXT,

    UNIQUE(project, finding_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    id               INTEGER PRIMARY KEY,
    project          TEXT NOT NULL,
    session_id       TEXT NOT NULL,

    ctx_lead_pct     INTEGER DEFAULT 0,
    ctx_lead_tokens  INTEGER DEFAULT 0,

    ctx_worker_pct   INTEGER DEFAULT 0,
    ctx_worker_tokens INTEGER DEFAULT 0,

    ctx_mapper_pct   INTEGER DEFAULT 0,
    ctx_mapper_tokens INTEGER DEFAULT 0,

    ctx_skeptic_pct   INTEGER DEFAULT 0,
    ctx_skeptic_tokens INTEGER DEFAULT 0,

    ctx_repro_pct     INTEGER DEFAULT 0,
    ctx_repro_tokens  INTEGER DEFAULT 0,

    exit_code        INTEGER,
    duration_sec     INTEGER DEFAULT 0,

    input_tokens     INTEGER DEFAULT 0,
    output_tokens    INTEGER DEFAULT 0,
    cache_read_tokens  INTEGER DEFAULT 0,
    cache_create_tokens INTEGER DEFAULT 0,

    UNIQUE(project, session_id)
);

CREATE TABLE IF NOT EXISTS audits (
    id             INTEGER PRIMARY KEY,
    project        TEXT NOT NULL,
    subsystem      TEXT NOT NULL,
    conf_audit     INTEGER DEFAULT 0,
    conf_fuzzing   INTEGER DEFAULT 0,
    status         TEXT DEFAULT 'in_progress',
    updated_at     TEXT,
    UNIQUE(project, subsystem)
);
"""

STAGE_WEIGHTS = {
    "conf_audit":         1.0,
    "conf_fuzzing":       1.0,
    "conf_format":        0.5,
    "conf_code_review":   1.2,
    "conf_guards":        1.5,
    "conf_trust":         1.5,
    "conf_deployability": 1.3,
    "conf_repro":         1.5,
    "conf_evidence":      1.0,
    "conf_novelty":       1.0,
    "conf_severity":      0.8,
}

CONF_COLUMNS = set(STAGE_WEIGHTS.keys())


def _migrate(db: sqlite3.Connection) -> None:
    cur = db.execute(
        "SELECT value FROM meta WHERE key='schema_version'"
    )
    row = cur.fetchone()
    old = int(row["value"]) if row else 0

    if old < 10:
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        if "ctx_skeptic_pct" not in cols:
            db.execute(
                "ALTER TABLE sessions ADD COLUMN ctx_skeptic_pct INTEGER DEFAULT 0"
            )
            db.execute(
                "ALTER TABLE sessions ADD COLUMN ctx_skeptic_tokens INTEGER DEFAULT 0"
            )

    if old < 11:
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        if "ctx_repro_pct" not in cols:
            db.execute(
                "ALTER TABLE sessions ADD COLUMN ctx_repro_pct INTEGER DEFAULT 0"
            )
            db.execute(
                "ALTER TABLE sessions ADD COLUMN ctx_repro_tokens INTEGER DEFAULT 0"
            )

    if old < 12:
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        if "started_at" in cols:
            keep = [r[1] for r in db.execute("PRAGMA table_info(sessions)")
                    if r[1] not in ("started_at", "ended_at")]
            col_list = ", ".join(keep)
            db.execute(f"CREATE TABLE _sessions_tmp AS SELECT {col_list} FROM sessions")
            db.execute("DROP TABLE sessions")
            db.execute("ALTER TABLE _sessions_tmp RENAME TO sessions")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_sess ON sessions(project, session_id)")

    if old < 13:
        cols = {r[1] for r in db.execute("PRAGMA table_info(findings)")}
        if "duplicate_of" not in cols:
            db.execute(
                "ALTER TABLE findings ADD COLUMN duplicate_of TEXT"
            )

    if old < 14:
        cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
        for col in ("input_tokens", "output_tokens",
                     "cache_read_tokens", "cache_create_tokens"):
            if col not in cols:
                db.execute(
                    f"ALTER TABLE sessions ADD COLUMN {col} INTEGER DEFAULT 0"
                )

    if old < 15:
        cols = {r[1] for r in db.execute("PRAGMA table_info(findings)")}
        if "conf_deployability" not in cols:
            db.execute(
                "ALTER TABLE findings ADD COLUMN conf_deployability INTEGER DEFAULT 0"
            )


def open_db(db_path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    _migrate(db)
    db.execute(
        "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
        (str(SCHEMA_VERSION),),
    )
    db.commit()
    return db


# ─── Parsing description.md ─────────────────────────────────────────────────

# A heading with the defect class. The template suggests "## Bug type", but agents in
# real findings write "## Class", "## Defect type", etc. — we accept all,
# otherwise the bug_type column always stays empty (as it was before).
_TYPE_RE = re.compile(
    r"^#{2,4}\s*(?:(?:Bug|Error|Defect)\s+type|Type|Class(?:\s+defect)?|Defect\s+class|Bug type)"
    r"\s*\n+\s*(.+)",
    re.MULTILINE | re.IGNORECASE,
)
_COMMIT_RE = re.compile(
    r"(?:\*\*Commit[:\s]*\*\*\s*`?|^##\s*HEAD\s*\n)([0-9a-f]{7,40})",
    re.IGNORECASE | re.MULTILINE,
)
# The finding title is the FIRST H1 of the file. A `:`/`—` separator used to be required,
# and if it was missing, the regex ran off to any next H1 — what landed in the DB was
# a random string (for example "CONFIRMED, severity LOW" from the skeptic's verdict).
_TITLE_RE = re.compile(r"^#[^#\S]*\s*(.+)$", re.MULTILINE)
# Optional prefix like "SHORT-ID: " or "subsystem — " at the start of the H1.
_TITLE_PREFIX_RE = re.compile(r"^[\w./-]{2,40}\s*[:—–]\s*(?=\S)")
_CONF_RE = re.compile(
    r"conf_(\w+)\s*:\s*(?:\d+\s*→\s*)?(\d+)", re.MULTILINE
)

_CONF_ALIASES = {"asan": "evidence"}


def _parse_description(text: str) -> dict:
    info: dict = {}
    sev = parse_severity(text)
    if sev != "UNKNOWN":
        info["severity"] = sev
    m = _TYPE_RE.search(text)
    if m:
        info["bug_type"] = m.group(1).strip()[:200]
    m = _COMMIT_RE.search(text)
    if m:
        info["commit_hash"] = m.group(1)
    m = _TITLE_RE.search(text)
    if m:
        title = m.group(1).strip()
        title = _TITLE_PREFIX_RE.sub("", title, count=1).strip()
        if title:
            info["title"] = title
    for m in _CONF_RE.finditer(text):
        name = _CONF_ALIASES.get(m.group(1), m.group(1))
        key = f"conf_{name}"
        if key in CONF_COLUMNS:
            info[key] = int(m.group(2))
    return info


def _parse_code_location(text: str) -> str | None:
    """Path to the file from code_location.txt.

    The format is described in skills/fuzz-worker/references/finding-format.md: the first
    line — `<file>:<line>`. The other patterns — tolerance for what
    agents used to write (indentation, the «File:» prefix).
    """
    m = re.search(r"File:\s*(\S+)", text)
    if m:
        return m.group(1).split(":")[0]
    m = re.search(r"^\s*(\S+\.\w+):\d+", text, re.MULTILINE)
    if m:
        return m.group(1)
    return None


def _weighted_avg(conf: dict) -> float:
    total_w = 0.0
    total_s = 0.0
    for col, weight in STAGE_WEIGHTS.items():
        score = conf.get(col, 0)
        if score > 0:
            total_w += weight
            total_s += weight * score
    return round(total_s / total_w, 1) if total_w > 0 else 0.0


# ─── Parsing session logs ───────────────────────────────────────────────────

_SESSION_START_RE = re.compile(
    r"=== Claude-Fuzz session (\d+) ===")
_SESSION_STARTED_RE = re.compile(
    r"started\s*:\s*(\S+)")
_SESSION_END_RE = re.compile(
    r"\[session ended:.*?rc=(\d+)\s+at\s+(\S+)\]")
_CTX_ROW_RE = re.compile(
    r"\|\s*(lead|worker\s*\d*|repro\s*\d*|mapper\s*\d*|skeptic\s*\d*)"
    r"\s*\|\s*(\d+)\s*\|\s*(\d+)%\s*\|")
_TOKEN_ROW_RE = re.compile(
    r"\|\s*(input_tokens|output_tokens|cache_read_tokens|cache_create_tokens)"
    r"\s*\|\s*(\d+)\s*\|")


def _parse_session_log(text: str) -> dict | None:
    m = _SESSION_START_RE.search(text)
    if not m:
        return None
    info: dict = {"session_num": int(m.group(1))}

    started_at = None
    m = _SESSION_STARTED_RE.search(text)
    if m:
        started_at = m.group(1)

    m = _SESSION_END_RE.search(text)
    if m:
        info["exit_code"] = int(m.group(1))
        ended_at = m.group(2)
        if started_at:
            try:
                t0 = datetime.fromisoformat(started_at)
                t1 = datetime.fromisoformat(ended_at)
                info["duration_sec"] = int((t1 - t0).total_seconds())
            except ValueError:
                pass

    for m in _CTX_ROW_RE.finditer(text):
        agent = m.group(1).strip()
        tokens = int(m.group(2))
        pct = int(m.group(3))
        if agent == "lead":
            info["ctx_lead_pct"] = pct
            info["ctx_lead_tokens"] = tokens
        elif agent.startswith("worker"):
            info["ctx_worker_pct"] = max(info.get("ctx_worker_pct", 0), pct)
            info["ctx_worker_tokens"] = info.get("ctx_worker_tokens", 0) + tokens
        elif agent.startswith("mapper"):
            info["ctx_mapper_pct"] = max(info.get("ctx_mapper_pct", 0), pct)
            info["ctx_mapper_tokens"] = info.get("ctx_mapper_tokens", 0) + tokens
        elif agent.startswith("skeptic"):
            info["ctx_skeptic_pct"] = max(info.get("ctx_skeptic_pct", 0), pct)
            info["ctx_skeptic_tokens"] = info.get("ctx_skeptic_tokens", 0) + tokens
        elif agent.startswith("repro"):
            info["ctx_repro_pct"] = max(info.get("ctx_repro_pct", 0), pct)
            info["ctx_repro_tokens"] = info.get("ctx_repro_tokens", 0) + tokens

    for m in _TOKEN_ROW_RE.finditer(text):
        info[m.group(1)] = int(m.group(2))

    return info


# ─── Parsing rejections from the session log ────────────────────────────────────

# Per the skill the skeptic returns `REJECTED: <reason>`, but the logs also contain
# `**REJECTED** — reason`. We accept both forms: the regex used to require
# bold + dash and caught roughly one verdict out of eight.
_REJECTION_RE = re.compile(
    r"^[\s>*\-•]*\*{0,2}REJECTED\*{0,2}\s*[:—–-]\s*(.+?)\s*$",
    re.MULTILINE,
)
_REJECTION_SUBSYSTEM_RE = re.compile(
    r"candidates/([^/\s]+)/", re.MULTILINE
)


def _subsystem_for(pos: int, mentions: list[tuple[int, str]]) -> str | None:
    """The subsystem the verdict at position pos belongs to.

    We take the nearest mention of `candidates/<subsystem>/` ABOVE the verdict — that's
    there is a candidate that was just investigated. Previously, for all verdicts in the file
    the last subsystem in the log was attached, so in a session with several
    rejections the reasons collapsed into one.
    """
    before = [name for start, name in mentions if start < pos]
    if before:
        return before[-1]
    after = [name for start, name in mentions if start >= pos]
    return after[0] if after else None


def parse_rejections(log_dir: Path) -> dict[str, str]:
    """Extracts rejection_reason from the session logs.

    Returns {subsystem: reason} — the last rejection for each subsystem.
    """
    rejections: dict[str, str] = {}
    for log_file in sorted(log_dir.glob("*_session*.log")):
        if log_file.name.endswith((".stdout.log", ".stderr.log")):
            continue
        text = log_file.read_text(errors="replace")
        rej_matches = list(_REJECTION_RE.finditer(text))
        if not rej_matches:
            continue
        mentions = [(m.start(), m.group(1))
                    for m in _REJECTION_SUBSYSTEM_RE.finditer(text)]
        if not mentions:
            continue
        for m in rej_matches:
            subsystem = _subsystem_for(m.start(), mentions)
            if not subsystem:
                continue
            reason = m.group(1).strip()
            if len(reason) > 500:
                reason = reason[:500] + "…"
            rejections[subsystem] = reason
    return rejections


# ─── Sync findings ──────────────────────────────────────────────────────────

def _read_finding(entry: Path) -> dict:
    info: dict = {}
    desc_file = entry / "description.md"
    if desc_file.exists():
        info = _parse_description(desc_file.read_text(errors="replace")[:_MAX_DESC_SIZE])

    loc_file = entry / "code_location.txt"
    if loc_file.exists():
        loc = _parse_code_location(loc_file.read_text(errors="replace"))
        if loc:
            info["file_path"] = loc

    return info


def _status_from_severity(sev: str | None) -> str:
    if sev == "INFO":
        return "info"
    return "confirmed" if sev else "pending"


def _check_cross_project_duplicate(db: sqlite3.Connection, project: str,
                                    finding_id: str, file_path: str | None) -> None:
    if not file_path:
        return
    row = db.execute(
        """SELECT project || '/' || finding_id AS ref
           FROM findings
           WHERE file_path=? AND project!=? AND status='confirmed'
           LIMIT 1""",
        (file_path, project),
    ).fetchone()
    if row:
        db.execute(
            "UPDATE findings SET duplicate_of=? WHERE project=? AND finding_id=?",
            (row["ref"], project, finding_id),
        )


def sync_findings(db: sqlite3.Connection, project: str,
                  findings_dir: Path) -> int:
    if not findings_dir.exists():
        return 0
    added = 0
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")

    for entry in sorted(findings_dir.iterdir()):
        if not entry.is_dir():
            continue
        if not str(entry.resolve()).startswith(str(findings_dir.resolve())):
            continue
        finding_id = entry.name

        info = _read_finding(entry)
        sev = info.get("severity")
        conf = {c: info.get(c, 0) for c in CONF_COLUMNS}
        conf_avg = _weighted_avg(conf)
        subsystem = (finding_id.rsplit("-", 1)[0].lower()
                     if "-" in finding_id else finding_id)

        cur = db.execute(
            "SELECT 1 FROM findings WHERE project=? AND finding_id=?",
            (project, finding_id),
        )
        existing = cur.fetchone()

        if existing:
            db.execute(
                """UPDATE findings SET
                    severity=?, bug_type=?, title=?, commit_hash=?,
                    file_path=?,
                    conf_audit=?, conf_fuzzing=?,
                    conf_format=?, conf_code_review=?,
                    conf_guards=?, conf_trust=?, conf_deployability=?,
                    conf_repro=?, conf_evidence=?,
                    conf_novelty=?, conf_severity=?,
                    conf_avg=?, status=?, updated_at=?
                  WHERE project=? AND finding_id=?""",
                (sev, info.get("bug_type"), info.get("title"),
                 info.get("commit_hash"), info.get("file_path"),
                 conf["conf_audit"], conf["conf_fuzzing"],
                 conf["conf_format"], conf["conf_code_review"],
                 conf["conf_guards"], conf["conf_trust"], conf["conf_deployability"],
                 conf["conf_repro"], conf["conf_evidence"],
                 conf["conf_novelty"], conf["conf_severity"],
                 conf_avg, _status_from_severity(sev), now,
                 project, finding_id),
            )
        else:
            found_at = None
            try:
                found_at = datetime.fromtimestamp(
                    entry.stat().st_ctime
                ).isoformat(timespec="seconds")
            except OSError:
                pass

            db.execute(
                """INSERT INTO findings
                   (project, finding_id, subsystem, file_path,
                    severity, bug_type, title, commit_hash,
                    conf_audit, conf_fuzzing, conf_format, conf_code_review,
                    conf_guards, conf_trust, conf_deployability,
                    conf_repro, conf_evidence,
                    conf_novelty, conf_severity,
                    conf_avg, status, found_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (project, finding_id, subsystem, info.get("file_path"),
                 sev, info.get("bug_type"), info.get("title"),
                 info.get("commit_hash"),
                 conf["conf_audit"], conf["conf_fuzzing"],
                 conf["conf_format"], conf["conf_code_review"],
                 conf["conf_guards"], conf["conf_trust"], conf["conf_deployability"],
                 conf["conf_repro"], conf["conf_evidence"],
                 conf["conf_novelty"], conf["conf_severity"],
                 conf_avg, _status_from_severity(sev), found_at, now),
            )
            added += 1

        _check_cross_project_duplicate(db, project, finding_id,
                                       info.get("file_path"))

        # We take the same status as the finding (confirmed/pending/info), not
        # the constant 'finding': this table's dict otherwise diverges from both
        # findings.status, and with the mapper's map. Note: nobody reads the table —
        # neither the report nor the orchestrator; it remains a historical snapshot.
        research_status = _status_from_severity(sev)
        db.execute(
            """INSERT INTO research(project, subsystem, file_path, status, updated_at)
               VALUES(?,?,?,?,?)
               ON CONFLICT(project, subsystem, file_path)
               DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at""",
            (project, subsystem, info.get("file_path", "") or "",
             research_status, now),
        )

    db.commit()
    return added


# ─── Sync sessions ──────────────────────────────────────────────────────────

def sync_sessions(db: sqlite3.Connection, project: str,
                  log_dir: Path, since_mtime: float = 0) -> tuple[int, float]:
    if not log_dir.exists():
        return 0, since_mtime
    added = 0
    max_mtime = since_mtime

    for log_file in sorted(log_dir.glob("*_session*.log")):
        if log_file.name.endswith((".stdout.log", ".stderr.log")):
            continue

        try:
            file_mtime = log_file.stat().st_mtime
        except OSError:
            continue
        if file_mtime <= since_mtime:
            continue
        if file_mtime > max_mtime:
            max_mtime = file_mtime

        session_id = log_file.stem

        cur = db.execute(
            "SELECT 1 FROM sessions WHERE project=? AND session_id=?",
            (project, session_id),
        )
        existing = cur.fetchone()

        text = log_file.read_text(errors="replace")
        info = _parse_session_log(text)
        if not info:
            continue

        tok_vals = (
            info.get("input_tokens", 0), info.get("output_tokens", 0),
            info.get("cache_read_tokens", 0), info.get("cache_create_tokens", 0),
        )
        if existing:
            db.execute(
                """UPDATE sessions SET
                    ctx_lead_pct=?, ctx_lead_tokens=?,
                    ctx_worker_pct=?, ctx_worker_tokens=?,
                    ctx_mapper_pct=?, ctx_mapper_tokens=?,
                    ctx_skeptic_pct=?, ctx_skeptic_tokens=?,
                    ctx_repro_pct=?, ctx_repro_tokens=?,
                    exit_code=?, duration_sec=?,
                    input_tokens=?, output_tokens=?,
                    cache_read_tokens=?, cache_create_tokens=?
                  WHERE project=? AND session_id=?""",
                (info.get("ctx_lead_pct", 0), info.get("ctx_lead_tokens", 0),
                 info.get("ctx_worker_pct", 0), info.get("ctx_worker_tokens", 0),
                 info.get("ctx_mapper_pct", 0), info.get("ctx_mapper_tokens", 0),
                 info.get("ctx_skeptic_pct", 0), info.get("ctx_skeptic_tokens", 0),
                 info.get("ctx_repro_pct", 0), info.get("ctx_repro_tokens", 0),
                 info.get("exit_code"),
                 info.get("duration_sec", 0),
                 *tok_vals,
                 project, session_id),
            )
        else:
            db.execute(
                """INSERT INTO sessions
                   (project, session_id,
                    ctx_lead_pct, ctx_lead_tokens,
                    ctx_worker_pct, ctx_worker_tokens,
                    ctx_mapper_pct, ctx_mapper_tokens,
                    ctx_skeptic_pct, ctx_skeptic_tokens,
                    ctx_repro_pct, ctx_repro_tokens,
                    exit_code, duration_sec,
                    input_tokens, output_tokens,
                    cache_read_tokens, cache_create_tokens)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (project, session_id,
                 info.get("ctx_lead_pct", 0), info.get("ctx_lead_tokens", 0),
                 info.get("ctx_worker_pct", 0), info.get("ctx_worker_tokens", 0),
                 info.get("ctx_mapper_pct", 0), info.get("ctx_mapper_tokens", 0),
                 info.get("ctx_skeptic_pct", 0), info.get("ctx_skeptic_tokens", 0),
                 info.get("ctx_repro_pct", 0), info.get("ctx_repro_tokens", 0),
                 info.get("exit_code"), info.get("duration_sec", 0),
                 *tok_vals),
            )
            added += 1

    db.commit()
    return added, max_mtime


# ─── Sync audits ──────────────────────────────────────────────────────────

_AUDIT_CONF_RE = re.compile(
    r"conf_(audit|fuzzing)\s*[=:]?\s*(\d+)", re.MULTILINE
)
_AUDIT_DONE_RE = re.compile(
    r"(?<![_a-zA-Z])(?:COMPLETED|CLOSED|CLOSED|DONE|INTERRUPTED)(?![_a-zA-Z])",
    re.IGNORECASE,
)

_SECPOL_SECTION_RE = re.compile(
    r"###\s+\d+\.\s+(.+?)(?:\s+\[.+?\])?\s*\n(.*?)(?=\n###|\Z)",
    re.DOTALL,
)


def _parse_security_policy(workspace_dir: Path) -> dict[str, bool]:
    """Parses security-policy.md and returns {normalized_name: is_closed}.

    For each section a list of normalization variants is stored, so the fuzzy match
    worked with different naming styles for subsystem files.
    """
    secpol = workspace_dir / "security-policy.md"
    if not secpol.exists():
        return {}
    text = secpol.read_text(errors="replace")[:_MAX_DESC_SIZE * 2]
    result: dict[str, bool] = {}
    for m in _SECPOL_SECTION_RE.finditer(text):
        raw_name = m.group(1).strip()
        body = m.group(2)
        closed = bool(_AUDIT_DONE_RE.search(body))
        norm = re.sub(r"\s*\(.*?\)", "", raw_name).strip()
        norm = norm.replace("/", "-").replace(" ", "-").lower()
        result[norm] = closed
    return result


def _normalize_subsystem(name: str) -> str:
    return name.lower().replace(" ", "-")


def _secpol_is_closed(subsystem: str, secpol: dict[str, bool]) -> bool:
    """Checks whether the subsystem is closed according to security-policy.md.

    Exact match → substring match → token match → long-token match.
    """
    norm = _normalize_subsystem(subsystem)
    if norm in secpol:
        return secpol[norm]
    for key, closed in secpol.items():
        if closed and (norm in key or key in norm):
            return True
    tokens = set(re.split(r"[-.]", norm)) - {"", "system", "systemd"}
    if len(tokens) >= 2:
        for key, closed in secpol.items():
            if closed:
                key_tokens = set(re.split(r"[-+.—]", key)) - {"", "—"}
                if tokens.issubset(key_tokens):
                    return True
                merged = {a + b for a in key_tokens for b in key_tokens if a != b}
                if tokens - key_tokens and (tokens - key_tokens).issubset(merged):
                    return True
    for t in tokens:
        if len(t) >= 5:
            for key, closed in secpol.items():
                if closed and t in key:
                    return True
    return False


def sync_audits(db: sqlite3.Connection, project: str,
                subsystems_dir: Path,
                workspace_dir: Path | None = None) -> int:
    if not subsystems_dir.exists():
        return 0
    added = 0
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")

    secpol_status = _parse_security_policy(workspace_dir) if workspace_dir else {}

    reaudit_exhausted: set[str] = set()
    if workspace_dir:
        tracking = workspace_dir / ".reaudit_tracking.json"
        if tracking.exists():
            try:
                reaudit_exhausted = set(
                    json.loads(tracking.read_text()).get("exhausted", []))
            except (OSError, json.JSONDecodeError):
                pass

    for md_file in sorted(subsystems_dir.glob("*.md")):
        subsystem = md_file.stem
        text = md_file.read_text(errors="replace")[:_MAX_DESC_SIZE]

        conf_audit = 0
        conf_fuzzing = 0
        for m in _AUDIT_CONF_RE.finditer(text):
            if m.group(1) == "audit":
                conf_audit = int(m.group(2))
            elif m.group(1) == "fuzzing":
                conf_fuzzing = int(m.group(2))

        if _secpol_is_closed(subsystem, secpol_status):
            status = "closed"
        elif conf_audit >= 9:
            status = "closed"
        elif subsystem in reaudit_exhausted:
            status = "closed"
        else:
            status = "in_progress"

        cur = db.execute(
            "SELECT 1 FROM audits WHERE project=? AND subsystem=?",
            (project, subsystem),
        )
        existing = cur.fetchone()

        if existing:
            db.execute(
                """UPDATE audits SET
                    conf_audit=?, conf_fuzzing=?, status=?, updated_at=?
                  WHERE project=? AND subsystem=?""",
                (conf_audit, conf_fuzzing, status, now, project, subsystem),
            )
        else:
            db.execute(
                """INSERT INTO audits
                   (project, subsystem, conf_audit, conf_fuzzing, status, updated_at)
                   VALUES(?,?,?,?,?,?)""",
                (project, subsystem, conf_audit, conf_fuzzing, status, now),
            )
            added += 1

    db.commit()
    return added


def _candidate_subsystem(project: str, dir_name: str) -> str:
    """The candidate's subsystem name in the same form sync_findings writes it.

    The candidate's directory is usually named `<project>-<subsystem>`, while the finding_id —
    `<SUBSYSTEM>-NNN`, from which sync_findings derives `<subsystem>`. The prefix
    we strip by project name: previously `systemd-` was hardcoded here, and on
    any other project the dedup of candidates against findings didn't work.
    """
    return dir_name.removeprefix(f"{project}-").lower()


def _candidate_finding_id(project: str, dir_name: str) -> str:
    return _candidate_subsystem(project, dir_name).upper().replace("-", "") + "-CAND"


def sync_candidates(db: sqlite3.Connection, project: str,
                    candidates_dir: Path,
                    log_dir: Path | None = None) -> int:
    """Syncs candidates into findings.

    Status: rejected if the skeptic explicitly rejected (REJECTED in the log),
    pending if the candidate has not yet gone through the full pipeline (classifier block,
    an interrupted session, no skeptic). Skips empty directories
    (mkdir without description.md) and candidates already present in findings
    as confirmed.
    """
    if not candidates_dir.exists():
        return 0
    added = 0
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")

    rejections = parse_rejections(log_dir) if log_dir else {}

    for entry in sorted(candidates_dir.iterdir()):
        if not entry.is_dir():
            continue
        # The same symlink-guard as in sync_findings: the candidates directory is written by
        # the agent, a symlink pointing outward would lead the read beyond candidates/.
        if not str(entry.resolve()).startswith(str(candidates_dir.resolve())):
            continue
        desc_file = entry / "description.md"
        if not desc_file.exists():
            continue

        subsystem = entry.name
        info = _read_finding(entry)
        sev = info.get("severity")
        conf = {c: info.get(c, 0) for c in CONF_COLUMNS}
        conf_avg = _weighted_avg(conf)
        reason = rejections.get(subsystem)
        cand_status = "rejected" if reason else "pending"

        finding_id = _candidate_finding_id(project, subsystem)

        # Dedup: a candidate and a confirmed finding often have different subsystem
        # (mapper vs finding_id), but file_path matches. We check both.
        cand_subsystem = _candidate_subsystem(project, subsystem)
        cand_file_path = info.get("file_path")
        dedup_clauses = ["(project=? AND subsystem=? AND status='confirmed')"]
        dedup_params: list = [project, cand_subsystem]
        if cand_file_path:
            dedup_clauses.append(
                "(project=? AND file_path=? AND status='confirmed')")
            dedup_params += [project, cand_file_path]
        cur = db.execute(
            f"SELECT id FROM findings WHERE {' OR '.join(dedup_clauses)}",
            dedup_params,
        )
        if cur.fetchone():
            db.execute(
                "DELETE FROM findings WHERE project=? AND finding_id=? AND status IN ('rejected','pending')",
                (project, finding_id),
            )
            continue

        cur = db.execute(
            "SELECT 1 FROM findings WHERE project=? AND finding_id=?",
            (project, finding_id),
        )
        existing = cur.fetchone()

        if existing:
            db.execute(
                """UPDATE findings SET
                    severity=?, bug_type=?, title=?, commit_hash=?,
                    file_path=?, rejection_reason=?,
                    conf_audit=?, conf_fuzzing=?,
                    conf_format=?, conf_code_review=?,
                    conf_guards=?, conf_trust=?, conf_deployability=?,
                    conf_repro=?, conf_evidence=?,
                    conf_novelty=?, conf_severity=?,
                    conf_avg=?,
                    status=CASE WHEN ?='rejected' THEN 'rejected'
                                WHEN status='rejected' THEN 'rejected'
                                ELSE ? END,
                    updated_at=?
                  WHERE project=? AND finding_id=?""",
                (sev, info.get("bug_type"), info.get("title"),
                 info.get("commit_hash"), info.get("file_path"), reason,
                 conf["conf_audit"], conf["conf_fuzzing"],
                 conf["conf_format"], conf["conf_code_review"],
                 conf["conf_guards"], conf["conf_trust"], conf["conf_deployability"],
                 conf["conf_repro"], conf["conf_evidence"],
                 conf["conf_novelty"], conf["conf_severity"],
                 conf_avg, cand_status, cand_status, now,
                 project, finding_id),
            )
        else:
            found_at = None
            try:
                found_at = datetime.fromtimestamp(
                    desc_file.stat().st_ctime
                ).isoformat(timespec="seconds")
            except OSError:
                pass

            db.execute(
                """INSERT INTO findings
                   (project, finding_id, subsystem, file_path,
                    severity, bug_type, title, commit_hash,
                    conf_audit, conf_fuzzing, conf_format, conf_code_review,
                    conf_guards, conf_trust, conf_deployability,
                    conf_repro, conf_evidence,
                    conf_novelty, conf_severity,
                    conf_avg, status, rejection_reason, found_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (project, finding_id, subsystem, info.get("file_path"),
                 sev, info.get("bug_type"), info.get("title"),
                 info.get("commit_hash"),
                 conf["conf_audit"], conf["conf_fuzzing"],
                 conf["conf_format"], conf["conf_code_review"],
                 conf["conf_guards"], conf["conf_trust"], conf["conf_deployability"],
                 conf["conf_repro"], conf["conf_evidence"],
                 conf["conf_novelty"], conf["conf_severity"],
                 conf_avg, cand_status, reason, found_at, now),
            )
            added += 1

    db.commit()
    return added


def sync_project(db: sqlite3.Connection, project: str,
                 findings_dir: Path, log_dir: Path | None = None,
                 candidates_dir: Path | None = None,
                 subsystems_dir: Path | None = None,
                 workspace_dir: Path | None = None,
                 since_session_mtime: float = 0) -> dict:
    nf = sync_findings(db, project, findings_dir)
    nc = 0
    if candidates_dir:
        nc = sync_candidates(db, project, candidates_dir, log_dir=log_dir)
    ns = 0
    max_session_mtime = since_session_mtime
    if log_dir:
        ns, max_session_mtime = sync_sessions(db, project, log_dir,
                                              since_mtime=since_session_mtime)
    na = 0
    if subsystems_dir:
        na = sync_audits(db, project, subsystems_dir,
                         workspace_dir=workspace_dir)
    return {"new_findings": nf, "new_candidates": nc, "new_sessions": ns,
            "new_audits": na, "max_session_mtime": max_session_mtime}


# ─── Token usage ──────────────────────────────────────────────────────────

def token_summary(db: sqlite3.Connection,
                  project: str | None = None) -> dict:
    """Aggregate token usage across all or one project."""
    where = "WHERE project=?" if project else ""
    params = (project,) if project else ()
    row = db.execute(
        f"""SELECT
              COALESCE(SUM(input_tokens), 0) AS input,
              COALESCE(SUM(output_tokens), 0) AS output,
              COALESCE(SUM(cache_read_tokens), 0) AS cache_read,
              COALESCE(SUM(cache_create_tokens), 0) AS cache_create,
              COALESCE(SUM(ctx_lead_tokens), 0) AS ctx_lead,
              COALESCE(SUM(ctx_worker_tokens), 0) AS ctx_worker,
              COALESCE(SUM(ctx_mapper_tokens), 0) AS ctx_mapper,
              COALESCE(SUM(ctx_skeptic_tokens), 0) AS ctx_skeptic,
              COALESCE(SUM(ctx_repro_tokens), 0) AS ctx_repro,
              COUNT(*) AS sessions
           FROM sessions {where}""",
        params,
    ).fetchone()
    return dict(row)


# ─── Reaudit queue ──────────────────────────────────────────────────────────

_CONF_STAGE_COLS = [
    ("conf_audit", "audit"), ("conf_fuzzing", "fuzzing"),
    ("conf_format", "format"), ("conf_code_review", "code_review"),
    ("conf_guards", "guards"), ("conf_trust", "trust"),
    ("conf_deployability", "deployability"),
    ("conf_repro", "repro"), ("conf_evidence", "evidence"),
    ("conf_novelty", "novelty"), ("conf_severity", "severity"),
]


def reaudit_queue(db: sqlite3.Connection, project: str) -> list[dict]:
    rows = db.execute(
        """SELECT finding_id, subsystem, severity, conf_avg,
                  conf_audit, conf_fuzzing, conf_format, conf_code_review,
                  conf_guards, conf_trust, conf_deployability,
                  conf_repro, conf_evidence,
                  conf_novelty, conf_severity
           FROM findings
           WHERE project=? AND status IN ('confirmed','pending')""",
        (project,),
    ).fetchall()

    queue = []
    for r in rows:
        has_any = any(r[col] > 0 for col, _ in _CONF_STAGE_COLS)
        if not has_any:
            continue

        weak = []
        for col, name in _CONF_STAGE_COLS:
            val = r[col]
            if 0 < val <= 3:
                weak.append((name, val))

        if r["conf_avg"] <= 5 or weak:
            queue.append({
                "finding_id": r["finding_id"],
                "subsystem": r["subsystem"],
                "severity": r["severity"],
                "conf_avg": r["conf_avg"],
                "weak_stages": weak,
            })
    return queue


def _reaudit_audits(db: sqlite3.Connection, project: str) -> list[dict]:
    rows = db.execute(
        """SELECT subsystem, conf_audit, conf_fuzzing
           FROM audits
           WHERE project=? AND status IN ('in_progress', 'closed')
                 AND conf_audit > 0 AND conf_audit < 9""",
        (project,),
    ).fetchall()
    return [{"subsystem": r["subsystem"],
             "conf_audit": r["conf_audit"],
             "conf_fuzzing": r["conf_fuzzing"]} for r in rows]


def write_reaudit_queue(db: sqlite3.Connection, project: str,
                        workspace_dir: Path) -> int:
    finding_items = reaudit_queue(db, project)
    audit_items = _reaudit_audits(db, project)
    queue_file = workspace_dir / "reaudit-queue.md"

    if not finding_items and not audit_items:
        if queue_file.exists():
            queue_file.unlink(missing_ok=True)
        return 0

    lines = [
        "# Reaudit queue",
        "",
    ]

    if audit_items:
        lines += [
            "## Subsystems (conf_audit < 9)",
            "",
            "Raise conf_audit to 9 — reopen the subsystem and reaudit.",
            "",
            "| Subsystem | conf_audit | conf_fuzzing |",
            "|-----------|-----------|-------------|",
        ]
        for item in audit_items:
            lines.append(
                f"| {item['subsystem']} "
                f"| {item['conf_audit']} "
                f"| {item['conf_fuzzing']} |"
            )
        lines.append("")

    if finding_items:
        lines += [
            "## Low-confidence findings",
            "",
            "| Finding | Subsystem | Severity | avg | Weak stages |",
            "|---------|-----------|----------|-----|-------------|",
        ]
        for item in finding_items:
            weak_str = ", ".join(
                f"{name}={val}" for name, val in item["weak_stages"]
            ) if item["weak_stages"] else f"avg={item['conf_avg']:.1f}"
            lines.append(
                f"| {item['finding_id']} | {item['subsystem']} "
                f"| {item['severity'] or '-'} | {item['conf_avg']:.1f} "
                f"| {weak_str} |"
            )

    content = "\n".join(lines) + "\n"
    tmp = queue_file.with_suffix(".tmp")
    tmp.write_text(content)
    tmp.replace(queue_file)
    return len(finding_items) + len(audit_items)
