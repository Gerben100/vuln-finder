#!/usr/bin/env python3
"""
generate_report.py — reads findings/ and builds report.html with statistics.
Launched by the orchestrator every 10 minutes, can also be run manually.
"""
import argparse
import json
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

from severity import parse_severity

BASE_DIR = Path(__file__).parent.resolve()
OUTPUT = BASE_DIR / "report.html"


def resolve_findings_dir(arg: str | None) -> Path:
    if arg:
        p = Path(arg).resolve()
        if not p.exists():
            print(f"ERROR: findings dir not found: {p}", file=sys.stderr)
            sys.exit(1)
        return p
    # Auto-detect: prefer findings-all, fall back to findings
    for candidate in ("findings-all", "findings"):
        p = BASE_DIR / candidate
        if p.exists() and p.is_dir():
            return p
    # Last resort: current working directory / findings-all
    for candidate in ("findings-all", "findings"):
        p = Path.cwd() / candidate
        if p.exists() and p.is_dir():
            return p
    print(f"ERROR: no findings dir found in {BASE_DIR} or {Path.cwd()}", file=sys.stderr)
    sys.exit(1)


FINDINGS_DIR = None  # set in main() or by tests

# INFO — a real but NON-exploitable observation (guarded overflow,
# correctness-not-security, a theoretical OOB within chunk bounds, an artifact
# the fuzzing wrapper). Saved as a finding, but separated from the exploitable ones.
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
SEVERITY_ALIAS = {"INFORMATIONAL": "INFO", "INFORMATIVE": "INFO"}
SEVERITY_COLOR = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f1c40f",
    "LOW":      "#27ae60",
    "INFO":     "#3498db",
    "UNKNOWN":  "#7f8c8d",
}
SEVERITY_BADGE = {
    "CRITICAL": "sev-critical",
    "HIGH":     "sev-high",
    "MEDIUM":   "sev-medium",
    "LOW":      "sev-low",
    "INFO":     "sev-info",
    "UNKNOWN":  "sev-unknown",
}

CONF_STAGES = [
    ("conf_audit", "AUD"), ("conf_fuzzing", "FUZ"),
    ("conf_format", "FMT"), ("conf_code_review", "REV"),
    ("conf_guards", "GRD"), ("conf_trust", "TRU"),
    ("conf_deployability", "DEP"),
    ("conf_repro", "RPR"), ("conf_evidence", "EVI"),
    ("conf_novelty", "NOV"), ("conf_severity", "SEV"),
]


# ─── DB loading ──────────────────────────────────────────────────────────────
def load_db_confidence(db_path: Path) -> dict[str, dict]:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.row_factory = sqlite3.Row
    cols = {r[1] for r in db.execute("PRAGMA table_info(findings)")}
    has_dup = "duplicate_of" in cols
    dup_col = ", duplicate_of" if has_dup else ""
    rows = db.execute(
        f"""SELECT project, finding_id,
               conf_audit, conf_fuzzing, conf_format, conf_code_review,
               conf_guards, conf_trust, conf_deployability, conf_repro,
               conf_evidence, conf_novelty, conf_severity, conf_avg{dup_col}
           FROM findings WHERE status='confirmed'"""
    ).fetchall()
    db.close()
    result = {}
    for r in rows:
        key = f"{r['project']}/{r['finding_id']}"
        d = {col: r[col] for col, _ in CONF_STAGES}
        d["conf_avg"] = r["conf_avg"]
        d["duplicate_of"] = r["duplicate_of"] if has_dup else None
        result[key] = d
    return result


def load_db_audits(db_path: Path) -> list[dict]:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.row_factory = sqlite3.Row
    rows = db.execute(
        "SELECT project, subsystem, conf_audit, conf_fuzzing, status FROM audits ORDER BY project, subsystem"
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]


def load_db_sessions(db_path: Path) -> list[dict]:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.row_factory = sqlite3.Row
    rows = db.execute(
        """SELECT project,
                  SUM(CASE WHEN duration_sec >= 120 THEN 1 ELSE 0 END) as ok_count,
                  SUM(CASE WHEN duration_sec < 120 THEN 1 ELSE 0 END) as fail_count
           FROM sessions GROUP BY project"""
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]


def load_db_rejected(db_path: Path) -> list[dict]:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.row_factory = sqlite3.Row
    rows = db.execute(
        """SELECT project, finding_id, subsystem, severity, rejection_reason
           FROM findings WHERE status='rejected'
           ORDER BY project, finding_id"""
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]


def load_db_pending(db_path: Path) -> list[dict]:
    db = sqlite3.connect(str(db_path), timeout=5)
    db.row_factory = sqlite3.Row
    rows = db.execute(
        """SELECT project, finding_id, subsystem, severity, conf_avg
           FROM findings WHERE status='pending'
           ORDER BY conf_avg DESC, project, finding_id"""
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]


def load_db_data(db_path: Path) -> dict:
    return {
        "confidence": load_db_confidence(db_path),
        "audits": load_db_audits(db_path),
        "sessions": load_db_sessions(db_path),
        "rejected": load_db_rejected(db_path),
        "pending": load_db_pending(db_path),
    }


# ─── Data loading ─────────────────────────────────────────────────────────────
def detect_severity(text: str) -> str:
    return parse_severity(text)


def load_finding(path: Path) -> dict:
    # Two equal finding formats (skills/fuzz-worker/references/
    # finding-format.md): memory-safety gives repro.sh + asan.log, a logical one —
    # poc.sh/poc.py + evidence.log. The report used to know only the first, and a logical
    # a finding was shown as «no repro, no evidence».
    evidence_path = next(
        (path / n for n in ("asan.log", "evidence.log") if (path / n).exists()),
        None,
    )
    repro_path = next(
        (path / n for n in ("repro.sh", "poc.sh", "poc.py") if (path / n).exists()),
        None,
    )

    # Take the mtime of the last modified file inside the folder
    mtimes = [f.stat().st_mtime for f in path.iterdir() if f.is_file()]
    mtime = max(mtimes) if mtimes else path.stat().st_mtime

    finding: dict = {
        "id":            path.name,
        "project":       path.parent.name,
        "severity":      "UNKNOWN",
        "title":         path.name,
        "description":   "",
        "code_location": "",
        "has_fuzztarget": (path / "fuzztarget.c").exists() or (path / "fuzztarget.cpp").exists(),
        "has_repro":      repro_path is not None,
        "repro_name":     repro_path.name if repro_path else "",
        "has_evidence":   evidence_path is not None,
        "evidence_name":  evidence_path.name if evidence_path else "",
        "mtime":          mtime,
    }

    desc_file = path / "description.md"
    if desc_file.exists():
        try:
            text = desc_file.read_text(errors="replace")[:1_048_576]
            finding["description"] = text
            finding["severity"] = detect_severity(text)
            # First non-heading line as title
            for line in text.splitlines():
                line = line.strip().lstrip("#").strip()
                if line:
                    finding["title"] = line[:120]
                    break
        except PermissionError:
            pass

    loc_file = path / "code_location.txt"
    if loc_file.exists():
        try:
            finding["code_location"] = loc_file.read_text(errors="replace").strip()[:200]
        except PermissionError:
            pass

    return finding


def load_all_findings() -> list[dict]:
    findings: list[dict] = []
    if not FINDINGS_DIR.exists():
        return findings
    for proj_dir in sorted(FINDINGS_DIR.iterdir()):
        if not proj_dir.is_dir() or proj_dir.name.startswith("."):
            continue
        for entry in sorted(proj_dir.iterdir()):
            if not entry.is_dir():
                continue
            if not str(entry.resolve()).startswith(str(proj_dir.resolve())):
                continue
            # Skip empty folders
            if not any(entry.iterdir()):
                continue
            findings.append(load_finding(entry))
    findings.sort(
        key=lambda f: (SEVERITY_ORDER.index(f["severity"]), -f["mtime"])
    )
    return findings


# ─── Stats ────────────────────────────────────────────────────────────────────
def build_stats(findings: list[dict]) -> dict:
    projects: dict[str, dict] = {}
    sev_total: dict[str, int] = {s: 0 for s in SEVERITY_ORDER}

    for f in findings:
        p = f["project"]
        if p not in projects:
            projects[p] = {s: 0 for s in SEVERITY_ORDER}
            projects[p]["total"] = 0
        projects[p][f["severity"]] += 1
        projects[p]["total"] += 1
        sev_total[f["severity"]] += 1

    return {
        "total":    len(findings),
        "projects": projects,
        "by_sev":   sev_total,
    }


# ─── HTML helpers ─────────────────────────────────────────────────────────────
def esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;").replace('"', "&quot;")
             .replace("'", "&#x27;"))


def md_to_html_simple(text: str, max_chars: int = 600) -> str:
    """Minimal Markdown → HTML (only for description)."""
    # Truncate the raw text BEFORE conversion, so as not to cut HTML tags
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0] + "…"

    lines = []
    in_list = False
    for line in text.splitlines():
        is_li = line.startswith("- ") or line.startswith("* ")
        if is_li and not in_list:
            lines.append("<ul>")
            in_list = True
        elif not is_li and in_list:
            lines.append("</ul>")
            in_list = False

        line = esc(line)
        if line.startswith("### "):
            line = f"<h4>{line[4:]}</h4>"
        elif line.startswith("## "):
            line = f"<h3>{line[3:]}</h3>"
        elif line.startswith("# "):
            line = f"<h2>{line[2:]}</h2>"
        elif line.startswith("- ") or line.startswith("* "):
            line = f"<li>{line[2:]}</li>"
        else:
            line = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", line)
            line = re.sub(r"`(.+?)`", r"<code>\1</code>", line)
        lines.append(line)

    if in_list:
        lines.append("</ul>")
    return "\n".join(lines)


def severity_bar(by_sev: dict, total: int) -> str:
    if total == 0:
        return '<div class="bar-empty">no findings</div>'
    parts = []
    for sev in SEVERITY_ORDER:
        count = by_sev.get(sev, 0)
        if count == 0:
            continue
        pct = count / total * 100
        color = SEVERITY_COLOR[sev]
        parts.append(
            f'<div class="bar-seg" style="width:{pct:.1f}%;background:{color}" '
            f'title="{sev}: {count}"></div>'
        )
    return '<div class="bar">' + "".join(parts) + "</div>"


def _conf_color(val: int) -> str:
    if val <= 0:
        return "#2d333b"
    if val <= 3:
        return "#c0392b"
    if val <= 6:
        return "#f1c40f"
    return "#27ae60"


def confidence_bars_html(conf: dict) -> str:
    parts = ['<div class="conf-bars">']
    for col, abbr in CONF_STAGES:
        val = conf.get(col, 0)
        color = _conf_color(val)
        pct = val * 10
        parts.append(
            f'<div class="conf-stage">'
            f'<span class="conf-lbl">{abbr}</span>'
            f'<div class="conf-track"><div class="conf-fill" style="width:{pct}%;background:{color}"></div></div>'
            f'<span class="conf-val">{val}</span>'
            f'</div>'
        )
    avg = conf.get("conf_avg", 0)
    avg_color = _conf_color(int(avg))
    parts.append(
        f'<div class="conf-stage conf-avg-row">'
        f'<span class="conf-lbl">AVG</span>'
        f'<div class="conf-track"><div class="conf-fill" style="width:{avg*10:.0f}%;background:{avg_color}"></div></div>'
        f'<span class="conf-val">{avg:.1f}</span>'
        f'</div>'
    )
    parts.append('</div>')
    return "".join(parts)


def finding_card(f: dict, db_data: dict | None = None) -> str:
    sev = f["severity"]
    badge_cls = SEVERITY_BADGE[sev]
    has_parts = []
    if f["has_fuzztarget"]: has_parts.append("fuzz target")
    if f["has_repro"]:       has_parts.append(esc(f["repro_name"]))
    if f["has_evidence"]:    has_parts.append(esc(f["evidence_name"]))

    dup_html = ""
    conf_html = ""
    if db_data:
        key = f"{f['project']}/{f['id']}"
        conf = db_data["confidence"].get(key)
        if conf:
            conf_html = confidence_bars_html(conf)
            if conf.get("duplicate_of"):
                dup_html = f'<span class="dup-tag">DUP: {esc(conf["duplicate_of"])}</span>'

    parts_html = " ".join(
        p if p.startswith("<span") else f'<span class="tag">{p}</span>'
        for p in has_parts
    )

    loc = f"<code class='loc'>{esc(f['code_location'])}</code>" if f["code_location"] else ""
    desc_html = md_to_html_simple(f["description"]) if f["description"] else ""

    ts = datetime.fromtimestamp(f["mtime"]).strftime("%Y-%m-%d %H:%M")

    return f"""
<div class="card" id="{esc(f['project'])}-{esc(f['id'])}">
  <div class="card-header">
    <span class="badge {badge_cls}">{sev}</span>
    <span class="card-title">{esc(f['title'])}</span>
    {dup_html}
    <span class="card-meta">{esc(f['project'])} · {ts}</span>
  </div>
  {f'<div class="card-loc">{loc}</div>' if loc else ''}
  {f'<div class="card-desc">{desc_html}</div>' if desc_html else ''}
  {conf_html}
  <div class="card-footer">{parts_html}</div>
</div>"""


def _render_health_section(sessions: list[dict]) -> str:
    if not sessions:
        return ""
    rows = ""
    for s in sessions:
        ok = s["ok_count"] or 0
        fail = s["fail_count"] or 0
        total = ok + fail
        pct = (ok / total * 100) if total else 0
        cls = "health-ok" if pct >= 50 else "health-bad"
        rows += (
            f'<div class="health-row">'
            f'<span class="health-proj">{esc(s["project"])}</span>'
            f'<span class="{cls}">{ok}/{total} ok ({pct:.0f}%)</span>'
            f'</div>'
        )
    return f'<div class="health-section"><h2>Session Health</h2>{rows}</div>'


def _render_audit_sidebar(audits: list[dict]) -> str:
    if not audits:
        return ""
    rows = ""
    cur_proj = None
    for a in audits:
        if a["project"] != cur_proj:
            cur_proj = a["project"]
            rows += f'<tr><td colspan="4" class="audit-proj">{esc(cur_proj)}</td></tr>'
        st_cls = "audit-closed" if a["status"] == "closed" else "audit-progress"
        rows += (
            f'<tr>'
            f'<td>{esc(a["subsystem"][:25])}</td>'
            f'<td>{a["conf_audit"]}</td>'
            f'<td>{a["conf_fuzzing"]}</td>'
            f'<td class="{st_cls}">{esc(a["status"])}</td>'
            f'</tr>'
        )
    return f"""
<h2 style="margin-top:1.5rem">Audit Coverage</h2>
<table class="audit-table">
  <thead><tr><th>Subsystem</th><th>CA</th><th>CF</th><th>St</th></tr></thead>
  <tbody>{rows}</tbody>
</table>"""


def _render_rejected_section(rejected: list[dict]) -> str:
    if not rejected:
        return ""
    n = len(rejected)
    cards = ""
    for r in rejected:
        sev = r.get("severity") or "UNKNOWN"
        badge_cls = SEVERITY_BADGE.get(sev, "sev-unknown")
        reason = esc(r.get("rejection_reason") or "—")[:300]
        cards += (
            f'<div class="card rejected-card">'
            f'<div class="card-header">'
            f'<span class="badge {badge_cls}">{esc(sev)}</span>'
            f'<span class="card-title">{esc(r.get("finding_id", "?"))}</span>'
            f'<span class="card-meta">{esc(r.get("project", ""))}</span>'
            f'</div>'
            f'<div class="rejected-reason">{reason}</div>'
            f'</div>'
        )
    return (
        f'<div class="rejected-section">'
        f'<button class="filter-btn" onclick="toggleRejected()"'
        f' id="rej-btn" data-label="Show {n} rejected">Show {n} rejected</button>'
        f'<div class="rejected-list" id="rej-list" style="display:none">{cards}</div>'
        f'</div>'
    )


def _render_pending_section(pending: list[dict]) -> str:
    if not pending:
        return ""
    n = len(pending)
    cards = ""
    for r in pending:
        sev = r.get("severity") or "UNKNOWN"
        badge_cls = SEVERITY_BADGE.get(sev, "sev-unknown")
        conf = r.get("conf_avg") or 0
        cards += (
            f'<div class="card pending-card">'
            f'<div class="card-header">'
            f'<span class="badge {badge_cls}">{esc(sev)}</span>'
            f'<span class="card-title">{esc(r.get("finding_id", "?"))}</span>'
            f'<span class="card-meta">{esc(r.get("project", ""))}'
            f' · conf {conf:.1f}</span>'
            f'</div>'
            f'<div class="pending-reason">Awaiting repro + skeptic verification</div>'
            f'</div>'
        )
    return (
        f'<div class="pending-section">'
        f'<button class="filter-btn" onclick="togglePending()"'
        f' id="pend-btn" data-label="Show {n} pending">Show {n} pending</button>'
        f'<div class="pending-list" id="pend-list" style="display:none">{cards}</div>'
        f'</div>'
    )


# ─── Full page ────────────────────────────────────────────────────────────────
CSS = """
:root {
  --bg: #0d1117; --surface: #161b22; --border: #30363d;
  --text: #e6edf3; --muted: #8b949e;
  --c-critical: #c0392b; --c-high: #e67e22;
  --c-medium: #f1c40f;   --c-low: #27ae60; --c-info: #3498db; --c-unknown: #7f8c8d;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font: 14px/1.6 'Segoe UI',system-ui,sans-serif; }
a { color: #58a6ff; text-decoration: none; }
h1 { font-size: 1.6rem; font-weight: 700; }
h2 { font-size: 1.1rem; font-weight: 600; margin-bottom: .5rem; }

.topbar { background: var(--surface); border-bottom: 1px solid var(--border);
          padding: 1rem 2rem; display: flex; align-items: center; gap: 1rem; }
.topbar .logo { font-size: 1.5rem; }
.topbar .updated { margin-left: auto; color: var(--muted); font-size: .85rem; }

.layout { display: grid; grid-template-columns: 260px 1fr; gap: 0; min-height: 100vh; }
.sidebar { background: var(--surface); border-right: 1px solid var(--border);
           padding: 1.5rem 1rem; position: sticky; top: 0; height: 100vh; overflow-y: auto; }
.main { padding: 1.5rem 2rem; }

/* Stats cards */
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap: .75rem; margin-bottom: 1.5rem; }
.stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
             padding: .85rem 1rem; text-align: center; }
.stat-num  { font-size: 2rem; font-weight: 700; line-height: 1; }
.stat-lbl  { font-size: .75rem; color: var(--muted); margin-top: .2rem; text-transform: uppercase; }
.stat-card.critical .stat-num { color: var(--c-critical); }
.stat-card.high     .stat-num { color: var(--c-high); }
.stat-card.medium   .stat-num { color: var(--c-medium); }
.stat-card.low      .stat-num { color: var(--c-low); }
.stat-card.info     .stat-num { color: var(--c-info); }

/* Bar */
.bar { display: flex; height: 12px; border-radius: 6px; overflow: hidden; background: #2d333b; }
.bar-seg { transition: opacity .2s; }
.bar-seg:hover { opacity: .8; }
.bar-empty { color: var(--muted); font-size: .8rem; }

/* Project table in sidebar */
.proj-table { width: 100%; border-collapse: collapse; font-size: .85rem; }
.proj-table th { color: var(--muted); text-align: left; padding: .3rem .4rem; border-bottom: 1px solid var(--border); }
.proj-table td { padding: .3rem .4rem; }
.proj-table tr:hover td { background: #1c2128; }

/* Filters */
.filters { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; }
.filter-btn { background: var(--surface); border: 1px solid var(--border); color: var(--text);
              padding: .3rem .8rem; border-radius: 20px; cursor: pointer; font-size: .8rem; }
.filter-btn.active, .filter-btn:hover { border-color: #58a6ff; color: #58a6ff; }

/* Finding cards */
.cards { display: flex; flex-direction: column; gap: .75rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }
.card:hover { border-color: #58a6ff44; }
.card-header { display: flex; align-items: flex-start; gap: .6rem; flex-wrap: wrap; }
.card-title { font-weight: 600; flex: 1; min-width: 0; }
.card-meta { color: var(--muted); font-size: .78rem; margin-left: auto; white-space: nowrap; }
.card-loc { margin-top: .4rem; }
.card-loc code { font-size: .78rem; color: #79c0ff; background: #161b22; padding: .1rem .4rem; border-radius: 4px; }
.card-desc { margin-top: .5rem; color: #cdd9e5; font-size: .85rem; line-height: 1.5;
             max-height: 120px; overflow: hidden; position: relative; }
.card-desc::after { content:''; position: absolute; bottom:0; left:0; right:0; height:30px;
                    background: linear-gradient(transparent, var(--surface)); }
.card-footer { margin-top: .6rem; display: flex; gap: .4rem; flex-wrap: wrap; }
.tag { background: #21262d; border: 1px solid var(--border); color: var(--muted);
       font-size: .72rem; padding: .1rem .5rem; border-radius: 20px; }
.tag-ok { background: #1a3a2a; border-color: #27ae60; color: #27ae60; }
.tag-no { background: #3a1a1a; border-color: #c0392b; color: #c0392b; }

/* Badges */
.badge { display: inline-block; font-size: .7rem; font-weight: 700; padding: .15rem .55rem;
         border-radius: 4px; text-transform: uppercase; letter-spacing: .05em; color: #fff; flex-shrink: 0; }
.sev-critical { background: var(--c-critical); }
.sev-high     { background: var(--c-high); color: #000; }
.sev-medium   { background: var(--c-medium); color: #000; }
.sev-low      { background: var(--c-low); }
.sev-info     { background: var(--c-info); }
.sev-unknown  { background: var(--c-unknown); }

/* Empty state */
.empty { text-align: center; padding: 4rem; color: var(--muted); }
.empty .icon { font-size: 3rem; margin-bottom: 1rem; }

/* Confidence bars */
.conf-bars { margin-top: .5rem; display: flex; flex-wrap: wrap; gap: .2rem .6rem; }
.conf-stage { display: flex; align-items: center; gap: .25rem; min-width: 90px; }
.conf-lbl { font-size: .65rem; color: var(--muted); width: 22px; text-align: right; }
.conf-track { width: 40px; height: 6px; background: #2d333b; border-radius: 3px; overflow: hidden; }
.conf-fill { height: 100%; border-radius: 3px; }
.conf-val { font-size: .65rem; color: var(--muted); width: 18px; }
.conf-avg-row .conf-lbl { font-weight: 700; color: var(--text); }
.conf-avg-row .conf-val { font-weight: 700; color: var(--text); }

/* Duplicate tag */
.dup-tag { background: #3a3520; border: 1px solid #f1c40f; color: #f1c40f;
           font-size: .68rem; padding: .1rem .5rem; border-radius: 4px; flex-shrink: 0; }

/* Audit table */
.audit-table { width: 100%; border-collapse: collapse; font-size: .78rem; margin-top: .3rem; }
.audit-table th { color: var(--muted); text-align: left; padding: .2rem .3rem; border-bottom: 1px solid var(--border); }
.audit-table td { padding: .2rem .3rem; }
.audit-proj { font-weight: 600; color: #58a6ff; padding-top: .5rem !important; }
.audit-closed { color: #27ae60; }
.audit-progress { color: #f1c40f; }

/* Session health */
.health-section { margin-bottom: 1.5rem; }
.health-row { display: flex; justify-content: space-between; padding: .2rem 0; font-size: .85rem; }
.health-proj { color: var(--text); }
.health-ok { color: #27ae60; }
.health-bad { color: #c0392b; }

/* Pending */
.pending-section { margin-top: 2rem; }
.pending-list { margin-top: .75rem; display: flex; flex-direction: column; gap: .5rem; }
.pending-card { opacity: .85; border-left: 3px solid #f1c40f; }
.pending-reason { margin-top: .3rem; font-size: .8rem; color: #f1c40f; }

/* Rejected */
.rejected-section { margin-top: 2rem; }
.rejected-list { margin-top: .75rem; display: flex; flex-direction: column; gap: .5rem; }
.rejected-card { opacity: .7; }
.rejected-reason { margin-top: .3rem; font-size: .8rem; color: var(--muted); }

@media(max-width:700px) {
  .layout { grid-template-columns: 1fr; }
  .sidebar { position: static; height: auto; }
}
"""

JS = """
function filterBySev(sev, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {
    const badge = c.querySelector('.badge');
    if (!badge) return;
    c.style.display = (sev === 'ALL' || badge.textContent === sev) ? '' : 'none';
  });
}
function filterByProject(proj, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {
    const meta = c.querySelector('.card-meta');
    if (!meta) return;
    c.style.display = (proj === 'ALL' || meta.textContent.startsWith(proj)) ? '' : 'none';
  });
}
function togglePending() {
  var el = document.getElementById('pend-list');
  var btn = document.getElementById('pend-btn');
  if (el.style.display === 'none') {
    el.style.display = '';
    btn.textContent = 'Hide pending';
  } else {
    el.style.display = 'none';
    btn.textContent = btn.dataset.label;
  }
}
function toggleRejected() {
  var el = document.getElementById('rej-list');
  var btn = document.getElementById('rej-btn');
  if (el.style.display === 'none') {
    el.style.display = '';
    btn.textContent = 'Hide rejected';
  } else {
    el.style.display = 'none';
    btn.textContent = btn.dataset.label;
  }
}
"""


def render_html(findings: list[dict], stats: dict, db_data: dict | None = None) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ── Stat cards ──
    stat_cards = f"""
<div class="stat-grid">
  <div class="stat-card"><div class="stat-num">{stats['total']}</div><div class="stat-lbl">Total</div></div>
  <div class="stat-card critical"><div class="stat-num">{stats['by_sev']['CRITICAL']}</div><div class="stat-lbl">Critical</div></div>
  <div class="stat-card high"><div class="stat-num">{stats['by_sev']['HIGH']}</div><div class="stat-lbl">High</div></div>
  <div class="stat-card medium"><div class="stat-num">{stats['by_sev']['MEDIUM']}</div><div class="stat-lbl">Medium</div></div>
  <div class="stat-card low"><div class="stat-num">{stats['by_sev']['LOW']}</div><div class="stat-lbl">Low</div></div>
  <div class="stat-card info"><div class="stat-num">{stats['by_sev']['INFO']}</div><div class="stat-lbl">Info</div></div>
</div>
{severity_bar(stats['by_sev'], stats['total'])}
"""

    # ── Session health (if DB) ──
    health_html = ""
    if db_data:
        health_html = _render_health_section(db_data["sessions"])

    # ── Sidebar project table ──
    proj_rows = ""
    for proj, data in sorted(stats["projects"].items()):
        c = data.get("CRITICAL", 0)
        h = data.get("HIGH", 0)
        m = data.get("MEDIUM", 0)
        l = data.get("LOW", 0)
        proj_rows += f"""
<tr onclick="filterByProject('{esc(proj)}', this)" style="cursor:pointer">
  <td>{esc(proj)}</td>
  <td style="color:var(--c-critical)">{c}</td>
  <td style="color:var(--c-high)">{h}</td>
  <td style="color:var(--c-medium)">{m}</td>
  <td style="color:var(--c-low)">{l}</td>
</tr>"""

    sidebar_content = f"""
<h2>Projects</h2>
<table class="proj-table">
  <thead><tr><th>Name</th><th>C</th><th>H</th><th>M</th><th>L</th></tr></thead>
  <tbody>{proj_rows if proj_rows else '<tr><td colspan=5 style="color:var(--muted)">no projects yet</td></tr>'}</tbody>
</table>
"""

    # ── Audit coverage (if DB) ──
    if db_data:
        sidebar_content += _render_audit_sidebar(db_data["audits"])

    # ── Filters ──
    sev_btns = '<button class="filter-btn active" onclick="filterBySev(\'ALL\',this)">All</button>'
    for sev in SEVERITY_ORDER[:-1]:
        sev_btns += f'<button class="filter-btn" onclick="filterBySev(\'{sev}\',this)">{sev}</button>'

    # ── Cards ──
    if findings:
        cards_html = '<div class="cards">' + "".join(finding_card(f, db_data) for f in findings) + "</div>"
    else:
        cards_html = """
<div class="empty">
  <div class="icon">🔍</div>
  <p>No findings yet.<br>Start the orchestrator and wait for Claude to find something.</p>
</div>"""

    # ── Pending + Rejected (if DB) ──
    pending_html = ""
    rejected_html = ""
    if db_data:
        pending_html = _render_pending_section(db_data["pending"])
        rejected_html = _render_rejected_section(db_data["rejected"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Claude-Fuzz · Findings Dashboard</title>
<style>{CSS}</style>
</head>
<body>
<div class="topbar">
  <span class="logo">🐛</span>
  <h1>Claude-Fuzz Dashboard</h1>
  <span class="updated">Updated: {now}</span>
</div>
<div class="layout">
  <aside class="sidebar">{sidebar_content}</aside>
  <main class="main">
    {stat_cards}
    {health_html}
    <div class="filters">{sev_btns}</div>
    {cards_html}
    {pending_html}
    {rejected_html}
  </main>
</div>
<script>{JS}</script>
</body>
</html>"""


# ─── Entry point ─────────────────────────────────────────────────────────────
def main() -> None:
    global FINDINGS_DIR, OUTPUT

    parser = argparse.ArgumentParser()
    parser.add_argument("--findings-dir", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--db", default=None, help="Path to research.db for enhanced report")
    args = parser.parse_args()

    FINDINGS_DIR = resolve_findings_dir(args.findings_dir)
    if args.output:
        OUTPUT = Path(args.output).resolve()

    print(f"Using findings dir: {FINDINGS_DIR}", file=sys.stderr)

    db_data = None
    if args.db:
        db_path = Path(args.db).resolve()
        if db_path.exists():
            db_data = load_db_data(db_path)
            print(f"Using DB: {db_path}", file=sys.stderr)
        else:
            print(f"WARNING: DB not found: {db_path}", file=sys.stderr)

    findings = load_all_findings()
    stats = build_stats(findings)
    html = render_html(findings, stats, db_data)
    OUTPUT.write_text(html, encoding="utf-8")
    print(f"report.html written — {stats['total']} findings", file=sys.stderr)


if __name__ == "__main__":
    main()
