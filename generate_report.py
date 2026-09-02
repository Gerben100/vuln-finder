#!/usr/bin/env python3
"""
generate_report.py — reads findings/ and builds report.html with statistics.
Launched by the orchestrator every 10 minutes, can also be run manually.
"""
import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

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


# ─── Data loading ─────────────────────────────────────────────────────────────
def detect_severity(text: str) -> str:
    valid = set(SEVERITY_ORDER[:-1])  # CRITICAL HIGH MEDIUM LOW INFO

    def norm(word: str) -> str:
        sev = SEVERITY_ALIAS.get(word.upper(), word.upper())
        return sev if sev in valid else ""

    lines = text.splitlines()
    for i, line in enumerate(lines):
        # Format: "Severity: HIGH" / "**Severity**: HIGH" / "**Severity** HIGH"
        m = re.search(r'\*{0,2}severity\*{0,2}\s*:?\s*\**(\w+)', line, re.IGNORECASE)
        if m and norm(m.group(1)):
            return norm(m.group(1))
        # Table format: "| Severity | HIGH |"
        m = re.search(r'\|\s*severity\s*\|\s*\**(\w+)', line, re.IGNORECASE)
        if m and norm(m.group(1)):
            return norm(m.group(1))
        # Format: "## Severity" — we take the next non-empty line
        if re.match(r'#+\s*severity\s*$', line, re.IGNORECASE):
            for next_line in lines[i+1:]:
                candidate = re.sub(r'[*`_\[\]]', '', next_line).strip().split()[0] if next_line.strip() else ""
                if norm(candidate):
                    return norm(candidate)
                if candidate:
                    break
    return "UNKNOWN"


def load_finding(path: Path) -> dict:
    asan_path = path / "asan.log"
    asan_text = ""
    if asan_path.exists():
        try:
            asan_text = asan_path.read_text(errors="replace").strip()
        except PermissionError:
            asan_text = ""
    reproduced = None
    if asan_text:
        reproduced = not asan_text.upper().startswith("NOT_REPRODUCED")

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
        "has_repro":      (path / "repro.sh").exists(),
        "has_asan":       asan_path.exists(),
        "reproduced":     reproduced,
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


def finding_card(f: dict) -> str:
    sev = f["severity"]
    badge_cls = SEVERITY_BADGE[sev]
    has_parts = []
    if f["has_fuzztarget"]: has_parts.append("fuzz target")
    if f["has_repro"]:       has_parts.append("repro")
    if f["has_asan"]:
        if f["reproduced"] is True:
            has_parts.append('<span class="tag tag-ok">✓ reproduced</span>')
        elif f["reproduced"] is False:
            has_parts.append('<span class="tag tag-no">✗ not reproduced</span>')
        else:
            has_parts.append("ASAN log")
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
    <span class="card-meta">{esc(f['project'])} · {ts}</span>
  </div>
  {f'<div class="card-loc">{loc}</div>' if loc else ''}
  {f'<div class="card-desc">{desc_html}</div>' if desc_html else ''}
  <div class="card-footer">{parts_html}</div>
</div>"""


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
"""


def render_html(findings: list[dict], stats: dict) -> str:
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

    # ── Filters ──
    sev_btns = '<button class="filter-btn active" onclick="filterBySev(\'ALL\',this)">All</button>'
    for sev in SEVERITY_ORDER[:-1]:
        sev_btns += f'<button class="filter-btn" onclick="filterBySev(\'{sev}\',this)">{sev}</button>'

    # ── Cards ──
    if findings:
        cards_html = '<div class="cards">' + "".join(finding_card(f) for f in findings) + "</div>"
    else:
        cards_html = """
<div class="empty">
  <div class="icon">🔍</div>
  <p>No findings yet.<br>Start the orchestrator and wait for Claude to find something.</p>
</div>"""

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
    <div class="filters">{sev_btns}</div>
    {cards_html}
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
    args = parser.parse_args()

    FINDINGS_DIR = resolve_findings_dir(args.findings_dir)
    if args.output:
        OUTPUT = Path(args.output).resolve()

    print(f"Using findings dir: {FINDINGS_DIR}", file=sys.stderr)

    findings = load_all_findings()
    stats = build_stats(findings)
    html = render_html(findings, stats)
    OUTPUT.write_text(html, encoding="utf-8")
    print(f"report.html written — {stats['total']} findings", file=sys.stderr)


if __name__ == "__main__":
    main()
