#!/usr/bin/env python3
"""
Instance — runs inside the container.
Runs Claude Code sessions of 8 hours each, then kills and restarts them.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT = os.environ.get("PROJECT_NAME", "unknown")
# All knobs are set in config.env → the orchestrator passes them as env into the container.
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "8"))
SESSION_SECS = SESSION_HOURS * 3600
RESTART_PAUSE = int(os.environ.get("RESTART_PAUSE", "60"))  # base pause between sessions
# Cap on waiting for Claude Code CLI background tasks (env CLAUDE_CODE_PRINT_BG_WAIT_
# CEILING_MS). The CLI default of 600 s cut off the apprentices' background fuzzing midway.
# Empty in the config → we wait the whole session (SESSION_SECS·1000), i.e. the background isn't cut off;
# 0 = wait forever. The hard stop still enforces SESSION_SECS.
BG_WAIT_CEILING_MS = (os.environ.get("BG_WAIT_CEILING_MS", "").strip()
                      or str(SESSION_SECS * 1000))
# Total research time (hours) until the campaign fully stops. Empty/0 = no
# limit. The default is synced with config.env. This is a cap on ALL the work
# of the container (unlike SESSION_HOURS — the length of a single session), resilient to
# restarts: the campaign start is persisted in logs/.research_started.
RESEARCH_HOURS = os.environ.get("RESEARCH_HOURS", "30").strip()
try:
    RESEARCH_SECS = float(RESEARCH_HOURS) * 3600 if RESEARCH_HOURS else 0.0
except ValueError:
    RESEARCH_SECS = 0.0
REAUDIT_HOURS = os.environ.get("REAUDIT_HOURS", "1").strip()
try:
    REAUDIT_SECS = float(REAUDIT_HOURS) * 3600 if REAUDIT_HOURS else 0.0
except ValueError:
    REAUDIT_SECS = 0.0
# CLAUDE_MODE: fuzz (default) | fix
CLAUDE_MODE = os.environ.get("CLAUDE_MODE", "fuzz")
# Model for sessions in the container (overridden by env CLAUDE_MODEL)
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6")
# How many apprentice subsystems the LEAD runs in parallel. The orchestrator takes the number
# from list (active:name:N) and passes the env SUBSYSTEM_PARALLELISM. The container
# brings up ONE process — the lead (the fuzz-lead skill); it spawns the apprentices itself
# with sub-agents (the Agent tool) within its own session, reading this number from env.
# instance.py doesn't use it for the process count — it only logs it.
PARALLELISM = max(1, int(os.environ.get("SUBSYSTEM_PARALLELISM", "1")))
# Size of the model's context window (tokens) — for showing context usage.
# The default is synced with config.env. Overridden by env CONTEXT_WINDOW.
CONTEXT_WINDOW = int(os.environ.get("CONTEXT_WINDOW", "1000000"))
# How often to update the context-usage block in progress.md (seconds).
# Default once an hour; overridden by env CONTEXT_METRIC_INTERVAL.
CONTEXT_METRIC_INTERVAL = int(os.environ.get("CONTEXT_METRIC_INTERVAL", "3600"))

# ─── Session health diagnostics ──────────────────────────────────────────────
# A session shorter than the threshold is almost certainly not work but an instant failure (stale
# token, exhausted usage quota, startup error). Historically working sessions ran
# ~40 min, failing ones — ~2 s, so a threshold of a couple of minutes reliably separates them.
MIN_HEALTHY_SECS = int(os.environ.get("MIN_HEALTHY_SECS", "120"))
# After this many consecutive short failures we enable exponential backoff, so that
# not hammer the shared quota every 60 s and not spawn thousands of identical empties.
BACKOFF_AFTER = int(os.environ.get("BACKOFF_AFTER", "3"))
BACKOFF_MAX_SECS = int(os.environ.get("BACKOFF_MAX_SECS", "1800"))

# Markers of the cause of Claude's instant exit in stderr/stdout. stderr used to go
# into DEVNULL and the cause was lost; now we classify the outcome by these substrings.
QUOTA_MARKERS = (
    "usage limit", "rate limit", "rate_limit", "429",
    "session limit", "session_limit",
    "quota", "resets at", "reset at", "insufficient",
    "credit balance", "overloaded", "capacity",
)
AUTH_MARKERS = (
    "authentication", "unauthorized", "401", "invalid api key",
    "invalid_api_key", "expired", "credentials", "oauth",
    "refresh token", "please run", "login",
)
MODEL_MARKERS = (
    "unknown model", "model not found", "does not exist",
    "invalid model", "404", "selected model", "may not exist",
    "access to it", "pick a different model",
)

FINDINGS_DIR = Path("/app/findings")
LOGS_DIR = Path("/app/logs")
WORKSPACE_DIR = Path("/app/workspace")
CREDS_SRC = Path("/app/claude-auth/.credentials.json")
CREDS_DST = WORKSPACE_DIR / ".claude" / ".credentials.json"
# Machine-readable log of each session's outcome (outcome/dur/rc/cause) — from it
# the orchestrator and a human instantly see "the container only spawns short failures".
HEALTH_LOG = LOGS_DIR / "session_health.log"

# Stop signal and registry of child process groups — so that on SIGTERM we can cleanly
# kill the lead's claude process cleanly, rather than orphan it until a SIGKILL from podman.
STOP = threading.Event()
_CHILD_PGIDS: set[int] = set()
_CHILD_LOCK = threading.Lock()

# ─── Mode prompts ───────────────────────────────────────────────────────────
# The methodology is moved into Claude Code skills (/app/workspace/.claude/skills,
# mounted from hantis-ai/skills). Here — only entry points.
#   fuzz : fuzz-lead skill — the LEAD; it spawns apprentice sub-agents itself
#          (fuzz-worker) according to the env SUBSYSTEM_PARALLELISM count.
#   fix  : fix-findings skill — one-shot. NOTE: the skill itself has been removed
#          (659a5c2), so the mode is currently non-functional — the session starts with
#          a non-existent slash command. Kept as an entry point.
# Adversarial check of candidates — at the lead (built into fuzz-lead).
# WITHOUT /loop: /loop (dynamic self-pacing) ends the turn in order to schedule
# wakeup, and cuts off a still-running synchronous apprentice sub-agent. Therefore
# the lead does one batch of subsystems per session, and continuity is provided by the session loop
# instance.py (the next session continues from progress.md).
CLAUDE_FUZZ = "/fuzz-lead {project}"
CLAUDE_FIX = "/fix-findings {project}"


def build_prompt(project: str) -> str:
    if CLAUDE_MODE == "fix":
        return CLAUDE_FIX.format(project=project)
    return CLAUDE_FUZZ.format(project=project)


def _parse_token_usage(jsonl_path: Path) -> dict[str, int]:
    """Aggregate API token usage from a session's jsonl file."""
    totals: dict[str, int] = {
        "input_tokens": 0, "output_tokens": 0,
        "cache_read_tokens": 0, "cache_create_tokens": 0,
    }
    try:
        with open(jsonl_path) as f:
            for line in f:
                if "input_tokens" not in line:
                    continue
                import json as _json
                obj = _json.loads(line)
                msg = obj.get("message")
                if not isinstance(msg, dict):
                    continue
                usage = msg.get("usage")
                if not isinstance(usage, dict):
                    continue
                totals["input_tokens"] += usage.get("input_tokens", 0)
                totals["output_tokens"] += usage.get("output_tokens", 0)
                totals["cache_read_tokens"] += usage.get("cache_read_input_tokens", 0)
                totals["cache_create_tokens"] += usage.get("cache_creation_input_tokens", 0)
    except (OSError, ValueError):
        pass
    return totals


def _find_session_jsonl(created_after: float) -> Path | None:
    """Finds the lead's session.jsonl modified after created_after.

    There is one claude process in the container (the lead, HOME=/app/workspace), the apprentices' logs
    it writes to the `subagents/` subdirectory — we skip it so the tailer takes the lead
    log, not the sub-agent one.
    """
    projects_dir = WORKSPACE_DIR / ".claude" / "projects"
    if not projects_dir.exists():
        return None
    candidates = sorted(
        (p for p in projects_dir.rglob("*.jsonl") if p.stat().st_mtime >= created_after),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for c in candidates:
        if "subagents" not in str(c):
            return c
    return candidates[0] if candidates else None


def _detect_role(jsonl_path: Path) -> str:
    """Determines the sub-agent's role from the first user message in its jsonl."""
    try:
        with open(jsonl_path) as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                d = json.loads(raw)
                if d.get("type") != "user":
                    continue
                msg = d.get("message", {})
                text = ""
                if isinstance(msg, dict):
                    content = msg.get("content", "")
                    if isinstance(content, list):
                        for c in content:
                            if isinstance(c, dict) and c.get("type") == "text":
                                text = c["text"]
                                break
                    elif isinstance(content, str):
                        text = content
                low = text.lower()
                # We determine the role by which skill it was told to read. The anchor —
                # the path skills/<role>/SKILL.md: it's unambiguous. A bare substring
                # can't be used — the fuzz-worker prompt mentions in its body both
                # "repro-worker", and "skeptic" (pipeline description), which caused
                # the apprentice was detected as repro and its context leaked into the wrong role.
                for needle, role in (
                    ("skills/repro-worker", "repro"),
                    ("skills/fuzz-worker", "worker"),
                    ("skills/skeptic", "skeptic"),
                    ("skills/mapper", "mapper"),
                ):
                    if needle in low:
                        return role
                # Fallback if the skill path didn't make it into the message:
                # the phrase «<role> skill» or «<role> skill». Same order —
                # we check repro and fuzz before parsing single words.
                for needle, role in (
                    ("repro-worker skill", "repro"), ("repro-worker skill", "repro"),
                    ("fuzz-worker skill", "worker"), ("fuzz-worker skill", "worker"),
                    ("skeptic skill", "skeptic"), ("skeptic skill", "skeptic"),
                    ("mapper skill", "mapper"), ("mapper skill", "mapper"),
                ):
                    if needle in low:
                        return role
                return "worker"
    except (OSError, json.JSONDecodeError):
        pass
    return "worker"


def _emit_jsonl_line(d: dict, prefix: str, log_file: "IO") -> None:
    """Formats a single session.jsonl entry into a readable log line(s)."""
    if d.get("type") != "assistant":
        return
    for block in d.get("message", {}).get("content", []):
        if not isinstance(block, dict):
            continue
        bt = block.get("type")
        if bt == "text" and block.get("text", "").strip():
            log_file.write(f"{prefix}[claude] {block['text']}\n")
        elif bt == "tool_use":
            name = block.get("name", "")
            inp = block.get("input", {})
            if name == "Bash":
                log_file.write(f"{prefix}[bash] {inp.get('command','')[:200]}\n")
            elif name in ("Write", "Edit"):
                log_file.write(f"{prefix}[write] {inp.get('file_path','')}\n")
            elif name == "Agent":
                model = inp.get("model", "")
                model_tag = f" model={model}" if model else ""
                log_file.write(f"{prefix}[agent]{model_tag} {inp.get('description','')[:100]}\n")
    log_file.flush()


def _ctx_total(usage: dict) -> int:
    """How many tokens actually went into context on this turn = the whole sent
    prompt: new + read from cache + freshly cached."""
    return (usage.get("input_tokens", 0)
            + usage.get("cache_read_input_tokens", 0)
            + usage.get("cache_creation_input_tokens", 0))


_CTX_MARK_START = "<!-- ctx-metrics:start -->"
_CTX_MARK_END = "<!-- ctx-metrics:end -->"
_CTX_TS_FILE = LOGS_DIR / ".ctx_metric_ts"


def _ctx_metric_due(now: float) -> bool:
    """True if it's time to update the metric (>= interval elapsed since last time).
    We store the timestamp in a file — throttling survives short sessions."""
    try:
        last = float(_CTX_TS_FILE.read_text().strip())
    except (OSError, ValueError):
        last = 0.0
    return (now - last) >= CONTEXT_METRIC_INTERVAL


def _update_progress_metrics(ctx_tokens: dict) -> None:
    """Updates the «Context load» block in the lead's progress.md (lead +
    researchers). Edits only its own block between the markers, doesn't touch the rest;
    writes atomically (tmp + replace). A race with the lead's write is unlikely with
    hourly interval."""
    if not ctx_tokens:
        return
    win_k = CONTEXT_WINDOW // 1000

    def row(label: str, disp: str) -> str | None:
        t = ctx_tokens.get(label)
        if t is None:
            return None
        pct = int(t * 100 / CONTEXT_WINDOW) if CONTEXT_WINDOW else 0
        return f"| {disp} | {t/1000:.1f}k / {win_k}k | {pct}% |"

    rows = []
    r = row("lead", "lead")
    if r:
        rows.append(r)
    for lbl in sorted(l for l in ctx_tokens if l != "lead"):
        rows.append(row(lbl, f"researcher {lbl.split()[-1]}"))

    block = "\n".join([
        _CTX_MARK_START,
        "## Context load",
        f"_updated: {datetime.now().strftime('%Y-%m-%d %H:%M')} · model "
        f"{CLAUDE_MODEL} · window {win_k}k · period {CONTEXT_METRIC_INTERVAL//60} min_",
        "",
        "| Agent | Context | % window |",
        "|---|---|---|",
        *rows,
        _CTX_MARK_END,
    ])

    progress = WORKSPACE_DIR / "progress.md"
    try:
        cur = progress.read_text(errors="replace") if progress.exists() else ""
    except OSError:
        cur = ""
    i, j = cur.find(_CTX_MARK_START), cur.find(_CTX_MARK_END)
    if i != -1 and j != -1 and j > i:
        new = cur[:i] + block + cur[j + len(_CTX_MARK_END):]
    else:
        new = (cur.rstrip() + "\n\n" if cur.strip() else "") + block + "\n"
    try:
        tmp = progress.with_name("progress.md.tmp")
        tmp.write_text(new)
        tmp.replace(progress)
        _CTX_TS_FILE.write_text(str(time.time()))
    except OSError:
        pass


def _session_tailer(log_file: "IO", stop_event: threading.Event,
                    session_start: float, ctx_out: dict) -> None:
    """Writes a readable session log, tailing AT ONCE the lead session and all sub-agent ones.
    Sub-agent lines come with a role prefix: ``[mapper]``, ``[worker N]``,
    ``[repro N]``, ``[skeptic N]``. In parallel it accumulates each agent's context load and
    once every CONTEXT_METRIC_INTERVAL writes it as a block in progress.md. The final metrics
    are returned via ctx_out."""
    projects_dir = WORKSPACE_DIR / ".claude" / "projects"
    positions: dict[Path, int] = {}     # jsonl → read position
    agent_labels: dict[Path, str] = {}  # sub-agent jsonl → role label
    role_counters: dict[str, int] = {}  # role → counter
    ctx_tokens: dict[str, int] = {}     # agent → last context load

    while not stop_event.is_set():
        try:
            files = sorted(
                (p for p in projects_dir.rglob("*.jsonl") if p.stat().st_mtime >= session_start),
                key=lambda p: p.stat().st_mtime,
            ) if projects_dir.exists() else []
        except OSError:
            files = []

        for p in files:
            if "subagents" in str(p):
                if p not in agent_labels:
                    role = _detect_role(p)
                    role_counters[role] = role_counters.get(role, 0) + 1
                    n = role_counters[role]
                    agent_labels[p] = role if n == 1 else f"{role} {n}"
                label = agent_labels[p]
                prefix = f"[{label}] "
            else:
                label = "lead"
                prefix = ""
            try:
                with open(p) as jf:
                    jf.seek(positions.get(p, 0))
                    for line in jf:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            d = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        _emit_jsonl_line(d, prefix, log_file)
                        # context load from the assistant response usage
                        msg = d.get("message")
                        if (d.get("type") == "assistant" and isinstance(msg, dict)
                                and isinstance(msg.get("usage"), dict)):
                            total = _ctx_total(msg["usage"])
                            if total > 0:
                                ctx_tokens[label] = total
                    positions[p] = jf.tell()
            except OSError:
                pass

        # Once an hour (or CONTEXT_METRIC_INTERVAL) we update the metric in progress.md.
        if ctx_tokens and _ctx_metric_due(time.time()):
            _update_progress_metrics(ctx_tokens)
        time.sleep(1)

    ctx_out.update(ctx_tokens)


def _classify_cause(text: str, rc: int | None = None) -> str:
    """From the stderr/stdout text, determines the likely cause of an instant exit."""
    low = text.lower()
    causes = []
    if any(m in low for m in QUOTA_MARKERS):
        causes.append("QUOTA")
    if any(m in low for m in AUTH_MARKERS):
        causes.append("AUTH")
    if any(m in low for m in MODEL_MARKERS):
        causes.append("MODEL")
    if not causes and rc is not None and rc < 0:
        sig = -rc
        sig_names = {6: "SIGABRT", 9: "SIGKILL", 11: "SIGSEGV", 15: "SIGTERM"}
        causes.append(sig_names.get(sig, f"SIG{sig}"))
    return ",".join(causes) if causes else "UNKNOWN"


def _first_marker_line(text: str) -> str:
    """The first line with any known marker (for the log); otherwise — the first non-empty one."""
    markers = QUOTA_MARKERS + AUTH_MARKERS + MODEL_MARKERS
    for line in text.splitlines():
        low = line.lower()
        if any(m in low for m in markers):
            return line.strip()[:300]
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:300]
    return ""


def _parse_quota_reset_secs(text: str) -> int | None:
    """Parses 'resets 11:30pm (UTC)' from stderr and returns the seconds until that moment."""
    m = re.search(r'resets?\s+(\d{1,2}):(\d{2})\s*(am|pm)\s*\(UTC\)', text, re.IGNORECASE)
    if not m:
        return None
    h, mn, ampm = int(m.group(1)), int(m.group(2)), m.group(3).lower()
    if ampm == "pm" and h != 12:
        h += 12
    elif ampm == "am" and h == 12:
        h = 0
    now = datetime.now(timezone.utc)
    reset = now.replace(hour=h, minute=mn, second=0, microsecond=0)
    if reset <= now:
        reset += timedelta(days=1)
    delta = (reset - now).total_seconds()
    return int(delta) if 60 < delta < 43200 else None


def _append_health(line: str) -> None:
    try:
        with open(HEALTH_LOG, "a") as h:
            h.write(line + "\n")
    except OSError:
        pass


def _tail_file(path: Path, n: int = 4000) -> str:
    try:
        return path.read_text(errors="replace")[-n:]
    except OSError:
        return ""


def _attach_session_to_findings(session_start: float, readable_log: Path) -> int:
    """Places the session transcript into the folders of findings created/modified in this session,
    so the finding is self-contained with its rationale (lead + apprentices). In
    ``<finding>/session/`` the readable log and raw jsonl (lead + sub-agents) are copied.
    Returns the number of findings the session was attached to."""
    try:
        new_findings = [d for d in FINDINGS_DIR.iterdir()
                        if d.is_dir() and d.stat().st_mtime >= session_start - 5]
    except OSError:
        return 0
    if not new_findings:
        return 0

    # Take PRECISELY this session's jsonl: the lead + its sub-agents. Don't scan the whole
    # projects/ by ctime — there are thousands of old sessions from the persistent workspace there.
    raw: list[tuple[str, Path]] = []
    main = _find_session_jsonl(session_start)
    if main is not None:
        raw.append(("lead", main))
        subdir = main.parent / main.stem / "subagents"
        if subdir.is_dir():
            try:
                raw += [(_detect_role(p), p) for p in sorted(subdir.glob("*.jsonl"))]
            except OSError:
                pass

    attached = 0
    for f in new_findings:
        sd = f / "session"
        try:
            sd.mkdir(exist_ok=True)
            if readable_log.exists():
                shutil.copy2(readable_log, sd / "session.log")
            for tag, p in raw:
                shutil.copy2(p, sd / f"{tag}-{p.stem}.jsonl")
            attached += 1
        except OSError:
            pass
    return attached


def _cleanup_orphans(session_start: float) -> None:
    """Kills all processes in the container except itself and init.
    After the claude process finishes, its descendants (compilers, fuzzers,
    sub-agents) may remain with an arbitrary ppid — we kill them all."""
    my_pid = os.getpid()
    try:
        entries = [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()]
    except OSError:
        return
    to_kill = [pid for pid in entries if pid > 1 and pid != my_pid]
    if not to_kill:
        return
    for pid in to_kill:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(2)
    for pid in to_kill:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    print(f"[cleanup] killed {len(to_kill)} orphan processes between sessions", flush=True)


def _get_oauth_expiry(path: Path) -> int:
    """Return expiresAt (ms epoch) from credentials file, or 0 on error."""
    try:
        data = json.loads(path.read_text())
        return int(data.get("claudeAiOauth", {}).get("expiresAt", 0))
    except (OSError, json.JSONDecodeError, ValueError):
        return 0


def _refresh_credentials() -> None:
    """Sync credentials from the read-only host mount into the workspace copy.

    Claude Code auto-refreshes OAuth tokens via the refresh token and writes
    the updated credentials back to CREDS_DST.  Blindly overwriting with the
    host copy (CREDS_SRC) would replace a freshly refreshed token with a stale
    one, so we keep the container's own copy — BUT ONLY WHILE IT IS STILL VALID.

    Once CREDS_DST is expired, its later expiresAt is meaningless: the refresh
    token behind it may have been rotated/revoked (e.g. a live host session
    refreshed the shared creds), and the in-process refresh that kept it alive
    is gone.  Trusting expiresAt ordering alone then pins the container to a
    broken-but-later-dated copy forever, and every session dies with AUTH
    ("OAuth session expired and could not be refreshed").  So when our copy is
    expired we fall back to the host copy, which a live host session keeps
    fresh — the host is the source of truth for recovery."""
    if not CREDS_SRC.exists():
        return
    try:
        CREDS_DST.parent.mkdir(parents=True, exist_ok=True)
        now_ms = int(time.time() * 1000)
        skew_ms = 5 * 60 * 1000  # treat tokens within 5 min of expiry as expired
        src_exp = _get_oauth_expiry(CREDS_SRC)
        dst_exp = _get_oauth_expiry(CREDS_DST)
        # Keep our own copy only if it is still valid AND at least as fresh as
        # the host copy. Otherwise (expired, missing, or older) take the host's.
        if dst_exp > now_ms + skew_ms and dst_exp >= src_exp:
            return
        shutil.copy2(CREDS_SRC, CREDS_DST)
        os.chmod(CREDS_DST, 0o644)
    except OSError:
        pass


def run_session(session_num: int) -> dict:
    _refresh_credentials()
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_path = LOGS_DIR / f"{ts}_session{session_num:03d}.log"
    # Claude's stderr/stdout used to go to DEVNULL — the failure cause was lost.
    # Write them to separate files, so we can see the exact error afterwards.
    stderr_path = LOGS_DIR / f"{ts}_session{session_num:03d}.stderr.log"
    stdout_path = LOGS_DIR / f"{ts}_session{session_num:03d}.stdout.log"

    FINDINGS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)

    prompt = build_prompt(PROJECT)

    print(f"[{ts}] session {session_num} start | project={PROJECT} | model={CLAUDE_MODEL}", flush=True)

    env = {
        **os.environ,
        "HOME": str(WORKSPACE_DIR),
        "CLAUDE_SKIP_AUTO_UPDATE": "1",
        # Don't cut off apprentices' background fuzzing at the CLI's default 600s (see config.env).
        "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS": BG_WAIT_CEILING_MS,
        # SUBSYSTEM_PARALLELISM is already in os.environ — the lead (fuzz-lead) reads it
        # itself and spawns that many apprentice sub-agents.
    }
    # Optional egress proxy — CLAUDE_PROXY from config.env (empty = none).
    # An externally set *_PROXY still wins (setdefault).
    proxy = os.environ.get("CLAUDE_PROXY", "")
    if proxy:
        for _k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
            env.setdefault(_k, proxy)

    agents_def = {}
    for role, env_key in [
        ("mapper", "CLAUDE_MODEL_MAPPER"),
        ("repro-worker", "CLAUDE_MODEL_REPRO"),
        ("skeptic", "CLAUDE_MODEL_SKEPTIC"),
    ]:
        model = os.environ.get(env_key, "")
        if model:
            agents_def[role] = {
                "description": role,
                "model": model,
                "prompt": f"You are a {role} agent.",
            }

    cmd = [
        "claude",
        "--dangerously-skip-permissions",
        "--model", CLAUDE_MODEL,
        *(["--agents", json.dumps(agents_def)] if agents_def else []),
        "-p", prompt,
    ]

    session_start = time.time()
    rc = None
    ended = "unknown"
    pgid = None

    with open(log_path, "w") as log, \
         open(stderr_path, "w") as ferr, \
         open(stdout_path, "w") as fout:
        log.write(f"=== Claude-Fuzz session {session_num} ===\n")
        log.write(f"project : {PROJECT}\n")
        log.write(f"model   : {CLAUDE_MODEL}\n")
        log.write(f"started : {datetime.now().isoformat()}\n")
        log.write("=" * 60 + "\n\n")
        log.flush()

        proc = subprocess.Popen(
            cmd,
            stdout=fout,   # Claude's final response (in headless -p)
            stderr=ferr,   # KEY: startup/quota/auth errors
            cwd=str(WORKSPACE_DIR),
            env=env,
            preexec_fn=os.setsid,
        )
        try:
            pgid = os.getpgid(proc.pid)
            with _CHILD_LOCK:
                _CHILD_PGIDS.add(pgid)
        except OSError:
            pgid = None

        # Background thread: converts session.jsonl → readable log
        stop_tailer = threading.Event()
        ctx_out: dict[str, int] = {}
        tailer = threading.Thread(
            target=_session_tailer,
            args=(log, stop_tailer, session_start, ctx_out),
            daemon=True,
        )
        tailer.start()

        try:
            rc = proc.wait(timeout=SESSION_SECS)
            ended = "natural"
        except subprocess.TimeoutExpired:
            ended = "timeout"
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                rc = proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                rc = proc.wait()  # reap zombie after SIGKILL

        stop_tailer.set()
        tailer.join(timeout=3)

        # the lead's jsonl is fully written after proc.wait — we compute metrics here,
        # so the [token-usage] block below can write them into this same session log.
        jsonl_path = _find_session_jsonl(session_start)
        try:
            jsonl_size = jsonl_path.stat().st_size if jsonl_path else 0
        except OSError:
            jsonl_size = 0
        token_usage = _parse_token_usage(jsonl_path) if jsonl_path else {}

        if ctx_out:
            win = CONTEXT_WINDOW
            log.write("\n[ctx-metrics]\n")
            for label in sorted(ctx_out):
                t = ctx_out[label]
                pct = int(t * 100 / win) if win else 0
                log.write(f"| {label} | {t} | {pct}% |\n")

        if token_usage and any(token_usage.values()):
            log.write("\n[token-usage]\n")
            for k, v in token_usage.items():
                log.write(f"| {k} | {v} |\n")

        log.write(f"\n[session ended: {ended} rc={rc} at {datetime.now().isoformat()}]\n")

    if pgid is not None:
        with _CHILD_LOCK:
            _CHILD_PGIDS.discard(pgid)

    _cleanup_orphans(session_start)

    duration = time.time() - session_start

    # ── Outcome classification: everything used to be «natural» without parsing code/time ──
    err_txt = _tail_file(stderr_path)
    out_txt = _tail_file(stdout_path)
    combined = err_txt + "\n" + out_txt

    if ended == "timeout":
        outcome, cause = "TIMEOUT", "-"        # ran the full limit — normal
    elif duration < MIN_HEALTHY_SECS:
        outcome, cause = "SHORT_FAIL", _classify_cause(combined, rc)
    elif rc not in (0, None):
        outcome, cause = "ERROR", _classify_cause(combined, rc)
    else:
        outcome, cause = "OK", "-"

    marker_line = _first_marker_line(combined) if outcome in ("SHORT_FAIL", "ERROR") else ""

    # Machine-readable outcome line — it later shows everything without reading session.jsonl
    tok = token_usage
    tok_str = (f"  in={tok['input_tokens']}  out={tok['output_tokens']}"
               f"  cache_read={tok['cache_read_tokens']}"
               f"  cache_create={tok['cache_create_tokens']}"
               if tok else "")
    _append_health(
        f"{datetime.now().isoformat()}  session={session_num:04d}  "
        f"outcome={outcome}  dur={duration:.1f}s  rc={rc}  cause={cause}  "
        f"jsonl={jsonl_size}B{tok_str}  stderr={marker_line!r}"
    )

    print(
        f"[{datetime.now().strftime('%H:%M:%S')}] session {session_num} ended "
        f"{outcome} ({ended}) dur={duration:.1f}s rc={rc} cause={cause}",
        flush=True,
    )
    bad = outcome in ("SHORT_FAIL", "ERROR")
    if bad:
        # IMPORTANT: claude in headless -p prints the error to STDOUT, not stderr —
        # so we keep and show both files.
        print(f"    ↳ likely cause: {cause} | {marker_line}", flush=True)
        print(f"    ↳ full output: {stdout_path} | {stderr_path}", flush=True)
    else:
        # On healthy sessions we don't accumulate empty aux files; failed ones — always keep.
        for p in (stderr_path, stdout_path):
            try:
                if p.stat().st_size == 0:
                    p.unlink()
            except OSError:
                pass

    # Export: attach the transcript to this session's findings (lead + apprentices),
    # so each finding is self-contained with its rationale.
    attached = _attach_session_to_findings(session_start, log_path)
    if attached:
        print(f"    ↳ session attached to {attached} finding(s)", flush=True)

    return {
        "outcome": outcome, "cause": cause, "duration": duration, "rc": rc,
        "jsonl_size": jsonl_size, "stderr_path": str(stderr_path),
        "marker_line": marker_line,
    }


def _sigterm_handler(signum, frame):
    print("[*] SIGTERM received, shutting down.", flush=True)
    STOP.set()
    # Kill the running claude process (by process-group) so it doesn't get orphaned
    # before SIGKILL from podman.
    with _CHILD_LOCK:
        pgids = list(_CHILD_PGIDS)
    for pg in pgids:
        try:
            os.killpg(pg, signal.SIGTERM)
        except OSError:
            pass


_RESEARCH_START_FILE = LOGS_DIR / ".research_started"
_REAUDIT_TRACKING = WORKSPACE_DIR / ".reaudit_tracking.json"
_AUDIT_COMPLETE_OVERRIDES = 0


def _check_underfuzzed_subsystems() -> list[tuple[str, int]]:
    """Parse security-policy.md for subsystems with conf_fuzzing <= 5."""
    policy = WORKSPACE_DIR / "security-policy.md"
    if not policy.exists():
        return []
    result = []
    current_sub = None
    try:
        for line in policy.read_text(errors="replace").splitlines():
            m = re.match(r'^####\s+(.+)', line)
            if m:
                current_sub = m.group(1).strip()
                continue
            if current_sub and re.search(r'conf_fuzzing', line, re.IGNORECASE):
                m2 = re.search(r'(\d+)', line)
                if m2:
                    score = int(m2.group(1))
                    if score <= 5:
                        result.append((current_sub, score))
                    current_sub = None
    except OSError:
        pass
    return result


def _override_audit_complete(underfuzzed: list[tuple[str, int]]) -> None:
    """Reset AUDIT COMPLETE/HARDENING EXHAUSTED in progress.md and populate
    targets.md with underfuzzed subsystems so the next session picks them up."""
    global _AUDIT_COMPLETE_OVERRIDES
    _AUDIT_COMPLETE_OVERRIDES += 1
    progress = WORKSPACE_DIR / "progress.md"
    targets = WORKSPACE_DIR / "targets.md"
    if progress.exists():
        try:
            text = progress.read_text(errors="replace")
            text = re.sub(r'(?i).*HARDENING EXHAUSTED.*\n?', '', text)
            text = re.sub(r'(?i).*AUDIT COMPLETE.*\n?', '', text)
            text += (f"\n---\n\n## Operator override #{_AUDIT_COMPLETE_OVERRIDES} "
                     f"(instance.py, {datetime.now().isoformat()})\n\n"
                     f"AUDIT COMPLETE rejected: {len(underfuzzed)} subsystems with "
                     f"conf_fuzzing <= 5. Deep dive required.\n\n")
            progress.write_text(text)
        except OSError:
            pass
    try:
        lines = ["# Target queue (targets)\n",
                 "\n## Deep dive — underfuzzed subsystems (auto-generated)\n\n"]
        for name, score in sorted(underfuzzed, key=lambda x: x[1]):
            lines.append(f"- {name} (conf_fuzzing={score})\n")
        targets.write_text("".join(lines))
    except OSError:
        pass
    print(f"[*] AUDIT COMPLETE override #{_AUDIT_COMPLETE_OVERRIDES}: "
          f"{len(underfuzzed)} underfuzzed subsystems → targets.md", flush=True)


def _research_start() -> float:
    """The campaign start epoch — persisted so RESEARCH_HOURS is resilient to
    container restarts (otherwise the budget would reset on every restart)."""
    try:
        return float(_RESEARCH_START_FILE.read_text().strip())
    except (OSError, ValueError):
        now = float(int(time.time()))  # exactly what we persist (second precision)
        try:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            _RESEARCH_START_FILE.write_text(f"{now:.0f}\n")
        except OSError:
            pass
        return now


def _snapshot_subsystem_mtimes() -> dict[str, float]:
    subs_dir = WORKSPACE_DIR / "subsystems"
    if not subs_dir.exists():
        return {}
    result = {}
    for f in subs_dir.glob("*.md"):
        try:
            result[f.stem] = f.stat().st_mtime
        except OSError:
            pass
    return result


def _track_reaudit(changed: list[str], duration: float) -> None:
    """Tracking of real reaudit time per-subsystem."""
    if not changed or REAUDIT_SECS <= 0:
        return
    try:
        data = json.loads(_REAUDIT_TRACKING.read_text())
    except (OSError, json.JSONDecodeError):
        data = {}
    spent = data.get("spent", {})
    exhausted = set(data.get("exhausted", []))
    per_sub = duration / len(changed)
    for sub in changed:
        spent[sub] = spent.get(sub, 0) + per_sub
        if spent[sub] >= REAUDIT_SECS and sub not in exhausted:
            exhausted.add(sub)
            print(f"[*] Reaudit {sub}: budget {REAUDIT_HOURS} h exhausted "
                  f"({spent[sub]/3600:.2f} h)", flush=True)
    data["spent"] = spent
    data["exhausted"] = sorted(exhausted)
    try:
        _REAUDIT_TRACKING.write_text(json.dumps(data, indent=2) + "\n")
    except OSError:
        pass


def _fuzz_loop() -> None:
    """Infinite loop of the lead: session → classification → backoff → pause.
    Parallelism across subsystems is done by the lead (fuzz-lead) itself with sub-agents inside
    session, so here it's one process, not N."""
    session = 1
    consecutive_fail = 0
    start = _research_start() if RESEARCH_SECS > 0 else 0.0
    while not STOP.is_set():
        if RESEARCH_SECS > 0 and time.time() - start >= RESEARCH_SECS:
            print(f"[*] Total research time {RESEARCH_HOURS} h exhausted — "
                  f"stopping campaign {PROJECT}.", flush=True)
            try:
                (LOGS_DIR / ".research_done").write_text(f"{RESEARCH_HOURS}\n")
            except OSError:
                pass
            break
        before_mtimes = _snapshot_subsystem_mtimes()
        info = run_session(session)
        session += 1

        if info["outcome"] in ("TIMEOUT", "OK"):
            after_mtimes = _snapshot_subsystem_mtimes()
            changed = [name for name in after_mtimes
                       if after_mtimes[name] > before_mtimes.get(name, 0)]
            if changed:
                _track_reaudit(changed, info["duration"])

        if info["outcome"] in ("SHORT_FAIL", "ERROR"):
            consecutive_fail += 1
            if "AUTH" in info["cause"] and CREDS_SRC.exists():
                try:
                    shutil.copy2(CREDS_SRC, CREDS_DST)
                    os.chmod(CREDS_DST, 0o644)
                    print("[*] AUTH fail → credentials refreshed from bind-mount", flush=True)
                except OSError as e:
                    print(f"[!] AUTH fail → credential refresh failed: {e}", flush=True)
            if "audit complete" in info["marker_line"].lower():
                underfuzzed = _check_underfuzzed_subsystems()
                if underfuzzed:
                    _override_audit_complete(underfuzzed)
                    consecutive_fail = 0
        else:
            consecutive_fail = 0

        # Backoff after a series of short failures: don't hammer the shared quota every 60s
        # and not spawn thousands of identical empties (as in the previous run — 13k+).
        pause = RESTART_PAUSE
        if "QUOTA" in info["cause"]:
            reset_secs = _parse_quota_reset_secs(info["marker_line"])
            if reset_secs:
                pause = reset_secs + 60
                print(f"[!] QUOTA: sleeping {pause}s until quota reset "
                      f"({info['marker_line']})", flush=True)
                consecutive_fail = 0
            elif consecutive_fail >= BACKOFF_AFTER:
                pause = min(BACKOFF_MAX_SECS,
                            RESTART_PAUSE * 2 ** (consecutive_fail - BACKOFF_AFTER + 1))
                print(f"[!] {consecutive_fail} short failures in a row "
                      f"(cause={info['cause']}) → backoff pause {pause}s | "
                      f"stderr: {info['stderr_path']}", flush=True)
        elif consecutive_fail >= BACKOFF_AFTER:
            pause = min(BACKOFF_MAX_SECS,
                        RESTART_PAUSE * 2 ** (consecutive_fail - BACKOFF_AFTER + 1))
            print(f"[!] {consecutive_fail} short failures in a row "
                  f"(cause={info['cause']}) → backoff pause {pause}s | "
                  f"stderr: {info['stderr_path']}", flush=True)
        # A loud marker every 10 failures — so the operator/dashboard notices it immediately
        if consecutive_fail and consecutive_fail % 10 == 0:
            print(f"[!!!] container {PROJECT}: {consecutive_fail} failed sessions "
                  f"in a row, cause={info['cause']}. Seems it can't work "
                  f"(quota/creds/model) — intervention needed.", flush=True)

        if STOP.is_set():
            break
        print(f"[*] pause {pause}s before next session...", flush=True)
        STOP.wait(pause)   # interruptible pause — on SIGTERM we exit immediately


def main() -> None:
    signal.signal(signal.SIGTERM, _sigterm_handler)
    if CLAUDE_MODE == "fix":
        print(f"[*] One-shot mode ({CLAUDE_MODE}) | project={PROJECT}", flush=True)
        run_session(1)
        return

    print(f"[*] Claude-Fuzz instance starting | project={PROJECT} | "
          f"lead runs up to {PARALLELISM} apprentice subsystems in parallel", flush=True)
    _fuzz_loop()


if __name__ == "__main__":
    main()
