#!/usr/bin/env python3
"""
Instance — runs inside the container.
Runs Claude Code sessions of 8 hours each, then kills and restarts them.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

PROJECT = os.environ.get("PROJECT_NAME", "unknown")
SESSION_HOURS = 8
SESSION_SECS = SESSION_HOURS * 3600
RESTART_PAUSE = 60  # base pause between sessions
# CLAUDE_MODE: fuzz (default) | verify | fix
CLAUDE_MODE = os.environ.get("CLAUDE_MODE", "fuzz")
# Model for sessions in the container (overridden by env CLAUDE_MODEL)
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6")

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
# Machine-readable log of each session's outcome (outcome/dur/rc/cause) — from it
# the orchestrator and a human instantly see "the container only spawns short failures".
HEALTH_LOG = LOGS_DIR / "session_health.log"

# ─── Mode prompts ───────────────────────────────────────────────────────────
# The methodology is moved into Claude Code skills (/app/workspace/.claude/skills,
# mounted from hantis-ai/skills). Here — only entry points.
#   fuzz   : /loop + fuzz-audit skill    (endless search within the session)
#   verify : verify-findings skill       (one-shot)
#   fix    : fix-findings skill          (one-shot)
CLAUDE_FUZZ = "/loop /fuzz-audit {project}"
CLAUDE_VERIFY = "/verify-findings {project}"
CLAUDE_FIX = "/fix-findings {project}"


def build_prompt(project: str) -> str:
    if CLAUDE_MODE == "verify":
        return CLAUDE_VERIFY.format(project=project)
    if CLAUDE_MODE == "fix":
        return CLAUDE_FIX.format(project=project)
    return CLAUDE_FUZZ.format(project=project)


def _find_session_jsonl(created_after: float) -> Path | None:
    """Finds the session.jsonl created after created_after (unix timestamp)."""
    projects_dir = WORKSPACE_DIR / ".claude" / "projects"
    if not projects_dir.exists():
        return None
    candidates = sorted(
        (p for p in projects_dir.rglob("*.jsonl") if p.stat().st_ctime >= created_after),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for c in candidates:
        if "subagents" not in str(c):
            return c
    return candidates[0] if candidates else None


def _session_tailer(log_file: "IO", stop_event: threading.Event, session_start: float) -> None:
    """Reads session.jsonl and writes a readable log while the session is active."""
    jsonl_path: Path | None = None
    pos = 0

    while not stop_event.is_set():
        # We wait for the jsonl file created in the current session to appear
        if jsonl_path is None:
            jsonl_path = _find_session_jsonl(session_start)
            if jsonl_path is None:
                time.sleep(2)
                continue

        try:
            with open(jsonl_path) as jf:
                jf.seek(pos)
                for line in jf:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    t = d.get("type", "")
                    # Text from Claude
                    if t == "assistant":
                        msg = d.get("message", {})
                        for block in msg.get("content", []):
                            if isinstance(block, dict):
                                if block.get("type") == "text" and block["text"].strip():
                                    log_file.write(f"[claude] {block['text']}\n")
                                    log_file.flush()
                                elif block.get("type") == "tool_use":
                                    name = block.get("name", "")
                                    inp = block.get("input", {})
                                    if name == "Bash":
                                        cmd = inp.get("command", "")[:200]
                                        log_file.write(f"[bash] {cmd}\n")
                                    elif name in ("Write", "Edit"):
                                        log_file.write(f"[write] {inp.get('file_path','')}\n")
                                    elif name == "Agent":
                                        log_file.write(f"[agent] {inp.get('description','')[:100]}\n")
                                    log_file.flush()
                pos = jf.tell()
        except OSError:
            pass

        time.sleep(1)


def _classify_cause(text: str) -> str:
    """From the stderr/stdout text, determines the likely cause of an instant exit."""
    low = text.lower()
    causes = []
    if any(m in low for m in QUOTA_MARKERS):
        causes.append("QUOTA")
    if any(m in low for m in AUTH_MARKERS):
        causes.append("AUTH")
    if any(m in low for m in MODEL_MARKERS):
        causes.append("MODEL")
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


def run_session(session_num: int) -> dict:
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
    }

    cmd = [
        "claude",
        "--dangerously-skip-permissions",
        "--model", CLAUDE_MODEL,
        "-p", prompt,
    ]

    session_start = time.time()
    rc = None
    ended = "unknown"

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

        # Background thread: converts session.jsonl → readable log
        stop_tailer = threading.Event()
        tailer = threading.Thread(target=_session_tailer, args=(log, stop_tailer, session_start), daemon=True)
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
        log.write(f"\n[session ended: {ended} rc={rc} at {datetime.now().isoformat()}]\n")

    duration = time.time() - session_start

    # ── Outcome classification: everything used to be «natural» without parsing code/time ──
    err_txt = _tail_file(stderr_path)
    out_txt = _tail_file(stdout_path)
    combined = err_txt + "\n" + out_txt

    jsonl_path = _find_session_jsonl(session_start)
    try:
        jsonl_size = jsonl_path.stat().st_size if jsonl_path else 0
    except OSError:
        jsonl_size = 0

    if ended == "timeout":
        outcome, cause = "TIMEOUT", "-"        # ran the full limit — normal
    elif duration < MIN_HEALTHY_SECS:
        outcome, cause = "SHORT_FAIL", _classify_cause(combined)  # exited within seconds
    elif rc not in (0, None):
        outcome, cause = "ERROR", _classify_cause(combined)
    else:
        outcome, cause = "OK", "-"

    marker_line = _first_marker_line(combined) if outcome in ("SHORT_FAIL", "ERROR") else ""

    # Machine-readable outcome line — it later shows everything without reading session.jsonl
    _append_health(
        f"{datetime.now().isoformat()}  session={session_num:04d}  "
        f"outcome={outcome}  dur={duration:.1f}s  rc={rc}  cause={cause}  "
        f"jsonl={jsonl_size}B  stderr={marker_line!r}"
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

    return {
        "outcome": outcome, "cause": cause, "duration": duration, "rc": rc,
        "jsonl_size": jsonl_size, "stderr_path": str(stderr_path),
        "marker_line": marker_line,
    }


def _sigterm_handler(signum, frame):
    print("[*] SIGTERM received, shutting down.", flush=True)
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, _sigterm_handler)
    if CLAUDE_MODE in ("verify", "fix"):
        print(f"[*] One-shot mode ({CLAUDE_MODE}) | project={PROJECT}", flush=True)
        run_session(1)
        return
    print(f"[*] Claude-Fuzz instance starting | project={PROJECT}", flush=True)
    session = 1
    consecutive_fail = 0
    while True:
        info = run_session(session)
        session += 1

        if info["outcome"] in ("SHORT_FAIL", "ERROR"):
            consecutive_fail += 1
        else:
            consecutive_fail = 0

        # Backoff after a series of short failures: don't hammer the shared quota every 60s
        # and not spawn thousands of identical empties (as in the previous run — 13k+).
        pause = RESTART_PAUSE
        if consecutive_fail >= BACKOFF_AFTER:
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

        print(f"[*] Pause {pause}s before next session...", flush=True)
        time.sleep(pause)


if __name__ == "__main__":
    main()
