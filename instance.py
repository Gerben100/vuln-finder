#!/usr/bin/env python3
"""
Instance — runs inside the container.
Runs Claude Code sessions of 8 hours each, then kills and restarts them.
"""
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

PROJECT = os.environ.get("PROJECT_NAME", "unknown")
SESSION_HOURS = 8
SESSION_SECS = SESSION_HOURS * 3600
RESTART_PAUSE = 60  # pause between sessions

FINDINGS_DIR = Path("/app/findings")
LOGS_DIR = Path("/app/logs")
WORKSPACE_DIR = Path("/app/workspace")

# ─── CLAUDE-FUZZ prompt ────────────────────────────────────────────────────────
CLAUDE_FUZZ = """\
/loop Look for vulnerabilities in project {project} in the upstream unstable version. \
Audit the code based on the upstream security policy. Get confirmations from sanitizers. \
Assess criticality. Verify your results with fuzzing \
Do not touch or modify old folders in /app/findings. \
For each new bug found, create a new folder /app/findings/<short_id>/ \
(short_id — a short internal identifier like COMP001, for example QUIC001, SSL001, ASN001; \
Do NOT use the CVE-XXXX-XXXXX format — CVE numbers are assigned by MITRE, not you) and place in it: \
1) fuzztarget.c (or .cpp) — the fuzzing target; \
2) repro.sh — a minimal reproduction script; \
3) asan.log — the ASAN/UBSAN/sanitizer output when running repro; \
4) code_location.txt — file:line in the project sources; \
5) description.md — severity (CRITICAL/HIGH/MEDIUM/LOW), component, recommendation. \
At the start of each session read /app/workspace/progress.md (if it exists). \
Every 2 hours and at the end of the session, update /app/workspace/progress.md + /memory.\
"""


def run_session(session_num: int) -> None:
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_path = LOGS_DIR / f"{ts}_session{session_num:03d}.log"

    FINDINGS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)

    prompt = CLAUDE_FUZZ.format(project=PROJECT)

    print(f"[{ts}] session {session_num} start | project={PROJECT}", flush=True)

    env = {
        **os.environ,
        "HOME": str(WORKSPACE_DIR),
        "CLAUDE_SKIP_AUTO_UPDATE": "1",
    }

    cmd = [
        "claude",
        "--dangerously-skip-permissions",
        "-p", prompt,
    ]

    with open(log_path, "w") as log:
        log.write(f"=== Claude-Fuzz session {session_num} ===\n")
        log.write(f"project : {PROJECT}\n")
        log.write(f"started : {datetime.now().isoformat()}\n")
        log.write("=" * 60 + "\n\n")
        log.flush()

        proc = subprocess.Popen(
            cmd,
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=str(WORKSPACE_DIR),
            env=env,
            preexec_fn=os.setsid,
        )

        ended = "unknown"
        try:
            proc.wait(timeout=SESSION_SECS)
            ended = "natural"
        except subprocess.TimeoutExpired:
            ended = "timeout"
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait()  # reap zombie after SIGKILL

        log.write(f"\n[session ended: {ended} at {datetime.now().isoformat()}]\n")

    print(
        f"[{datetime.now().strftime('%H:%M:%S')}] session {session_num} ended ({ended})",
        flush=True,
    )


def _sigterm_handler(signum, frame):
    print("[*] SIGTERM received, shutting down.", flush=True)
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, _sigterm_handler)
    print(f"[*] Claude-Fuzz instance starting | project={PROJECT}", flush=True)
    session = 1
    while True:
        run_session(session)
        session += 1
        print(f"[*] Pause {RESTART_PAUSE}s before next session...", flush=True)
        time.sleep(RESTART_PAUSE)


if __name__ == "__main__":
    main()
