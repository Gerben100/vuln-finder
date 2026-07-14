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
RESTART_PAUSE = 60  # pause between sessions
# CLAUDE_MODE: fuzz (default) | verify | fix
CLAUDE_MODE = os.environ.get("CLAUDE_MODE", "fuzz")
# Model for sessions in the container (overridden by env CLAUDE_MODEL)
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6")

FINDINGS_DIR = Path("/app/findings")
LOGS_DIR = Path("/app/logs")
WORKSPACE_DIR = Path("/app/workspace")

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


def run_session(session_num: int) -> None:
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_path = LOGS_DIR / f"{ts}_session{session_num:03d}.log"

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

    with open(log_path, "w") as log:
        log.write(f"=== Claude-Fuzz session {session_num} ===\n")
        log.write(f"project : {PROJECT}\n")
        log.write(f"started : {datetime.now().isoformat()}\n")
        log.write("=" * 60 + "\n\n")
        log.flush()

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,  # Claude writes to session.jsonl, not stdout
            stderr=subprocess.DEVNULL,
            cwd=str(WORKSPACE_DIR),
            env=env,
            preexec_fn=os.setsid,
        )

        # Background thread: converts session.jsonl → readable log
        session_start = time.time()
        stop_tailer = threading.Event()
        tailer = threading.Thread(target=_session_tailer, args=(log, stop_tailer, session_start), daemon=True)
        tailer.start()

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

        stop_tailer.set()
        tailer.join(timeout=3)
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
    if CLAUDE_MODE in ("verify", "fix"):
        print(f"[*] One-shot mode ({CLAUDE_MODE}) | project={PROJECT}", flush=True)
        run_session(1)
        return
    print(f"[*] Claude-Fuzz instance starting | project={PROJECT}", flush=True)
    session = 1
    while True:
        run_session(session)
        session += 1
        print(f"[*] Pause {RESTART_PAUSE}s before next session...", flush=True)
        time.sleep(RESTART_PAUSE)


if __name__ == "__main__":
    main()
