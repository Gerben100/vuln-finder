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

# ─── CLAUDE-FUZZ prompt ────────────────────────────────────────────────────────
CLAUDE_FUZZ = """\
/loop Look for vulnerabilities in project {project} in the upstream unstable version. \
Audit the code based on the upstream security policy. Get confirmations from sanitizers on real \
upstream code (without pseudo-tests). Assess criticality. Verify your results with fuzzing \
Do not touch or modify old folders in /app/findings. \
For each new bug found, create a new folder /app/findings/<short_id>/ \
(short_id — a short internal identifier like COMP001, for example QUIC001, SSL001, ASN001; \
Do NOT use the CVE-XXXX-XXXXX format — CVE numbers are assigned by MITRE, not you) and place in it: \
1) fuzztarget.c (or .cpp) — the fuzzing target; \
2) repro.sh — a minimal reproduction script; \
3) asan.log — the ASAN/UBSAN/sanitizer output when running repro. \
asan.log MUST be readable: build the fuzzing target with the flags -g -fno-omit-frame-pointer \
(and -O1 or -O0), do NOT strip the binary, so that the stack trace has function names and file:line, \
not raw addresses like binary+0xADDR. Symbolization is already enabled via ASAN_OPTIONS/llvm-symbolizer; \
if the trace still has raw addresses — run it through llvm-symbolizer or addr2line -e <binary> -f -C \
and save the already-symbolized version to asan.log. Keep the essentials in asan.log (error, type, \
the symbolized stack, source lines), the bulky shadow bytes dump may be omitted; \
4) code_location.txt — file:line in the project sources; \
5) description.md — severity (CRITICAL/HIGH/MEDIUM/LOW), component, recommendation. \
IMPORTANT: all text in description.md, code_location.txt, comments in repro.sh and progress.md \
write in RUSSIAN. Technical terms, names of functions, files, fields and severity labels \
(CRITICAL/HIGH/MEDIUM/LOW) leave as-is. \
At the start of each session read /app/workspace/progress.md (if it exists). \
Every 2 hours and at the end of the session, update /app/workspace/progress.md + /memory.\
"""


CLAUDE_VERIFY = """\
ATTENTION: this is a verification task, NOT a search for new vulnerabilities. \
Do NOT look for new bugs. Do NOT clone repositories if it is not needed for compilation. \
Do NOT run /loop. Run the task once and finish.\n\
Your only task: go through each folder in /app/findings/ and for each:\n\
1) Read description.md, code_location.txt, repro.sh, fuzztarget.c.\n\
2) Reproduce the bug: run repro.sh. If it does not work — compile fuzztarget.c \
with -fsanitize=address,undefined and run libFuzzer (30-60 seconds is enough).\n\
3) Overwrite asan.log entirely with real ASAN/UBSAN output. \
If it reproduced — paste the crash log. If not — write "NOT_REPRODUCED: <reason>".\n\
4) Find the upstream security policy of project {project} on the internet. \
Fix the "Severity:" field in description.md according to this policy (CRITICAL/HIGH/MEDIUM/LOW) \
and add one sentence of justification IN RUSSIAN.\n\
After you have processed all folders in /app/findings/ — finish your work.\
"""


CLAUDE_FIX = """\
ATTENTION: the task is COMPLETING incomplete findings. Do NOT look for new bugs. Do NOT run /loop. \
Run once and finish.\n\
Go through each folder in /app/findings/. For each folder check for the presence of 5 files: \
fuzztarget.c, repro.sh, asan.log, code_location.txt, description.md.\n\
For folders that are MISSING files:\n\
1) Study the existing files to understand what the bug is.\n\
2) Create the missing files with real content:\n\
   - code_location.txt: file:line in the {project} sources\n\
   - description.md: bug description, Severity: CRITICAL/HIGH/MEDIUM/LOW, component, recommendation\n\
   - repro.sh: reproduction script based on fuzztarget.c\n\
   IMPORTANT: write all description text (description.md, comments) in the RUSSIAN language; \
   leave function/file/field names and severity labels as-is.\n\
3) If asan.log is missing or empty — compile fuzztarget.c, run it, update asan.log.\n\
Folders where all 5 files already exist — do not touch.\
"""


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
