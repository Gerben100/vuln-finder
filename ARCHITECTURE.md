v0.0.5
```
╔══════════════════════════════════════════════════════════════════════════════╗
║                              vuln - finder                                   ║
║                                                                              ║
║            Claude Code searches for vulnerabilities in upstream projects 24/7║
║      1 project → 1 container · one lead AI spawns apprentices                ║
╚══════════════════════════════════════════════════════════════════════════════╝

         legend:  ▣ file/data   ▶ process   ⟳ loop   → flow/transition

┌────────────────────── INPUT DATA · set by a human ───────────────────────────┐
│ ▣ list ........... what to audit + parallelism   active:qemu:4  (name[:N])   │
│ ▣ deps/<project> . project build packages                (one file per projec│
│ ▣ skills/ ........ methodology: fuzz-lead / fuzz-worker / fix-findings  (ro) │
│ ▣ ~/.claude/ ..... Claude subscription (.credentials.json)          — mount r│
└──────────────────────────────────────────────────────────────────────────────┘
                                       │                                        
                                       ▼                                        
    parses active lines · mounts deps/skills/subscription into containers (ro)     
                                       │                                        
                                       ▼                                        
┌───────── HOST · orchestrator.py  (rootless Podman + systemd --user) ─────────┐
│ foreground script: builds the image and syncs the containers                 │
├──────────────────────────────────────────────────────────────────────────────┤
│ START (once):                                                                │
│   • loginctl enable-linger       processes live without an active session    │
│   • build_image() → podman build → ▣ localhost/claude-fuzz:latest            │
│       ALT Sisyphus + clang/afl++/honggfuzz/gdb/valgrind + ASAN + Claude CLI  │
├──────────────────────────────────────────────────────────────────────────────┤
│ MAIN LOOP  ⟳ every 600 s (SYNC_INTERVAL):                                    │
│   1. parse_active_projects(list)  →  (name, N)                               │
│   2. ensure_container(name, N) — for each project:                           │
│        • creates host folders findings/ log/ workspace/  (chmod 777)         │
│        • running → skip  ·  exited/created → podman start                    │
│        • no container → podman run -d  +  Quadlet .container                 │
│          env: PROJECT_NAME · SUBSYSTEM_PARALLELISM=N · CONTEXT_WINDOW · …    │
│   3. report_findings() + report_session_health()   → to the log              │
│   4. generate_report.py  →   ▣ report.html                                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ Quadlet ~/.config/containers/systemd/cfuzz-<p>.container:                    │
│   Restart=no · Memory=4g · CPUQuota=200% · PidsLimit=256 · Tmpfs /tmp        │
│   ⚠ no [Install]/WantedBy section → on boot it does NOT start by itself      │
└──────────────────────────────────────────────────────────────────────────────┘
                                       │                                        
                                       ▼                                        
     1 container per active project  (podman run -d, --network host)
                                       │                                        
                                       ▼                                        
                    in detail — the layout of one container
                                       │                                        
                                       ▼                                        
╔═══════════════════════ CONTAINER · example cfuzz-qemu ═══════════════════════╗
║ LIMITS: no-new-privileges · pids 256 · mem 4G · cpus 2 · network=host        ║
║         tmpfs /tmp (noexec,nosuid,512m)   — /tmp is lost on restart          ║
╟──────────────────────────────────────────────────────────────────────────────╢
║ ① ▶ entrypoint.sh  (root)                                                    ║
║      • installs deps.list:  apt-get -d  →  rpm --noscripts  (union-FS workaro║
║      • creds/settings/skills → workspace/.claude   ·  rm before cp (prune)   ║
║      • setpriv --reuid=1000 → drops root                                     ║
║           ▼   (--dangerously-skip-permissions forbidden as root)             ║
║ ② ▶ instance.py (uid 1000):  ONE claude process — the LEAD (fuzz-lead)       ║
║      sessions ⟳ run_session → pause 60s → run_session (backoff on failures)  ║
║      fix — one-shot mode (additional incomplete findings)                    ║
║           ▼                                                                  ║
║ ③   session = claude -p "/fuzz-lead <project>"  (WITHOUT /loop)              ║
║      timeout 8 h: SIGTERM → 30 s → SIGKILL; usually finishes in ~10–15 min   ║
║      (one subsystem batch), since synchronous apprentices can't be broken by ║
║           ▼                                                                  ║
║ ④ ▶ LEAD (fuzz-lead):  memory = security-policy.md + progress.md             ║
║      • selects N subsystems (interrupted ones first)                         ║
║      • spawns APPRENTICES with the Agent tool — 1 subsystem each, synchronous║
║      • judges candidates: adversarial check + dedup → findings/<ID>/         ║
╟──────────────────────────────────────────────────────────────────────────────╢
║ APPRENTICE (fuzz-worker) per subsystem:                                      ║
║   code audit on HEAD (main search) → sanitizer confirmation →                ║
║   fuzzing check → repro through the real interface → candidate in            ║
║   candidates/<s>/ ;  progress checkpoint → subsystems/<s>.md (early and often║
╟──────────────────────────────────────────────────────────────────────────────╢
║ observability:                                                               ║
║   • _session_tailer → log/<ts>_session.log   (lead + [worker N] lines)       ║
║   • once an hour: agents' context load → block in progress.md                ║
╚══════════════════════════════════════════════════════════════════════════════╝
                                       │                                        
                                       ▼                                        
             each finding — a folder (5 files + attached session)
                                       │                                        
                                       ▼                                        
┌───── FINDING · findings/<proj>/<SHORT_ID>/   (ID like SSL001 — NOT a CVE) ───┐
│ ▣ fuzztarget.c ..... fuzzing target for the whole subsystem (.c/.cpp)        │
│ ▣ repro.sh ......... self-sufficient reproduction script                     │
│ ▣ asan.log ......... sanitizer output (or «NOT_REPRODUCED: reason»)          │
│ ▣ code_location.txt  file:line + HEAD commit                                 │
│ ▣ description.md ... Severity · threat model · component · recommendation    │
│ ▣ session/ ......... session transcript: session.log + lead/worker-*.jsonl   │
└──────────────────────────────────────────────────────────────────────────────┘
                                       │                                        
                                       ▼                                        
                orchestrator scans all findings/ every 600s
                                       │                                        
                                       ▼                                        
┌────────────────── REPORT · generate_report.py → report.html ─────────────────┐
│ • traversal of findings/ (empty folders — skip, resilient to PermissionError)│
│ • detect_severity: «Severity: X», «**Severity**», «| table |», «## Severity» │
│ • reproduced flag from asan.log (accounts for NOT_REPRODUCED)                │
│ • report.html — dark UI, severity statistics                                 │
└──────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────── LIFECYCLE ────────────────────────────────────┐
│ t=0  build → containers → [session = subsystem batch] → 60s → next → …       │
│ continuity between sessions: progress.md · security-policy.md ·              │
│                               subsystems/<s>.md · /memory                    │
│                                                                              │
│ after a reboot the containers and orchestrator do NOT start by themselves →  │
│            start the orchestrator manually, its loop will bring up exited    │
│ data (findings/ workspace/ log/) in host folders — survive a reboot          │
└──────────────────────────────────────────────────────────────────────────────┘
```
