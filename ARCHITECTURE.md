v0.0.3
```
╔══════════════════════════════════════════════════════════════════════════════╗
║                              vuln - finder                                   ║
║                                                                              ║
║             Claude Code searches for vulnerabilities in upstream projects 24/║
║           1 project → 1 container · findings and logs → to the host disk     ║
╚══════════════════════════════════════════════════════════════════════════════╝

         legend:  ▣ file/data   ▶ process   ⟳ loop   → flow/transition

┌─────────────────────  INPUT DATA · set by a human  ──────────────────────────┐
│ ▣ list ............ which projects to audit        (active:samba)            │
│ ▣ deps/<project> .. project build packages          (one file per project)   │
│ ▣ ~/.claude/ ...... Claude subscription (.credentials.json) — mounted ro     │
└──────────────────────────────────────────────────────────────────────────────┘
                                        │
       parses active lines · mounts subscription and deps into containers (ro)
                                        ▼
┌────────  HOST · orchestrator.py  (rootless Podman + systemd --user)  ────────┐
│ foreground script: builds the image and syncs the containers                 │
├──────────────────────────────────────────────────────────────────────────────┤
│ START (once):                                                                │
│   • loginctl enable-linger        processes live without an active session   │
│   • build_image() → podman build → ▣ localhost/claude-fuzz:latest            │
│       ALT Sisyphus + clang/afl++/honggfuzz/gdb/valgrind + ASAN + Claude CLI  │
├──────────────────────────────────────────────────────────────────────────────┤
│ MAIN LOOP  ⟳ every 600 s (SYNC_INTERVAL):                                    │
│   1. projects = parse_active_projects(list)                                  │
│   2. ensure_container(project) — for each project:                           │
│        • creates host folders findings/ log/ workspace/  (chmod 777)         │
│        • running → skip  ·  exited/created → podman start                    │
│        • no container → podman run -d  +  Quadlet .container                 │
│   3. report_findings()       severity counters to the log                    │
│   4. generate_report.py  →   ▣ report.html                                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ Quadlet ~/.config/containers/systemd/cfuzz-<p>.container:                    │
│   Restart=no · Memory=4g · CPUQuota=200% · PidsLimit=256                     │
│   Tmpfs /tmp · SecurityLabelDisable=true  (without no-new-privileges)        │
│   ⚠ no [Install]/WantedBy section → on boot it does NOT start by itself      │
└──────────────────────────────────────────────────────────────────────────────┘
                                        │
     1 container per active project  (podman run -d, --network host)
                                        ▼
       cfuzz-<project> — 1 container per active project (currently: samba)
                                        │
                    in detail — the layout of one container
                                        ▼
╔══════════════════════  CONTAINER · example cfuzz-samba  ═════════════════════╗
║ LIMITS (podman run): no-new-privileges · pids 256 · mem 4G · cpus 2          ║
║         tmpfs /tmp (noexec,nosuid,512m) · network=host                       ║
╟──────────────────────────────────────────────────────────────────────────────╢
║ ① ▶ entrypoint.sh  (root)                                                    ║
║      • installs deps.list:  apt-get -d  →  rpm --noscripts                   ║
║        (union-FS workaround: filesystem-*.rpm skipped)                       ║
║      • copies .credentials.json → workspace/.claude                          ║
║      • setpriv --reuid=1000 → drops root                                     ║
║           │  (--dangerously-skip-permissions forbidden as root)              ║
║           ▼                                                                  ║
║ ② ▶ instance.py  (uid 1000 «fuzzer»)   CLAUDE_MODE = fuzz | verify | fix     ║
║      • fuzz (default): ⟳ run_session(n) → pause 60 s → run_session(n+1)      ║
║      • verify / fix: one-shot — one run and exit                             ║
║           ▼                                                                  ║
║ ③   session = claude -p "<mode prompt>" --dangerously-skip-permissions       ║
║      timer 8 h:  SIGTERM → 30 s → SIGKILL → reap zombies                     ║
║           ▼                                                                  ║
║ ④ ▶ Claude Code agent  (/loop)                                               ║
║      • at session start reads progress.md; audit per the security policy     ║
║      • confirms bugs with sanitizers (ASAN/UBSAN), checks with fuzzing       ║
║      • assesses severity; every 2 h updates progress.md + /memory            ║
╟──────────────────────────────────────────────────────────────────────────────╢
║   for each bug ──▶ ▣ findings/<proj>/<ID>/                                   ║
║   in parallel  ──▶ _session_tailer: session.jsonl → log/<ts>_session001.log  ║
╚══════════════════════════════════════════════════════════════════════════════╝
                                        │
                       each finding — a folder of 5 files
                                        ▼
┌────  FINDING · findings/<proj>/<SHORT_ID>/   (ID like SSL001 — NOT a CVE)  ──┐
│ ▣ fuzztarget.c ...... fuzzing target (.c/.cpp)                               │
│ ▣ repro.sh .......... minimal reproduction script                            │
│ ▣ asan.log .......... sanitizer output (or «NOT_REPRODUCED: reason»)         │
│ ▣ code_location.txt . file:line in the project sources                       │
│ ▣ description.md .... Severity · component · recommendation                  │
└──────────────────────────────────────────────────────────────────────────────┘
                                        │
                orchestrator scans all findings/ every 600s
                                        ▼
┌─────────────────  REPORT · generate_report.py → report.html  ────────────────┐
│ • traversal of findings/ (empty folders — skip, resilient to PermissionError)│
│ • detect_severity: «Severity: X», «**Severity**», «| table |», «## Severity» │
│ • reproduced flag from asan.log (accounts for NOT_REPRODUCED)                │
│ • CLI: --findings-dir / --output  (auto-detect findings-all / findings)      │
│ • report.html — dark UI, severity statistics                                 │
└──────────────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────  LIFECYCLE  ───────────────────────────────────┐
│ t=0  build → create containers → [session 8h] → 60s → [session 8h] → …       │
│      progress.md carries context between sessions                            │
│                                                                              │
│ after a reboot: containers and orchestrator do NOT start by themselves →     │
│               start the orchestrator manually, its loop will bring up exited │
│ data (findings/ workspace/ log/) in host folders — survive a reboot          │
└──────────────────────────────────────────────────────────────────────────────┘
```
