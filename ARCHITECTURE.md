v0.2.1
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
│ ▣ skills/ ... methodology: fuzz-lead/mapper/fuzz-worker/repro-worker/skeptic │
│ ▣ skills/shared/*.md — threat-model-rules + report-format (shared, ro)       │
│ ▣ config.env ..... knobs: models, timeouts, limits          (→ env in cont.) │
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
│        • creates host folders findings/ log/ workspace/  (chmod 777, see belo│
│        • .research_done → not revived (RESEARCH_HOURS exhausted)             │
│        • image stale → podman rm + recreation                                │
│        • running → skip  ·  exited/created → podman start                    │
│        • no container → podman run -d  +  Quadlet .container                 │
│          env: PROJECT_NAME · SUBSYSTEM_PARALLELISM=N · CONTEXT_WINDOW · …    │
│          env (per-role models): _WORKER / _REPRO / _MAPPER / _SKEPTIC        │
│   3. report_findings() + report_session_health()   → to the log              │
│   4. sync_db() → research.db (findings + candidates + sessions + audits)     │
│   5. generate_report.py  →   ▣ report.html                                   │
│   • alerts.py → webhook (ALERT_WEBHOOK_URL): new_finding_high, *_fail        │
├──────────────────────────────────────────────────────────────────────────────┤
│ Quadlet ~/.config/containers/systemd/cfuzz-<p>.container:                    │
│   Restart=no · Memory=Ng · CPUQuota=(CPUS×100)% · PidsLimit=-1 · Tmpfs /tmp  │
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
║ LIMITS: setpriv→uid1000 · pids unlimited · mem 50G · cpus 10 · network=host  ║
║         tmpfs /tmp (noexec,nosuid,2560m)   — /tmp is lost on restart         ║
╟──────────────────────────────────────────────────────────────────────────────╢
║ ① ▶ entrypoint.sh  (root)                                                    ║
║      • installs deps.list:  apt-get -d  →  rpm --noscripts  (union-FS workaro║
║      • creds/settings/skills → workspace/.claude   ·  rm before cp (prune)   ║
║      • setpriv --reuid=1000 → drops root                                     ║
║           ▼   (--dangerously-skip-permissions forbidden as root)             ║
║ ② ▶ instance.py (uid 1000):  ONE claude process — the LEAD (fuzz-lead)       ║
║      sessions ⟳ run_session → pause → run_session (backoff on failures)      ║
║      (fix — non-working mode: the fix-findings skill was removed)            ║
║           ▼                                                                  ║
║ ③   session = claude -p "/fuzz-lead <project>"  (WITHOUT /loop)              ║
║      timeout SESSION_HOURS (8h): SIGTERM → 30s → SIGKILL;                    ║
║      usually finishes in ~10–15 min (one subsystem batch)                     ║
║           ▼                                                                  ║
║ ④ ▶ LEAD (fuzz-lead) — coordinator, spawns 4 types of sub-agents:            ║
║      memory = progress.md (session journal)                                   ║
║                                                                              ║
║      a. MAPPER (Agent, mapper skill):                                        ║
║         • builds security-policy.md (attack map) from policy + knobs + CVE   ║
║         • mode: pick → hands out N×MAPPER_QUEUE_DEPTH targets in advance     ║
║         • does not touch statuses in the map — the lead sets them via Edit   ║
║         • priority: reaudit-queue > interrupted > new > ladder               ║
║         • invoked not every session: the lead keeps the targets.md queue     ║
║           and takes targets from there while it is not empty and not stale   ║
║                                                                              ║
║      b. APPRENTICES (Agent ×N, fuzz-worker skill, in parallel):              ║
║         • code audit → guards check → sanitizer confirmation →                ║
║           fuzzing → candidate in candidates/<subsystem>/                     ║
║         • progress checkpoint → subsystems/<subsystem>.md                    ║
║         • 2 confidence scores: conf_audit, conf_fuzzing (each 1–10)          ║
║         • does NOT write repro.sh/poc.sh — the repro-worker writes them      ║
║         • forbidden to spawn its own sub-agents                               ║
║                                                                              ║
║      c. REPRO-WORKER (Agent, repro-worker skill):                            ║
║         • dedup and novelty: is the bug alive on HEAD, any duplicate/CVE     ║
║         • writes a self-sufficient repro.sh/poc.sh through the real interface║
║         • runs clean → asan.log / evidence.log of exactly this run           ║
║         • 2 scores: conf_repro, conf_evidence                                ║
║         • CLAUDE_MODEL_REPRO model — Opus 4.6, without cyber-safeguard       ║
║                                                                              ║
║      d. SKEPTIC (Agent, skeptic skill):                                      ║
║         • independent verification of each candidate, clean repro run        ║
║         • default stance: «the candidate is false»                           ║
║         • 9 scores: conf_format, conf_code_review, conf_guards,              ║
║           conf_trust, conf_deployability, conf_repro, conf_evidence,         ║
║           conf_novelty, conf_severity                                        ║
║         • any essential stage ≤ 2 → REJECTED, otherwise CONFIRMED            ║
║                                                                              ║
║      The lead files CONFIRMED candidates into /app/findings/<SHORT_ID>/      ║
╟──────────────────────────────────────────────────────────────────────────────╢
║ observability:                                                               ║
║   • _session_tailer → log/<ts>_session<NNN>.log                              ║
║       lead + [mapper] + [worker N] + [repro N] + [skeptic N]                 ║
║   • ctx-metrics: context per-role (lead/worker/repro/mapper/skeptic)         ║
║       once per CONTEXT_METRIC_INTERVAL (sec) → block in progress.md          ║
║       final metrics → [ctx-metrics] block at the end of session.log          ║
║   • session_health.log: outcome/dur/rc/cause — one line per session          ║
╚══════════════════════════════════════════════════════════════════════════════╝
                                       │                                        
                                       ▼                                        
             each finding — a folder (files + attached session)
                                       │                                        
                                       ▼                                        
┌───── FINDING · findings/<proj>/<SHORT_ID>/   (ID like SSL001 — NOT a CVE) ───┐
│                                                                              │
│ Type A — Memory-safety (crash, OOB, UAF, overflow) — 5 files:               │
│   ▣ fuzztarget.c ..... fuzzing target for the whole subsystem (.c/.cpp)      │
│   ▣ repro.sh ......... self-sufficient reproduction script                   │
│   ▣ asan.log ......... sanitizer output from exactly this repro.sh           │
│   ▣ code_location.txt  file:line + HEAD commit                               │
│   ▣ description.md ... Severity · threat model · component · recommendation  │
│                                                                              │
│ Type B — Logical (path traversal, ordering, resource exhaustion) — 4 files:  │
│   ▣ poc.sh (poc.py) .. self-sufficient PoC through the real interface        │
│   ▣ evidence.log ..... real output under exploitation (not theoretical)       │
│   ▣ code_location.txt  file:line + commit                                    │
│   ▣ description.md ... Severity · threat model · component · recommendation  │
│                                                                              │
│ Common:                                                                      │
│   ▣ session/ ......... transcript: session.log + <role>-*.jsonl              │
│   ▣ description.md → 11 stages (worker 2, repro 2, skeptic 7 + re-score 2)   │
└──────────────────────────────────────────────────────────────────────────────┘
                                       │                                        
                                       ▼                                        
                orchestrator scans all findings/ every 600s
                                       │                                        
                                       ▼                                        
┌────────────────── REPORT + DB ───────────────────────────────────────────────┐
│ generate_report.py → report.html  (dark UI, severity statistics)             │
│ severity.py — shared severity-parsing module, used by db.py,                 │
│   orchestrator.py, generate_report.py                                        │
│                                                                              │
│ db.py → research.db  (SQLite, schema v15):                                   │
│   ▣ meta ............ key-value (schema_version)                             │
│   ▣ research ........ subsystem → file → status (historical, not read)       │
│   ▣ findings ........ confidence across 11 stages + weighted average conf_avg│
│   ▣ sessions ........ ctx-metrics per-role (5 roles), exit_code, duration    │
│   ▣ audits .......... subsystem audit result (conf_audit/fuzzing)            │
│                                                                              │
│ reaudit-queue: findings (conf_avg≤5 / stage≤3) + subsystems (conf_audit<9)   │
│   mapper reads the queue and prioritizes reaudit before new targets          │
└──────────────────────────────────────────────────────────────────────────────┘

┌────────────────── SESSION HEALTH DIAGNOSTICS ────────────────────────────────┐
│ instance.py classifies each session:                                          │
│   OK — rc=0, duration ≥ MIN_HEALTHY_SECS (120s)                              │
│   TIMEOUT — ran the full SESSION_HOURS limit                                 │
│   SHORT_FAIL — exited within seconds (quota, authorization, model)            │
│   ERROR — rc≠0, but the duration is normal                                   │
│                                                                              │
│ Cause markers: QUOTA (session/usage/rate limit), AUTH (401, expired),         │
│                  MODEL (unknown model, 404)                                   │
│                                                                              │
│ Backoff: after BACKOFF_AFTER (3) consecutive short failures —                │
│   exponential backoff up to BACKOFF_MAX_SECS (1800s)                         │
│   pause = RESTART_PAUSE × 2^(fail_count - BACKOFF_AFTER + 1)                 │
│                                                                              │
│ session_health.log: one line per session — outcome, dur, rc, cause, stderr    │
│ The orchestrator report_session_health() shows the last 20 sessions per projec│
└──────────────────────────────────────────────────────────────────────────────┘

┌────────────────── CONFIDENCE (confidence) ───────────────────────────────────┐
│                                                                              │
│ WORKER (2 stages, set by fuzz-worker):                                       │
│   conf_audit (×1.0)    — code audit / static                                 │
│   conf_fuzzing (×1.0)  — fuzzing                                            │
│                                                                              │
│ REPRO-WORKER (2 stages, set by repro-worker):                                │
│   conf_repro (×1.5)    — clean reproduction through the real interface       │
│   conf_evidence (×1.0) — asan.log / evidence.log from exactly this run       │
│                                                                              │
│ SKEPTIC (9 stages, set by skeptic; overwrites repro/evidence):               │
│   conf_format (×0.5)      — completeness of files                            │
│   conf_code_review (×1.2) — code matches the description                     │
│   conf_guards (×1.5)      — whether there is a guard in the call path        │
│   conf_trust (×1.5)       — trust boundary and threat model                   │
│   conf_deployability (×1.3) — the fix's suitability for delivery (report)    │
│   conf_repro (×1.5)       — ran repro/PoC clean                              │
│   conf_evidence (×1.0)    — log from exactly this repro                      │
│   conf_novelty (×1.0)     — alive on HEAD, not a duplicate                   │
│   conf_severity (×0.8)    — severity matches the threat model                 │
│                                                                              │
│ conf_avg = Σ(score × weight) / Σ(weight)   over non-zero stages              │
│ A total of 11 distinct stages: repro and evidence shared by repro-worker/skep│
│ An essential stage ≤ 2 → REJECTED (format not essential).                    │
│ conf_avg ≤ 5 or a stage ≤ 3 → into the reaudit queue.                        │
│ Scale: 1–2 not done, 3–4 superficial, 5–6 the basics, 7–8 thorough,          │
│        9 exhaustively, 10 absolute confidence.                               │
└──────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────── LIFECYCLE ────────────────────────────────────┐
│ t=0  build → containers → [session = subsystem batch] → pause → next → …     │
│                                                                              │
│ one session: mapper → workers(N) → repro-worker → skeptic → lead → progress  │
│                                                                              │
│ continuity between sessions:                                                 │
│   progress.md · security-policy.md · targets.md · subsystems/<s>.md          │
│   reaudit-queue.md (generated by the orchestrator from research.db)          │
│                                                                              │
│ RESEARCH_HOURS: overall campaign ceiling (hours); persisted in                │
│   logs/.research_started; on exhaustion → .research_done, the container is no│
│   revived by the orchestrator. 0 or empty = no limit.                        │
│                                                                              │
│ after a reboot the containers and orchestrator do NOT start by themselves →  │
│            start the orchestrator manually, its loop will bring up exited    │
│ data (findings/ workspace/ log/) in host folders — survive a reboot          │
└──────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────── ENV (config.env → container) ─────────────────────┐
│ PROJECT_NAME ............. project name (from list)                           │
│ SUBSYSTEM_PARALLELISM .... N apprentices in parallel (from list, default 1)  │
│ CLAUDE_MODEL ............. model for lead sessions (default claude-sonnet-4-6│
│ CLAUDE_MODEL_WORKER ...... model for fuzz-worker (default opus)              │
│ CLAUDE_MODEL_MAPPER ...... model for mapper (default claude-opus-4-6)        │
│ CLAUDE_MODEL_SKEPTIC ..... model for skeptic (default claude-opus-4-6)       │
│ CLAUDE_MODEL_REPRO ....... model for repro-worker (default claude-opus-4-6)  │
│ CLAUDE_MODE .............. fuzz (default) | fix (non-working: skill removed) │
│ SESSION_HOURS ............ length of one session (default 8)                  │
│ RESEARCH_HOURS ........... overall campaign ceiling (empty = ∞, no limit)    │
│ REAUDIT_HOURS ............ reaudit budget per subsystem, h (default 1)       │
│ RESTART_PAUSE ............ base pause between sessions, sec (default 60)     │
│ MAPPER_QUEUE_DEPTH ....... how many batches ahead the mapper takes targets (3│
│ CONTEXT_WINDOW ........... model window size, tokens (default 1000000)       │
│ CONTEXT_METRIC_INTERVAL .. ctx-metrics update frequency, sec (default 3600)  │
│ BG_WAIT_CEILING_MS ....... ceiling for CLI background-task wait (default = se│
│ MIN_HEALTHY_SECS ......... healthy-session threshold, sec (default 120)      │
│ BACKOFF_AFTER ............ consecutive failures before backoff (default 3)   │
│ BACKOFF_MAX_SECS ......... backoff ceiling, sec (default 1800)              │
└──────────────────────────────────────────────────────────────────────────────┘

┌────────────────── TESTS ─────────────────────────────────────────────────────┐
│ tests/         — pytest suite (unit tests for host and container)            │
│ pyproject.toml — pytest config + dependencies                                │
│                                                                              │
│ Modules covered: db.py, orchestrator.py, generate_report.py,                 │
│   instance.py (classify_cause, build_prompt, ctx_total, detect_role),        │
│   severity.py, alerts.py                                                     │
│ Invariant: defaults in code == config.env, except KNOWN_DIVERGED (fallback)  │
│                                                                              │
│ Run: python3 -m pytest tests/ -v                                             │
└──────────────────────────────────────────────────────────────────────────────┘
```
