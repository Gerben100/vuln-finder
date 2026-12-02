# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

vuln-finder (hantis-ai) — a 24/7 automated security research system that uses Claude Code agents inside rootless Podman containers to find vulnerabilities in upstream open-source projects. Each container runs one project continuously: a lead agent orchestrates mapper, worker, and skeptic sub-agents in a loop of sessions.

## Commands

```bash
# Start / stop
./start.sh              # background (logs → log/orchestrator.log)
./start.sh -f           # foreground
./stop.sh               # graceful three-phase shutdown

# Monitor
tail -f log/orchestrator.log
tail -f log/<project>/session_health.log
podman ps

# Rebuild image after code changes (orchestrator auto-detects stale image)
podman build --network=host --dns=127.0.0.53 --build-arg BUILD_UID=$(id -u) -t localhost/claude-fuzz:latest .

# Report
python3 generate_report.py
python3 generate_report.py --findings-dir findings-all --output report-all.html

# DB queries
sqlite3 research.db "SELECT project, finding_id, severity, conf_avg FROM findings ORDER BY conf_avg DESC"

# Resume after RESEARCH_HOURS exhausted (campaign start epoch is the gate)
rm log/<project>/.research_started log/<project>/.research_done

# Update skills in running container (entrypoint re-syncs on restart)
podman restart cfuzz-<project>
```

## Architecture

```
list (active:name[:N])
  │
orchestrator.py [host, every SYNC_INTERVAL seconds]
  ├── podman build → localhost/claude-fuzz:latest
  ├── per project: podman run → cfuzz-<project>
  │     └── entrypoint.sh (root: install deps, copy creds, sync skills)
  │           └── instance.py (uid 1000: session loop)
  │                 └── claude -p "/fuzz-lead {project}"
  │                       ├── mapper (only when targets.md is empty or stale)
  │                       ├── N × fuzz-worker (parallel Agents)
  │                       ├── repro-worker (per candidate, separate Agent)
  │                       ├── skeptic (per candidate, separate Agent)
  │                       └── lead (update statuses directly)
  ├── sync_db() → research.db
  └── generate_report.py → report.html
```

**Host side:** `orchestrator.py` manages containers, syncs findings to SQLite (`db.py`), generates HTML report (`generate_report.py`).

**Container side:** `instance.py` runs Claude sessions in a loop with backoff. Each session invokes the `/fuzz-lead` skill which spawns sub-agents. The session tailer labels each sub-agent by role (`_detect_role`: mapper / worker / repro / skeptic) — the label drives both the log prefix and the per-role context columns in `sessions`.

**Skills** (in `skills/`, mounted read-only): define agent methodology as slash commands. Five pipeline roles orchestrated by the lead: `fuzz-lead` (coordinator), `mapper` (attack surface manager, `mode: pick`), `fuzz-worker` (auditor), `repro-worker` (writes repro.sh/poc.sh, runs it clean), `skeptic` (adversarial verifier). A sixth skill, `report-draft`, is standalone (not invoked by `fuzz-lead`) — run manually to draft a maintainer report (`upstream-report.md`) from a finding directory. `skills/shared/` is not a role: it holds reference docs (`report-format.md`, `threat-model-rules.md`) shared by the others.

## Key Design Decisions

- **No `/loop` directive** — it terminates the current turn and would kill synchronous sub-agent calls. `instance.py` provides the outer loop instead.
- **Skills are `rm -rf` then `cp -a` on each container start** — ensures deleted skills on host are removed from the persistent workspace volume.
- **Credentials copied, not bind-mounted** — host `~/.claude` is read-only at `/app/claude-auth`; `entrypoint.sh` copies into `workspace/.claude/` to prevent container from modifying host creds.
- **Two-phase package install** (`apt-get -d` then `rpm --noscripts --nodeps`) — works around ALT Linux union FS limitations with `filesystem` package's `%pretrans`.
- **`RESEARCH_HOURS` persisted in `.research_started` file** — survives container restarts. `.research_done` sentinel prevents orchestrator from reviving exhausted campaigns.
- **`stop.sh` uses `nsenter` + user-namespace matching** as fallback when `podman stop` fails (crun loses `/tmp` state).

## Configuration

All parameters live in `config.env` (sourced by `start.sh`). Override at launch: `CONTEXT_WINDOW=200000 ./start.sh`.

To add a new parameter: add one line to `config.env`. A *container-side* knob (read by `instance.py`) also needs one line in the `CONTAINER_ENV` dict in `orchestrator.py` so it is passed into the container; keep the `CONTAINER_ENV` fallback default in sync with `config.env`. A *host-side* knob (used only by the orchestrator, e.g. `MEMORY_GB`, `CPUS`, `SYNC_INTERVAL`) is read directly via `os.environ` and must not go in `CONTAINER_ENV`.

**Note:** `CONTEXT_WINDOW` defaults to 1000000 (synced between `config.env` and `instance.py`). When running via `start.sh`, `config.env` value takes precedence. The `instance.py` default only applies when env is not set (e.g., manual container runs).

Project selection via `list` file (gitignored): `active:qemu:4` means audit qemu with 4 parallel workers.

Build dependencies per project: `deps/<project>` (plain text, one package per line).

## Confidence System

11 stages scored 1–10: `fuzz-worker` sets `conf_audit`/`conf_fuzzing`, `repro-worker` sets `conf_repro`/`conf_evidence`, `skeptic` sets the remaining seven (including `conf_deployability`) and re-scores repro/evidence (format: `conf_repro: 5→8`) — repro and evidence are shared, so the total is 11 distinct stages, not 13. Weighted average (`db.py:STAGE_WEIGHTS`): `conf_guards`, `conf_trust`, `conf_repro` have weight 1.5 (most critical), `conf_deployability` weight 1.3. The skeptic rejects a candidate outright if any *essential* stage is ≤ 2, regardless of average; `conf_format` and `conf_deployability` are not essential — format is fixed by the skeptic, deployability determines `report: true/false` (whether to send to maintainers). This threshold is applied by the skeptic skill (`skills/skeptic/SKILL.md`), not by `db.py`: `db.py` only records the skeptic's `REJECTED:` verdict parsed from the session log and never computes a confidence cutoff itself.

## Session Health

`instance.py` classifies outcomes: TIMEOUT (normal full session), OK (clean exit), SHORT_FAIL (under `MIN_HEALTHY_SECS`), ERROR. Exponential backoff after `BACKOFF_AFTER` consecutive failures (the counter advances on SHORT_FAIL or ERROR, not only short failures).

## Runtime File Layout

| Path | Description |
|---|---|
| `findings/<project>/<ID>/` | Confirmed findings (description.md + artifacts) |
| `log/<project>/session_health.log` | Machine-readable session outcomes |
| `workspace/<project>/progress.md` | Lead agent's journal |
| `workspace/<project>/security-policy.md` | Attack surface map |
| `workspace/<project>/reaudit-queue.md` | Low-confidence findings for re-audit |
| `workspace/<project>/targets.md` | Mapper's target queue, consumed over several sessions |
| `research.db` | SQLite (schema v15, WAL mode) |
| `report.html` | Generated HTML dashboard |

## Testing

```bash
python3 -m pytest tests/ -v           # all tests
python3 -m pytest tests/test_db.py -v  # single module
```

## Setup (first time)

1. Install `podman` (rootless mode), `python3 >= 3.11`
2. `loginctl enable-linger` (for user services persistence)
3. `claude login` (as the user who will run orchestrator)
4. Create `list` file — see format below
5. Create `deps/<project>` for each project (APT package names, one per line)
6. `./start.sh`

### `list` file format

```
# status:name[:parallelism]  [url=<git-url-or-path>] [commit=<hash>]
# status = "active" runs the project; anything else skips it
active:qemu:4       # 4 parallel workers, agent finds repo by name
active:openssl      # default 1 worker

# Explicit URL and/or commit (key=value after two spaces or one space):
active:myaudit:2  url=https://github.com/systemd/systemd.git  commit=0b5c330d
active:localproj  url=/home/user/src/project  commit=HEAD

paused:samba        # skipped
```

When `url=` is set, `PROJECT_URL` is passed to the container and all agents use it
for `git clone` instead of searching by project name. Local paths are bind-mounted
read-only into the container as `/app/source-repo`. `commit=` sets `PROJECT_COMMIT`
for `git checkout` inside the container.

### `deps/<project>` format

Plain text, one ALT Linux (Sisyphus) package name per line. Comments with `#`:

```
# QEMU build dependencies
libglib2-devel
meson
libssl-devel
```

## Troubleshooting

- **All sessions SHORT_FAIL (QUOTA)**: API quota exhausted. Check `log/<project>/session_health.log` for `cause=QUOTA`. Wait for quota reset or switch API key.
- **All sessions SHORT_FAIL (AUTH)**: Credentials expired. Run `claude login` and restart containers: `podman restart cfuzz-<project>`.
- **`podman stop` hangs**: `./stop.sh` handles this via nsenter fallback. If stop.sh itself fails, check for orphaned processes: `ps aux | grep cfuzz`.
- **Stale container (old image)**: Orchestrator auto-detects on next cycle and recreates. Force: `podman rm -f cfuzz-<project>`.
- **Corrupt DB**: `rm research.db` — orchestrator recreates and re-syncs on next cycle. No data loss (findings are on filesystem).
- **RESEARCH_HOURS exhausted**: `rm log/<project>/.research_started` to restart the budget (and `.research_done` if present — the orchestrator checks it before reviving the container). Deleting only `.research_done` is not enough: `instance.py` recomputes exhaustion from `.research_started` and stops again immediately.

## Security Model

Containers run with `--network host` (agent needs internet for `git clone` and API access). AI agents run with `--dangerously-skip-permissions` (arbitrary command execution). `sudo` inside the container is passwordless and unrestricted (`NOPASSWD: ALL`) — agents install arbitrary build dependencies for the audited project themselves.

**Isolated:** memory (cgroup), /tmp (noexec tmpfs), credentials (copied, not bind-mounted for write). Ceilings are `config.env` knobs: `MEMORY_GB`, `CPUS`, `TMPFS_SIZE_MB`. PIDs are unlimited; `instance.py` kills orphan processes between sessions.

**Not isolated:** network (host stack), filesystem within container (agent has full access).

**Accepted risks:** A malicious project's build scripts could execute arbitrary code inside the container, as root within its user namespace. Mitigation: rootless Podman (the container's root maps to an unprivileged host subuid), no write access to host credentials.
