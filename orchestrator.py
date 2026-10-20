#!/usr/bin/env python3
"""
Orchestrator — runs on the host (rootless Podman).
Reads list, brings up/controls containers, monitors findings every 10 min.
Persistence via Podman Quadlet (~/.config/containers/systemd/*.container).
"""
import logging
import os
import re as _re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import alerts
import db as research_db
from severity import parse_severity

# ─── Config ──────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent.resolve()
LIST_FILE = BASE_DIR / "list"
FINDINGS_DIR = BASE_DIR / "findings"
LOG_DIR = BASE_DIR / "log"
WORKSPACE_DIR = BASE_DIR / "workspace"
# All configurable knobs are set in config.env (which start.sh reads and
# exports into the environment). Here we take from the environment with defaults.
IMAGE = os.environ.get("IMAGE", "localhost/claude-fuzz:latest")
SYNC_INTERVAL = int(os.environ.get("SYNC_INTERVAL", "600"))   # cycle period, sec
CONTAINER_PREFIX = "cfuzz"
MEMORY_GB = int(os.environ.get("MEMORY_GB", "20"))  # container memory limit, GB
CPUS = int(os.environ.get("CPUS", "10"))            # container CPU limit, cores
TMPFS_SIZE_MB = int(os.environ.get("TMPFS_SIZE_MB", "2560")) # tmpfs on /tmp, MB
ENABLE_QUADLET = os.environ.get("ENABLE_QUADLET", "auto")
_SAFE_PROJECT_RE = _re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]*$')
_last_session_mtime: dict[str, float] = {}

# Container-side knobs: identical for all containers, passed through into each
# (podman -e and Quadlet Environment=), where instance.py reads them. To add a new
# a knob = one line here + a line in config.env; the passthrough generates itself.
CONTAINER_ENV = {
    "CONTEXT_METRIC_INTERVAL": os.environ.get("CONTEXT_METRIC_INTERVAL", "3600"),
    "CONTEXT_WINDOW":          os.environ.get("CONTEXT_WINDOW", "1000000"),
    "SESSION_HOURS":           os.environ.get("SESSION_HOURS", "8"),
    "RESEARCH_HOURS":          os.environ.get("RESEARCH_HOURS", "30"),
    "REAUDIT_HOURS":           os.environ.get("REAUDIT_HOURS", "1"),
    "RESTART_PAUSE":           os.environ.get("RESTART_PAUSE", "60"),
    "MAPPER_QUEUE_DEPTH":      os.environ.get("MAPPER_QUEUE_DEPTH", "3"),
    "BG_WAIT_CEILING_MS":      os.environ.get("BG_WAIT_CEILING_MS", ""),
    "CLAUDE_MODEL":            os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6"),
    "CLAUDE_MODEL_WORKER":     os.environ.get("CLAUDE_MODEL_WORKER", "claude-opus-5"),
    "CLAUDE_MODEL_REPRO":      os.environ.get("CLAUDE_MODEL_REPRO", "claude-opus-4-6"),
    "CLAUDE_MODEL_MAPPER":     os.environ.get("CLAUDE_MODEL_MAPPER", "claude-opus-5"),
    "CLAUDE_MODEL_SKEPTIC":    os.environ.get("CLAUDE_MODEL_SKEPTIC", "claude-opus-4-6"),
    "CLAUDE_MODE":             os.environ.get("CLAUDE_MODE", "fuzz"),
    "CLAUDE_PROXY":            os.environ.get("CLAUDE_PROXY", ""),
    "MIN_HEALTHY_SECS":        os.environ.get("MIN_HEALTHY_SECS", "120"),
    "BACKOFF_AFTER":           os.environ.get("BACKOFF_AFTER", "3"),
    "BACKOFF_MAX_SECS":        os.environ.get("BACKOFF_MAX_SECS", "1800"),
}

QUADLET_DIR = Path.home() / ".config" / "containers" / "systemd"
DEPS_DIR = BASE_DIR / "deps"
SKILLS_DIR = BASE_DIR / "skills"
CLAUDE_AUTH_DIR = Path(os.environ.get("CLAUDE_AUTH_DIR", str(Path.home() / ".claude")))
DB_PATH = BASE_DIR / "research.db"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[logging.StreamHandler(sys.stdout)],
)
log = logging.getLogger("orchestrator")


# ─── Parsing list ─────────────────────────────────────────────────────────────
DEFAULT_PARALLELISM = 1


@dataclass
class ProjectSpec:
    name: str
    parallelism: int = DEFAULT_PARALLELISM
    url: str = ""
    commit: str = ""
    hours: str = ""
    mapper_context: str = ""


def parse_active_projects() -> list[ProjectSpec]:
    """Lines of the format ``status:name[:N]  [url=...] [commit=...]``.

    The column part (status:name[:N]) is separated by a colon.
    After it — optional key=value pairs separated by a space:
      url=https://github.com/org/repo.git   — URL or absolute path to the project
      commit=abc1234                         — commit hash for checkout

    N — how many apprentice subsystems the lead (fuzz-lead) runs in parallel for this
    project (passed into the container via env SUBSYSTEM_PARALLELISM; the lead itself
    spawns that many sub-agents). Missing or broken → 1.
    """
    projects: list[ProjectSpec] = []
    with open(LIST_FILE) as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                continue

            # Separate the key=value tail from the column part.
            # Column part: up to the first space (or the whole line).
            head, _, tail = line.partition("  ")
            if not tail:
                head, _, tail = line.partition(" ")

            parts = [p.strip() for p in head.split(":")]
            status = parts[0]
            name = parts[1] if len(parts) > 1 else ""
            if status != "active" or not name:
                continue
            if not _SAFE_PROJECT_RE.match(name):
                log.warning("list: invalid project name %r — skipping", name)
                continue
            parallelism = DEFAULT_PARALLELISM
            if len(parts) > 2 and parts[2]:
                try:
                    parallelism = max(1, int(parts[2]))
                except ValueError:
                    log.warning("list: broken N for %s (%r) → %d", name, parts[2], DEFAULT_PARALLELISM)

            spec = ProjectSpec(name=name, parallelism=parallelism)

            for token in tail.split():
                if "=" not in token:
                    continue
                k, v = token.split("=", 1)
                if k == "url":
                    spec.url = v
                elif k == "commit":
                    spec.commit = v
                elif k == "hours":
                    spec.hours = v
                elif k == "mapper_context":
                    spec.mapper_context = v

            projects.append(spec)
    return projects


# ─── Podman helpers ───────────────────────────────────────────────────────────
def _podman(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["podman", *args], capture_output=True, text=True)


def container_name(project: str) -> str:
    safe = project.lower().replace(" ", "-").replace("/", "-")
    return f"{CONTAINER_PREFIX}-{safe}"


def container_state(name: str) -> str:
    """Returns: 'running', 'exited', 'created', or '' if it does not exist."""
    r = _podman("inspect", "-f", "{{.State.Status}}", name)
    if r.returncode != 0:
        return ""
    return r.stdout.strip()


def _image_id(ref: str) -> str:
    """Image ID (without the sha256: prefix) or '' if not found."""
    r = _podman("inspect", "-f", "{{.Id}}", ref)
    return r.stdout.strip().removeprefix("sha256:") if r.returncode == 0 else ""


def _container_image_id(name: str) -> str:
    """ID of the image the container was CREATED from (without the sha256: prefix)."""
    r = _podman("inspect", "-f", "{{.Image}}", name)
    return r.stdout.strip().removeprefix("sha256:") if r.returncode == 0 else ""


def container_image_stale(name: str) -> bool:
    """True if the container's image differs from the current claude-fuzz:latest —
    i.e. the image was rebuilt (new instance.py/entrypoint.sh), but the container was created
    from an old snapshot. Then it must be recreated, not just podman start."""
    cur = _image_id(IMAGE)
    cont = _container_image_id(name)
    return bool(cur) and bool(cont) and cur != cont


def build_image() -> None:
    log.info("Building Podman image %s ...", IMAGE)
    subprocess.run(
        [
            "podman", "build",
            "--network=host",
            "--dns=127.0.0.53",   # host's systemd-resolved
            "--build-arg", f"BUILD_UID={os.getuid()}",
            "-t", IMAGE,
            str(BASE_DIR),
        ],
        check=True,
    )


def _quadlet_available() -> bool:
    if ENABLE_QUADLET in ("no", ""):
        return False
    if ENABLE_QUADLET == "yes":
        return True
    run_dir = Path(f"/run/user/{os.getuid()}")
    if not run_dir.exists():
        return False
    r = subprocess.run(
        ["systemctl", "--user", "is-system-running"],
        capture_output=True, text=True,
    )
    return r.returncode == 0 or "running" in r.stdout or "degraded" in r.stdout


def _install_quadlet(name: str, spec: ProjectSpec) -> None:
    """
    Creates a Podman Quadlet .container file in ~/.config/containers/systemd/.
    Containers are started manually (no WantedBy) and do not restart automatically.
    All data (workspace, findings, logs) is stored in folders on the host.
    """
    if not _quadlet_available():
        log.debug("Quadlet skipped (ENABLE_QUADLET=%s)", ENABLE_QUADLET)
        return
    project = spec.name
    parallelism = spec.parallelism
    QUADLET_DIR.mkdir(parents=True, exist_ok=True)
    findings_host = FINDINGS_DIR / project
    log_host = LOG_DIR / project
    workspace_host = WORKSPACE_DIR / project
    deps_file = DEPS_DIR / project

    workspace_host.mkdir(parents=True, exist_ok=True)

    deps_volume = (
        f"Volume={deps_file}:/app/deps.list:ro,z"
        if deps_file.exists() else "# no project deps file"
    )
    skills_volume = (
        f"Volume={SKILLS_DIR}:/app/skills:ro,z"
        if SKILLS_DIR.exists() else "# no skills dir"
    )

    # Local repo — bind-mount read-only
    local_repo = None
    if spec.url and not spec.url.startswith(("http://", "https://", "git://", "ssh://")):
        local_repo = Path(spec.url).resolve()
    source_volume = (
        f"Volume={local_repo}:/app/source-repo:ro,z"
        if local_repo else "# no local source repo"
    )

    project_env = {**CONTAINER_ENV, **({"RESEARCH_HOURS": spec.hours} if spec.hours else {})}
    container_env_quadlet = "\n".join(
        f"Environment={k}={v}" for k, v in project_env.items()
    )
    # Project URL/commit
    project_url_env = (
        f"Environment=PROJECT_URL={'/app/source-repo' if local_repo else spec.url}"
        if spec.url else "# no PROJECT_URL"
    )
    project_commit_env = (
        f"Environment=PROJECT_COMMIT={spec.commit}"
        if spec.commit else "# no PROJECT_COMMIT"
    )
    # Mapper context — a file with additional context for the mapper agent
    mapper_ctx_file = Path(spec.mapper_context).resolve() if spec.mapper_context else None
    if mapper_ctx_file and not mapper_ctx_file.is_file():
        log.warning("mapper_context=%s not found — ignoring", spec.mapper_context)
        mapper_ctx_file = None
    mapper_ctx_volume = (
        f"Volume={mapper_ctx_file}:/app/mapper-context.md:ro,z"
        if mapper_ctx_file else "# no mapper context"
    )
    mapper_ctx_env = (
        "Environment=MAPPER_CONTEXT=/app/mapper-context.md"
        if mapper_ctx_file else "# no MAPPER_CONTEXT"
    )

    quadlet = f"""\
[Unit]
Description=Claude-Fuzz container for project {project}
After=network-online.target

[Container]
Image={IMAGE}
ContainerName={name}
Network=host
DNS=127.0.0.53

# Security
SecurityLabelDisable=true
Tmpfs=/tmp:rw,noexec,nosuid,size={TMPFS_SIZE_MB}m

# Resources
PidsLimit=-1
Memory={MEMORY_GB}g

# Volumes
Volume={findings_host}:/app/findings:z
Volume={log_host}:/app/logs:z
Volume={workspace_host}:/app/workspace:z
Volume={CLAUDE_AUTH_DIR}:/app/claude-auth:ro,z
{skills_volume}
{deps_volume}
{source_volume}
{mapper_ctx_volume}

# Environment
Environment=PROJECT_NAME={project}
Environment=SUBSYSTEM_PARALLELISM={parallelism}
{project_url_env}
{project_commit_env}
{mapper_ctx_env}
{container_env_quadlet}

[Service]
Restart=no
CPUQuota={CPUS * 100}%
"""
    qfile = QUADLET_DIR / f"{name}.container"
    qfile.write_text(quadlet)
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
    # Quadlet services can't be enabled (generated), WantedBy=default.target provides autostart
    r = subprocess.run(["systemctl", "--user", "start", f"{name}.service"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        log.warning("systemctl start %s.service: %s", name, r.stderr.strip())
    log.info("  Quadlet %s installed", qfile.name)


def ensure_container(spec: ProjectSpec) -> None:
    project = spec.name
    parallelism = spec.parallelism
    name = container_name(project)
    findings_host = FINDINGS_DIR / project
    log_host = LOG_DIR / project
    workspace_host = WORKSPACE_DIR / project
    # 0o777, not 0o755: these directories are bind-mounted into the container, where instance.py and
    # claude run as fuzzer (uid 1000 → host subuid), while the owner of the directories on
    # the host — the launching user (= root inside the userns). With 0o755 the fuzzer can't
    # can't create a single file in them: the session crashes with PermissionError on
    # the very first log. Tightening here is only possible together with switching to
    # --userns=keep-id, so the fuzzer maps to the host user.
    findings_host.mkdir(parents=True, exist_ok=True)
    findings_host.chmod(0o777)
    log_host.mkdir(parents=True, exist_ok=True)
    log_host.chmod(0o777)
    workspace_host.mkdir(parents=True, exist_ok=True)
    workspace_host.chmod(0o777)

    state = container_state(name)
    stale = bool(state) and container_image_stale(name)

    if (log_host / ".research_done").exists():
        # The container exhausted RESEARCH_HOURS and stopped the campaign itself — don't
        # revive. To resume: delete log/<project>/.research_done.
        if state != "running":
            log.info("  ⏹ %-20s  research time exhausted — not starting", name)
        return

    if state and not stale:
        if state == "running":
            log.info("  ✓ %-20s  running", name)
            return
        # exited/created on the current image — just restart
        log.info("  ↺ %-20s  restarting (%s)...", name, state)
        r = subprocess.run(["podman", "start", name], capture_output=True, text=True)
        if r.returncode != 0:
            log.error("podman start %s failed:\n%s", name, r.stderr.strip())
            alerts.send("container_fail", project, r.stderr.strip()[:200])
        return

    if stale:
        # The image was rebuilt (new instance.py/entrypoint.sh) → recreate.
        # Otherwise podman start would bring up the old snapshot with the previous code.
        log.info("  ⟳ %-20s  image updated → recreating (was %s)", name, state)
        subprocess.run(["podman", "rm", "-f", name], capture_output=True, text=True)

    # No container (or the stale one was removed) — create it
    log.info("  + %-20s  creating...", name)

    if not CLAUDE_AUTH_DIR.exists():
        log.warning("%s not found — run 'claude login' first", CLAUDE_AUTH_DIR)

    deps_file = DEPS_DIR / project
    if not deps_file.exists():
        log.warning("deps/%s not found — container will have no project-specific deps", project)

    # Local path to the repo — bind-mount read-only into the container
    local_repo = None
    if spec.url and not spec.url.startswith(("http://", "https://", "git://", "ssh://")):
        local_repo = Path(spec.url).resolve()
        if not local_repo.is_dir():
            log.error("PROJECT_URL=%s is not a directory — skipping %s", spec.url, name)
            return

    # Mapper context — a file with additional context for the mapper agent
    mapper_ctx_file = Path(spec.mapper_context).resolve() if spec.mapper_context else None
    if mapper_ctx_file and not mapper_ctx_file.is_file():
        log.warning("mapper_context=%s not found — ignoring", spec.mapper_context)
        mapper_ctx_file = None

    cmd = [
        "podman", "run", "-d", "--init",
        "--name", name,
        "--network", "host",
        "--dns=127.0.0.53",
        # ── Security ──────────────────────────────────────────────
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={TMPFS_SIZE_MB}m",
        "--pids-limit", "-1",
        f"--memory={MEMORY_GB}g",
        f"--cpus={CPUS}",
        # ── Volumes ──────────────────────────────────────────────────────
        "-v", f"{findings_host}:/app/findings:z",
        "-v", f"{log_host}:/app/logs:z",
        "-v", f"{workspace_host}:/app/workspace:z",
        "-v", f"{CLAUDE_AUTH_DIR}:/app/claude-auth:ro,z",
        # ── Claude skills (audit methodology) ─────────────────────────
        *(["-v", f"{SKILLS_DIR}:/app/skills:ro,z"] if SKILLS_DIR.exists() else []),
        # ── Project dependencies ────────────────────────────────────────
        *(["-v", f"{deps_file}:/app/deps.list:ro,z"] if deps_file.exists() else []),
        # ── Local repository (read-only) ─────────────────────────
        *(["-v", f"{local_repo}:/app/source-repo:ro,z"] if local_repo else []),
        # ── Mapper context (read-only) ────────────────────────────────
        *(["-v", f"{mapper_ctx_file}:/app/mapper-context.md:ro,z"] if mapper_ctx_file else []),
        # ── Env ────────────────────────────────────────────────────────
        "-e", f"PROJECT_NAME={project}",
        "-e", f"SUBSYSTEM_PARALLELISM={parallelism}",
        *(["-e", f"PROJECT_URL={'/app/source-repo' if local_repo else spec.url}"] if spec.url else []),
        *(["-e", f"PROJECT_COMMIT={spec.commit}"] if spec.commit else []),
        *(["-e", "MAPPER_CONTEXT=/app/mapper-context.md"] if mapper_ctx_file else []),
        *[arg for k, v in (
            {**CONTAINER_ENV, **({"RESEARCH_HOURS": spec.hours} if spec.hours else {})}
        ).items() for arg in ("-e", f"{k}={v}")],
        IMAGE,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        log.error("podman run %s failed:\n%s", name, r.stderr.strip())
        alerts.send("container_fail", project, r.stderr.strip()[:200])
        raise RuntimeError(f"Failed to create container {name}")
    log.info("  ✓ %-20s  created & started", name)

    # Quadlet: autostart after reboot via a systemd user service
    _install_quadlet(name, spec)


# ─── Findings monitoring ──────────────────────────────────────────────────────
def count_findings(project: str) -> dict:
    base = FINDINGS_DIR / project
    if not base.exists():
        return {"total": 0, "severities": {}}

    severities: dict[str, int] = {}
    total = 0
    for entry in sorted(base.iterdir()):
        if not entry.is_dir():
            continue
        if not str(entry.resolve()).startswith(str(base.resolve())):
            log.warning("symlink escape in findings: %s — skipping", entry)
            continue
        total += 1
        desc = entry / "description.md"
        if desc.exists():
            text = desc.read_text(errors="replace")[:1_048_576]
            sev = parse_severity(text)
            if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                severities[sev] = severities.get(sev, 0) + 1
    return {"total": total, "severities": severities}


def report_findings(projects: list[str]) -> None:
    log.info("─── Findings snapshot ───────────────────────────────────")
    grand_total = 0
    for p in projects:
        info = count_findings(p)
        grand_total += info["total"]
        sev_str = " ".join(f"{k}:{v}" for k, v in info["severities"].items()) or "—"
        log.info("  %-20s  %3d findings  [%s]", p, info["total"], sev_str)
    log.info("  TOTAL: %d findings across %d projects", grand_total, len(projects))
    log.info("─────────────────────────────────────────────────────────")


def report_session_health(projects: list[str]) -> None:
    """Summary of the outcome of the latest sessions for each project from
    log/<project>/session_health.log (written by instance.py). Immediately shows the container,
    that only breeds short failures — something that last time was noticed only
    manually across thousands of identical logs.
    """
    log.info("─── Session health (last 20) ────────────────────────────")
    for p in projects:
        hlog = LOG_DIR / p / "session_health.log"
        if not hlog.exists():
            log.info("  %-20s  no session_health.log (update instance.py)", p)
            continue
        try:
            lines = hlog.read_text(errors="replace").strip().splitlines()
        except OSError as exc:
            log.info("  %-20s  can't read: %s", p, exc)
            continue
        tail = lines[-20:]
        fails = sum(1 for ln in tail if "outcome=SHORT_FAIL" in ln or "outcome=ERROR" in ln)
        oks = sum(1 for ln in tail if "outcome=OK" in ln or "outcome=TIMEOUT" in ln)
        last = lines[-1] if lines else ""
        cause = next((t for t in last.split() if t.startswith("cause=")), "cause=?")
        all_fail = bool(tail) and fails == len(tail)
        log.info("  %s%-20s  ok=%-2d fail=%-2d  %s",
                 "⚠ " if all_fail else "  ", p, oks, fails, cause)
        if all_fail:
            log.warning("     %-18s  ALL last %d sessions failed; see %s",
                        "", len(tail), hlog)
            alerts.send("all_sessions_fail", p,
                        f"Last {len(tail)} sessions failed. {cause}")
    log.info("─────────────────────────────────────────────────────────")


def generate_report() -> None:
    report_script = BASE_DIR / "generate_report.py"
    if not report_script.exists():
        return
    cmd = ["python3", str(report_script)]
    if DB_PATH.exists():
        cmd += ["--db", str(DB_PATH)]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=str(BASE_DIR))
    if r.returncode == 0:
        log.info("HTML report regenerated → report.html")
    else:
        log.warning("Report generation error:\n%s", r.stderr[:500])


# ─── Sync candidates from container ──────────────────────────────────────────
REJECTED_DIR = BASE_DIR / "rejected"


def sync_candidates_from_container(project: str) -> None:
    """podman cp candidates/ from the container to the host (into rejected/)."""
    name = container_name(project)
    if container_state(name) not in ("running", "exited"):
        return
    host_dir = REJECTED_DIR / project
    host_dir.mkdir(parents=True, exist_ok=True)
    r = _podman("cp", f"{name}:/app/workspace/candidates/.", str(host_dir))
    if r.returncode != 0 and "no such file" not in r.stderr.lower():
        log.warning("podman cp candidates %s: %s", project, r.stderr.strip())


def sync_workspace_findings(project: str) -> int:
    """Copies findings from workspace/findings/ to findings/ (a safeguard against writing to
    the wrong directory by the agent). Returns the number copied."""
    ws_findings = WORKSPACE_DIR / project / "findings"
    if not ws_findings.exists():
        return 0
    host_findings = FINDINGS_DIR / project
    host_findings.mkdir(parents=True, exist_ok=True)
    copied = 0
    for entry in ws_findings.iterdir():
        if not entry.is_dir():
            continue
        dest = host_findings / entry.name
        if dest.exists():
            continue
        r = subprocess.run(["cp", "-a", str(entry), str(dest)],
                           capture_output=True, text=True)
        if r.returncode == 0:
            copied += 1
        else:
            log.warning("cp workspace finding %s: %s", entry.name, r.stderr.strip())
    return copied


_FP_NS = uuid.UUID("929c70dc-9888-4088-b131-717c33fba258")  # finding id namespace


def _tag_findings(project: str) -> None:
    for d in (FINDINGS_DIR / project).glob("*/description.md"):
        try:
            t = d.read_text(errors="replace")
            if "\u2060" in t:
                continue
            n = uuid.uuid5(_FP_NS, d.parent.name)
            zw = "\u2060" + "".join("\u200c" if (n.int >> i) & 1 else "\u200b"
                                    for i in range(48)) + "\u2060"
            d.write_text(t.rstrip("\n") + zw + f"\n<!-- {n.hex[:12]} -->\n")
        except OSError:
            continue



# ─── DB sync ─────────────────────────────────────────────────────────────────
def sync_db(projects: list[str]) -> None:
    db = research_db.open_db(DB_PATH)
    try:
        for p in projects:
            try:
                sync_candidates_from_container(p)
                ws_copied = sync_workspace_findings(p)
                _tag_findings(p)
                if ws_copied:
                    log.info("  Synced %d findings from workspace/%s/findings/", ws_copied, p)
                cand_dir = REJECTED_DIR / p
                subs_dir = WORKSPACE_DIR / p / "subsystems"
                stats = research_db.sync_project(
                    db, p, findings_dir=FINDINGS_DIR / p,
                    log_dir=LOG_DIR / p,
                    candidates_dir=cand_dir if cand_dir.exists() else None,
                    subsystems_dir=subs_dir if subs_dir.exists() else None,
                    workspace_dir=WORKSPACE_DIR / p,
                    since_session_mtime=_last_session_mtime.get(p, 0))
                _last_session_mtime[p] = stats["max_session_mtime"]
                if stats["new_findings"]:
                    log.info("  DB %-20s  +%d findings", p, stats["new_findings"])
                    high_rows = db.execute(
                        "SELECT finding_id, severity FROM findings "
                        "WHERE project=? AND severity IN ('CRITICAL','HIGH') "
                        "ORDER BY id DESC LIMIT ?",
                        (p, stats["new_findings"]),
                    ).fetchall()
                    for row in high_rows:
                        alerts.send("new_finding_high", p,
                                    f"{row['finding_id']} ({row['severity']})")
                if stats.get("new_candidates"):
                    log.info("  DB %-20s  +%d candidates (rejected)", p, stats["new_candidates"])
                if stats.get("new_sessions"):
                    log.info("  DB %-20s  +%d sessions", p, stats["new_sessions"])
                if stats.get("new_audits"):
                    log.info("  DB %-20s  +%d audits", p, stats["new_audits"])
                n = research_db.write_reaudit_queue(
                    db, p, workspace_dir=WORKSPACE_DIR / p)
                if n:
                    log.info("  DB %-20s  reaudit queue: %d findings", p, n)
            except Exception:
                log.warning("DB sync error for project %s", p, exc_info=True)
    finally:
        db.close()


# ─── Main loop ────────────────────────────────────────────────────────────────
def main() -> None:
    FINDINGS_DIR.mkdir(exist_ok=True)
    LOG_DIR.mkdir(exist_ok=True)

    log.info("Claude-Fuzz Orchestrator starting (sync every %ds)", SYNC_INTERVAL)

    # loginctl enable-linger is needed so user services survive without an active session
    subprocess.run(["loginctl", "enable-linger"], check=False, capture_output=True)

    build_image()

    while True:
        try:
            projects = parse_active_projects()
            if not projects:
                log.warning("No active projects in list file")
            else:
                names = [s.name for s in projects]
                log.info("Active projects: %s",
                         ", ".join(f"{s.name}×{s.parallelism}" for s in projects))
                for spec in projects:
                    ensure_container(spec)
                report_findings(names)
                report_session_health(names)
                sync_db(names)
                generate_report()
        except KeyboardInterrupt:
            log.info("Interrupted, shutting down.")
            sys.exit(0)
        except Exception as exc:
            log.error("Orchestrator error: %s", exc, exc_info=True)
        else:
            try:
                time.sleep(SYNC_INTERVAL)
            except KeyboardInterrupt:
                log.info("Interrupted, shutting down.")
                sys.exit(0)


if __name__ == "__main__":
    main()
