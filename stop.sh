#!/usr/bin/env bash
#
# stop.sh — gracefully and completely stops the hantis-ai project.
#
#   • silences the orchestrator (so it doesn't recreate the containers via SYNC_INTERVAL);
#   • stops all cfuzz-* containers;
#   • does NOT touch the data (findings/ log/ workspace/) — it's in host volumes and survives everything;
#   • the image, quadlet units and deps stay in place → the project is easy to bring back up
#     (`python3 orchestrator.py`  or  `podman start cfuzz-<project>`).
#
# Why `podman stop` is not enough:
#   crun stores runtime state in tmpfs (/tmp/.private/.../crun/), which here
#   is periodically cleaned. Then podman loses control of the container and returns
#   "operation not permitted", although the fuzzer processes under subuid are still running.
#   Therefore there's a fallback: enter the container's user namespace (`nsenter -U`, staying
#   in the host pid namespace, to bypass init's immunity to signals) and kill the tree
#   of processes by host PID. Matching goes by the user-namespace inode of a specific
#   of the container, so foreign processes (including your interactive claude session)
#   are NEVER touched.
#
set -uo pipefail

log()  { printf '  %s\n' "$*"; }
head() { printf '\n=== %s ===\n' "$*"; }

# ─── 1. Stop orchestrator ───────────────────────────────────────────────
head "orchestrator"
if pkill -u "$(id -u)" -f 'python3.*orchestrator\.py'; then
    log "orchestrator received SIGTERM"
    sleep 2
    pkill -9 -u "$(id -u)" -f 'python3.*orchestrator\.py' 2>/dev/null \
        && log "finished off with SIGKILL" || log "stopped"
else
    log "not running — skipping"
fi

# ─── Helper: kill all processes of a single container by its user namespace ───────
# Argument: the host PID of any live container process (usually the container's init).
nuke_userns_tree() {
    local anchor="$1"
    [ -e "/proc/$anchor/ns/user" ] || { log "no /proc/$anchor — nothing to kill"; return 1; }

    local target_uns
    target_uns="$(readlink "/proc/$anchor/ns/user" 2>/dev/null)" || return 1

    # Collect the host-PIDs of all processes living in THIS same user-namespace.
    # Each container has its own namespace → other containers and the host are not affected.
    local pids=() p pid
    for p in /proc/[0-9]*; do
        pid="${p#/proc/}"
        [ "$(readlink "$p/ns/user" 2>/dev/null)" = "$target_uns" ] && pids+=("$pid")
    done
    [ "${#pids[@]}" -eq 0 ] && { log "no processes found in namespace"; return 0; }

    log "killing ${#pids[@]} processes of namespace $target_uns"
    # In one call: nsenter makes us root inside the container's userns, but we
    # we stay in the host pid-namespace → SIGKILL reaches even the container's init.
    nsenter -t "$anchor" -U -- /bin/kill -9 "${pids[@]}" 2>/dev/null || true
}

# ─── Helper: find the host PID of the container's init ─────────────────────────────────
container_init_pid() {
    local name="$1" pid conmon
    # (a) normally — from podman (works as long as the podman DB record is intact)
    pid="$(podman inspect -f '{{.State.Pid}}' "$name" 2>/dev/null)"
    if [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] && [ -e "/proc/$pid" ]; then
        echo "$pid"; return 0
    fi
    # (b) fallback — via the conmon monitor (its cmdline has "-n <name>")
    conmon="$(pgrep -u "$(id -u)" -f "conmon .*-n $name( |\$)" 2>/dev/null | head -n1)"
    if [ -n "${conmon:-}" ]; then
        pid="$(pgrep -P "$conmon" 2>/dev/null | head -n1)"
        [ -n "${pid:-}" ] && { echo "$pid"; return 0; }
    fi
    return 1
}

# ─── 2. Stop cfuzz-* containers ─────────────────────────────────────────
head "containers"
mapfile -t CONTAINERS < <(podman ps --filter "name=cfuzz-" --filter "status=running" --format '{{.Names}}' 2>/dev/null)

if [ "${#CONTAINERS[@]}" -eq 0 ]; then
    log "no running cfuzz-* containers"
else
    for name in "${CONTAINERS[@]}"; do
        log "→ $name"

        # we record the init's host PID BEFORE the stop attempt (podman may forget it later)
        init_pid="$(container_init_pid "$name" || true)"

        # (a) normal stop: podman stop sends SIGTERM → waits → SIGKILL
        #     from the host, where the container's init is NOT immune → kills the whole tree
        #     (instance.py, claude, workers)
        podman stop -t 10 "$name" >/dev/null 2>&1

        state="$(podman inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo gone)"
        if [ "$state" = "exited" ] || [ "$state" = "gone" ]; then
            log "   stopped normally (state=$state)"
            continue
        fi

        # (b) fallback: podman failed (usually crun state is lost)
        log "   podman failed (state=$state) → fallback via nsenter"
        [ -z "${init_pid:-}" ] && init_pid="$(container_init_pid "$name" || true)"
        if [ -n "${init_pid:-}" ]; then
            nuke_userns_tree "$init_pid"
            sleep 2
        else
            log "   init PID not found — processes may already be dead"
        fi

        # Processes are dead — now podman lets us remove the «stuck» container.
        # rm is safe: all data is in host volumes. Orchestrator on the next
        # run will recreate the container (`podman run`).
        podman rm -f "$name" >/dev/null 2>&1 \
            && log "   container removed (will be recreated on next start)" \
            || log "   podman rm not needed/failed — check manually"
    done
fi

# ─── 3. Final check ─────────────────────────────────────────────────────
head "check"
log "containers:"
podman ps -a --filter "name=cfuzz-" --format '   {{.Names}}\t{{.Status}}' 2>/dev/null | grep . || log "   none"

leftover="$(ps -eo pid,cmd 2>/dev/null | grep -E 'orchestrator\.py|/app/instance\.py|fuzz_[a-z0-9]+_asan|claude.*fuzz-lead' | grep -v grep || true)"
log "live project processes:"
if [ -n "$leftover" ]; then
    printf '%s\n' "$leftover" | sed 's/^/   ⚠ /'
else
    log "   no"
fi

printf '\nProject hantis-ai stopped. Data saved (findings/ log/ workspace/).\n'
printf 'Start again:  python3 %s/orchestrator.py\n' "$(cd "$(dirname "$0")" && pwd)"
