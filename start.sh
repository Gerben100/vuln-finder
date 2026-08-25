#!/usr/bin/env bash
#
# start.sh — brings up the hantis-ai project.
#
# Launches orchestrator.py in the background (survives session exit thanks to linger).
# The orchestrator itself:
#   • builds the claude-fuzz:latest image;
#   • reads list and for each active project brings up/recreates a container;
#   • every 600 s it re-creates crashed containers and regenerates report.html.
#
# Usage:
#   ./start.sh            # run in the background (default)
#   ./start.sh -f         # run in the current terminal (foreground, logs to screen)
#
set -uo pipefail

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"

# Single config: all configurable knobs — see config.env. We export into
# the environment, so that orchestrator.py and (via passthrough) instance.py pick them up.
CONFIG_FILE="$BASE_DIR/config.env"
if [ -f "$CONFIG_FILE" ]; then
    set -a; . "$CONFIG_FILE"; set +a
fi

LOG_DIR="$BASE_DIR/log"
ORCH_LOG="$LOG_DIR/orchestrator.log"
FOREGROUND=0
[ "${1:-}" = "-f" ] && FOREGROUND=1

log() { printf '  %s\n' "$*"; }

# ─── Environment checks ───────────────────────────────────────────────────────
command -v podman >/dev/null 2>&1 || { echo "podman not found"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 not found"; exit 1; }

if [ ! -d "$HOME/.claude" ]; then
    echo "⚠ $HOME/.claude not found — log in to your subscription first: claude login"
    exit 1
fi

# ─── Don't launch a second orchestrator ─────────────────────────────────────────
if pgrep -u "$(id -u)" -f 'python3.*orchestrator\.py' >/dev/null 2>&1; then
    echo "orchestrator is already running:"
    pgrep -u "$(id -u)" -af 'python3.*orchestrator\.py' | sed 's/^/  /'
    echo "Stop it first:  ./stop.sh"
    exit 1
fi

# user services/processes must live without an active session
loginctl enable-linger >/dev/null 2>&1 || true
mkdir -p "$LOG_DIR"

# ─── Show what will be brought up ──────────────────────────────────────────────
printf '\n=== active projects from list ===\n'
grep -E '^\s*active:' "$BASE_DIR/list" 2>/dev/null | sed -E 's/^\s*active:\s*/  • /' \
    || log "(no active projects in list — containers won't come up)"

# ─── Launch ───────────────────────────────────────────────────────────────────
if [ "$FOREGROUND" -eq 1 ]; then
    printf '\nStarting orchestrator in the current terminal (Ctrl-C to stop the loop)...\n\n'
    exec python3 "$BASE_DIR/orchestrator.py"
fi

printf '\nStarting orchestrator in the background...\n'
# setsid + nohup → the process is detached from the terminal and survives session exit
setsid nohup python3 -u "$BASE_DIR/orchestrator.py" >>"$ORCH_LOG" 2>&1 < /dev/null &
sleep 2

pid="$(pgrep -u "$(id -u)" -f 'python3.*orchestrator\.py' | head -n1)"
if [ -n "${pid:-}" ]; then
    log "orchestrator started, PID $pid"
    log "log:    tail -f $ORCH_LOG"
    log "stop:   $BASE_DIR/stop.sh"
    printf '\nThe first cycle builds the image (podman build) — this may take several minutes.\n'
    printf 'Containers will appear after the build:  podman ps\n'
else
    echo "⚠ orchestrator did not come up — see $ORCH_LOG"
    exit 1
fi
