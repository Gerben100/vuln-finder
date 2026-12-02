#!/bin/sh
set -e

DEPS=/app/deps.list

# The RPM DB can break after a kill -9 of the container (Berkeley DB recovery).
rm -f /var/lib/rpm/__db.* 2>/dev/null || true

if [ -s "$DEPS" ]; then
    echo "[entrypoint] Installing project deps..."
    timeout 120 apt-get update -q || echo "[entrypoint] apt-get update timed out, continuing with stale cache"

    # Download packages without installing (apt-get -d), then install via rpm.
    # we exclude filesystem-*.rpm — its %pretrans requires hier-convert (doesn't work on union FS).
    # If apt-get install -d failed (package not found with a stale cache) — skip,
    # deps are most likely already installed from the previous run.
    grep -v '^\s*#\|^\s*$' "$DEPS" | xargs apt-get install -y -d || echo "[entrypoint] apt-get install -d failed, deps may already be installed"

    RPMS=$(find /var/cache/apt/archives -name "*.rpm" ! -name "filesystem-*.rpm" 2>/dev/null)
    if [ -n "$RPMS" ]; then
        # shellcheck disable=SC2086
        rpm -Uvh --noscripts --nodeps $RPMS 2>&1 | grep -v "^Preparing\|###\|^warning" || true
    fi

    apt-get clean
    rm -rf /var/lib/apt/lists && mkdir -p /var/lib/apt/lists/partial

    # rpm --noscripts may pull in pam-config, which will register pam_tcb.so
    # into system-auth-local-only, but without scripts pam_tcb itself won't be installed.
    # Without working PAM, sudo breaks and the agent can't install dependencies.
    if [ -f /etc/pam.d/system-auth-local-only ] && \
       grep -q pam_tcb /etc/pam.d/system-auth-local-only 2>/dev/null && \
       [ ! -f /usr/lib64/security/pam_tcb.so ]; then
        cat > /etc/pam.d/system-auth-local-only <<'PAM'
#%PAM-1.0
auth		required	pam_permit.so
account		required	pam_permit.so
password	required	pam_deny.so
session		required	pam_permit.so
PAM
        echo "[entrypoint] Fixed PAM: pam_tcb missing, replaced with pam_permit."
    fi
    if [ -f /etc/pam.d/system-auth-common ] && \
       grep -q pam_mktemp /etc/pam.d/system-auth-common 2>/dev/null && \
       [ ! -f /usr/lib64/security/pam_mktemp.so ]; then
        sed -i '/pam_mktemp/d' /etc/pam.d/system-auth-common
        echo "[entrypoint] Fixed PAM: removed missing pam_mktemp."
    fi

    echo "[entrypoint] Deps installed."
fi

# Protection against a symlink attack: the agent could create .claude as a symlink in the persistent
# workspace. If it's a symlink — we delete and recreate it as a regular directory.
# Runs BEFORE copying credentials, so that writes only go to the real directory.
if [ -L /app/workspace/.claude ]; then
    echo "[entrypoint] SECURITY: .claude is a symlink — removing"
    rm -f /app/workspace/.claude
    mkdir -p /app/workspace/.claude
fi

# We pass the subscription credentials from the read-only mount into the workspace.
# We copy as root → the file is owned by root, but chmod 644 gives fuzzer read access.
# We don't modify the host file — only the copy in the named volume.
CREDS_SRC=/app/claude-auth/.credentials.json
CREDS_DST=/app/workspace/.claude/.credentials.json
if [ -f "$CREDS_SRC" ]; then
    mkdir -p /app/workspace/.claude
    cp "$CREDS_SRC" "$CREDS_DST"
    chmod 644 "$CREDS_DST"
    echo "[entrypoint] Credentials copied to workspace."
fi

# Copy settings if present
for f in settings.json settings.local.json; do
    [ -f "/app/claude-auth/$f" ] && cp "/app/claude-auth/$f" "/app/workspace/.claude/$f" && chmod 644 "/app/workspace/.claude/$f" || true
done

# Skills (fuzz-lead/mapper/fuzz-worker/repro-worker/skeptic) from the read-only mount → into
# workspace/.claude/skills, from which the single claude process of the lead
# (HOME=/app/workspace) picks them up. Rebuilt on every start
# of the container, so editing skills on the host = podman restart.
if [ -d /app/skills ]; then
    # rm before cp: the workspace is persistent, and cp -a does not remove vanished skills —
    # otherwise ones deleted on the host (fuzz-audit, verify-findings) would remain in the container.
    rm -rf /app/workspace/.claude/skills
    mkdir -p /app/workspace/.claude/skills
    cp -a /app/skills/. /app/workspace/.claude/skills/

    # Substitute the model aliases ($CLAUDE_MODEL_*) into fuzz-lead SKILL.md,
    # so the lead sees the concrete alias (opus/sonnet) right in the skill text.
    LEAD_SKILL=/app/workspace/.claude/skills/fuzz-lead/SKILL.md
    if [ -f "$LEAD_SKILL" ]; then
        sed -i \
            -e "s|\\\$CLAUDE_MODEL_MAPPER|${CLAUDE_MODEL_MAPPER}|g" \
            -e "s|\\\$CLAUDE_MODEL_WORKER|${CLAUDE_MODEL_WORKER}|g" \
            -e "s|\\\$CLAUDE_MODEL_REPRO|${CLAUDE_MODEL_REPRO}|g" \
            -e "s|\\\$CLAUDE_MODEL_SKEPTIC|${CLAUDE_MODEL_SKEPTIC}|g" \
            "$LEAD_SKILL"
        echo "[entrypoint] Model values substituted in fuzz-lead skill."
    fi

    echo "[entrypoint] Skills synced to workspace."
fi

# Agent definitions (mapper, repro-worker, skeptic) are passed via --agents
# flag in instance.py → claude CLI. The .claude/agents/ files are not needed.

chown -R 1000:1000 /app/workspace/.claude 2>/dev/null || true

# Cloning the project from an explicitly specified source (url=/commit= in list).
# If PROJECT_URL is set and the directory doesn't yet exist — we clone immediately,
# so that agents don't waste context searching for the repository.
# The local path /app/source-repo is a read-only bind-mount from the host.
REPO_DIR="/app/workspace/${PROJECT_NAME}"
if [ -n "${PROJECT_URL:-}" ] && [ ! -d "$REPO_DIR/.git" ]; then
    echo "[entrypoint] Cloning the project from $PROJECT_URL ..."
    git clone "$PROJECT_URL" "$REPO_DIR" || {
        echo "[entrypoint] ERROR: git clone failed" >&2
    }
fi
if [ -n "${PROJECT_COMMIT:-}" ] && [ -d "$REPO_DIR/.git" ]; then
    echo "[entrypoint] Checkout $PROJECT_COMMIT ..."
    git -C "$REPO_DIR" checkout "$PROJECT_COMMIT" 2>/dev/null || \
    { git -C "$REPO_DIR" fetch origin && git -C "$REPO_DIR" checkout "$PROJECT_COMMIT"; } || {
        echo "[entrypoint] ERROR: checkout $PROJECT_COMMIT failed" >&2
    }
fi
if [ -d "$REPO_DIR" ]; then
    chown -R 1000:1000 "$REPO_DIR" 2>/dev/null || true
fi

# We switch to the non-root user: --dangerously-skip-permissions is forbidden as root
exec setpriv --reuid=1000 --regid=1000 --init-groups python3 /app/instance.py
