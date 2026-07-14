#!/bin/sh
set -e

DEPS=/app/deps.list

if [ -s "$DEPS" ]; then
    echo "[entrypoint] Installing project deps..."
    apt-get update -q

    # Download packages without installing (apt-get -d), then install via rpm.
    # we exclude filesystem-*.rpm — its %pretrans requires hier-convert (doesn't work on union FS).
    grep -v '^\s*#\|^\s*$' "$DEPS" | xargs apt-get install -y -d

    RPMS=$(find /var/cache/apt/archives -name "*.rpm" ! -name "filesystem-*.rpm" 2>/dev/null)
    if [ -n "$RPMS" ]; then
        # shellcheck disable=SC2086
        rpm -Uvh --noscripts --nodeps $RPMS 2>&1 | grep -v "^Preparing\|###\|^warning" || true
    fi

    apt-get clean
    rm -rf /var/lib/apt/lists && mkdir -p /var/lib/apt/lists/partial
    echo "[entrypoint] Deps installed."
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

# Skills (audit methodology) from the read-only mount → into workspace/.claude/skills,
# from where Claude Code picks them up (HOME=/app/workspace). Rebuilt on
# each container start, so editing skills on the host = podman restart.
if [ -d /app/skills ]; then
    mkdir -p /app/workspace/.claude/skills
    cp -a /app/skills/. /app/workspace/.claude/skills/
    echo "[entrypoint] Skills copied to workspace."
fi

chown -R 1000:1000 /app/workspace/.claude 2>/dev/null || true

# We switch to the non-root user: --dangerously-skip-permissions is forbidden as root
exec setpriv --reuid=1000 --regid=1000 --clear-groups python3 /app/instance.py
