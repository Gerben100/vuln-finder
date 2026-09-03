#!/usr/bin/env bash
# Skeleton of a self-contained repro. Copy it into the finding folder and fill in <...>.
# Requirements — see references/repro-requirements.md (items a–e).
set -uo pipefail

# (a) we locate our own files relative to the script, the working directory is next to the script
# (not in /tmp — it may be mounted noexec)
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d -p "$HERE")"
trap 'rm -rf "$WORK"' EXIT

# (e) explicit, portable dependencies + clear checks
CC=${CC:-clang}
command -v git >/dev/null || { echo "need git" >&2; exit 1; }
command -v "$CC" >/dev/null || { echo "need compiler $CC" >&2; exit 1; }

echo "[*] Expected crash: <briefly: error type and where>"

# (b) we download the upstream sources ourselves at the exact commit of the development branch (HEAD).
# We check clone success EXPLICITLY — don't wrap clone in a pipe/`|| true`.
REPO="<git-repository>"
COMMIT="<HEAD-commit-of-the-development-branch>"
git clone "$REPO" "$WORK/src" || { echo "git clone failed" >&2; exit 1; }
[ -d "$WORK/src/.git" ] || { echo "no $WORK/src/.git — clone did not happen" >&2; exit 1; }
git -C "$WORK/src" checkout "$COMMIT" || { echo "checkout $COMMIT failed" >&2; exit 1; }

cd "$WORK/src"

# If the project is built with autotools (./configure) — git checkout gives all
# files the same mtime, and make may decide that configure.ac is "newer"
# configure, and try to regenerate it via autoconf (which may
# be present on a clean host). If configure is already tracked in git — just
# fix the mtime order without invoking autotools:
#   touch aclocal.m4 config.h.in configure.ac 2>/dev/null; sleep 1; touch configure

# (c) we build the PROJECT (not an isolated function) from sources. For old
# C code, add -Wno-implicit-function-declaration -Wno-implicit-int (clang>=16).
# Sanitizer (-fsanitize=address,undefined) — default, if it fits within
# a reasonable time; if it's impractically slow at the needed input size
# (superlinear ASan overhead on large buffers/realloc) — build WITHOUT
# sanitizers (plain -O2) and count on a clean crash on a signal.
# Don't silence the build log into /dev/null, check that the binary was actually created.
CC="$CC" CFLAGS="-g -O1 -fsanitize=address,undefined" ./configure <needed-flags> >configure.log 2>&1 \
    || { echo "configure failed:" >&2; tail -20 configure.log >&2; exit 1; }
make -j"$(nproc 2>/dev/null || echo 2)" <needed-target> >build.log 2>&1 \
    || { echo "build failed:" >&2; tail -40 build.log >&2; exit 1; }
BIN="$WORK/src/<binary>"
[ -x "$BIN" ] || { echo "build produced no binary" >&2; exit 1; }

# (d) A crash via the project's REAL command/API. FORBIDDEN: #include of a source
# of the project, hand-written stub/mock host/framework functions instead of their real
# implementation, a direct call of an internal function from your own main(), manually
# assembled input structures/state. If the bug is in code that is invoked
# only by something else (a library, a plugin, a kernel module, a framework callback) —
# build and invoke via the PUBLIC API/protocol of the real host (see
# repro-requirements.md, "How to find the real interface"). The PoC — from the
# the finding folder or generated right here in "$WORK".
"$BIN" <real-attacker-arguments> "$HERE/poc.bin"
STATUS=$?
if [ "$STATUS" -ge 128 ]; then
    echo "[+] Crash by signal (exit $STATUS) — confirmed"
    exit 0
else
    echo "[!] Expected a crash by signal, got exit $STATUS" >&2
    exit 1
fi
