#!/usr/bin/env bash
# Skeleton of a self-contained repro. Requirements — references/repro-requirements.md.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d -p "$HERE")"
trap 'rm -rf "$WORK"' EXIT

CC=${CC:-clang}
command -v git >/dev/null || { echo "need git" >&2; exit 1; }
command -v "$CC" >/dev/null || { echo "need $CC" >&2; exit 1; }

echo "[*] Expected crash: <briefly>"

REPO="<git-repository>"
COMMIT="<HEAD-commit>"
git clone "$REPO" "$WORK/src" || { echo "git clone failed" >&2; exit 1; }
git -C "$WORK/src" checkout "$COMMIT" || { echo "checkout failed" >&2; exit 1; }
cd "$WORK/src"

CC="$CC" CFLAGS="-g -O1 -fsanitize=address,undefined" \
  ./configure <flags> >configure.log 2>&1 \
  || { echo "configure:" >&2; tail -20 configure.log >&2; exit 1; }
make -j"$(nproc 2>/dev/null || echo 2)" <target> >build.log 2>&1 \
  || { echo "build:" >&2; tail -40 build.log >&2; exit 1; }
BIN="$WORK/src/<binary>"
[ -x "$BIN" ] || { echo "no binary" >&2; exit 1; }

"$BIN" <arguments> "$HERE/poc.bin"
STATUS=$?
[ "$STATUS" -ge 128 ] && echo "[+] Crash (exit $STATUS)" && exit 0
echo "[!] Expected a crash, exit $STATUS" >&2; exit 1
