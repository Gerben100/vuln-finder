#!/usr/bin/env bash
# Skeleton of a self-contained repro. Copy it into the finding folder and fill in <...>.
# Requirements — see references/repro-requirements.md (items a–e).
set -euo pipefail

# (a) we locate our own files relative to the script, the working directory is in a temp folder
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# (e) explicit, portable dependencies + clear checks
CC=${CC:-clang}
command -v git >/dev/null || { echo "need git" >&2; exit 1; }
command -v "$CC" >/dev/null || { echo "need compiler $CC" >&2; exit 1; }

echo "[*] Expected crash: <briefly: ASAN/UBSAN error type and where>"

# (b) we download the upstream sources ourselves at an exact commit
REPO="<git-repository>"
COMMIT="<exact-commit>"
git clone "$REPO" "$WORK/src"
git -C "$WORK/src" checkout "$COMMIT"

# (c) we build the target FROM SOURCES; we take fuzztarget.c from the finding folder
cd "$WORK/src"
# <if needed: ./configure / make the required object files>
"$CC" -g -fno-omit-frame-pointer -O1 -fsanitize=address,undefined \
    "$HERE/fuzztarget.c" <needed-sources-or-objects> \
    -I. <needed-include-paths> \
    -o "$WORK/fuzztarget"

# (d) we run a real input through the real code path
# we take the PoC file from the finding folder or generate it right here in "$WORK"
"$WORK/fuzztarget" "$HERE/poc.bin"
