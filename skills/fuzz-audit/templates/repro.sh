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

# (b) we download the upstream sources ourselves at the exact commit of the development branch (HEAD).
# We check clone success EXPLICITLY — don't wrap clone in a pipe/`|| true`.
REPO="<git-repository>"
COMMIT="<HEAD-commit-of-the-development-branch>"
git clone "$REPO" "$WORK/src" || { echo "git clone failed" >&2; exit 1; }
[ -d "$WORK/src/.git" ] || { echo "no $WORK/src/.git — clone did not happen" >&2; exit 1; }
git -C "$WORK/src" checkout "$COMMIT" || { echo "checkout $COMMIT failed" >&2; exit 1; }

# (c) we build the target FROM SOURCES; we take fuzztarget.c from the finding folder.
# For old C code, add -Wno-implicit-function-declaration -Wno-implicit-int
# (clang >=16), don't silence the build log into /dev/null, check that the binary was created.
cd "$WORK/src"
# <if needed: ./configure / make the required object files — with return-code checking>
"$CC" -g -fno-omit-frame-pointer -O1 -fsanitize=address,undefined \
    "$HERE/fuzztarget.c" <needed-sources-or-objects> \
    -I. <needed-include-paths> \
    -o "$WORK/fuzztarget" || { echo "build failed" >&2; exit 1; }
[ -x "$WORK/fuzztarget" ] || { echo "build produced no binary" >&2; exit 1; }

# (d) we run a real input through the real code path
# we take the PoC file from the finding folder or generate it right here in "$WORK"
"$WORK/fuzztarget" "$HERE/poc.bin"
