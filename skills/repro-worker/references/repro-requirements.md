# Requirements for `repro.sh` / `poc.sh`

A self-contained script that runs in the container as the user `fuzzer`.
Applies to both `repro.sh` (memory-safety) and `poc.sh` (logical findings).
Template — [../templates/repro.sh](../templates/repro.sh).

## (a) No hardcoded paths

Working directory — `mktemp -d`. Own files — relative to the script:
```sh
HERE="$(cd "$(dirname "$0")" && pwd)"
```

## (b) It downloads the sources itself

`git clone` + `git checkout <exact HEAD commit of the development branch>`. Not a tarball,
not old versions. Check success explicitly — not `|| true`, not a pipe:
```sh
git clone --depth=1 <repo> "$WORK/src" || { echo "git clone failed" >&2; exit 1; }
git -C "$WORK/src" checkout <commit>   || { echo "checkout failed" >&2; exit 1; }
```

## (c) Built from sources inside the script

Auxiliary files (`fuzztarget.c`, PoC) — in the finding folder or generate
in the script. Do not reference files outside the folder or outside the cloned tree.

## (d) Effect via the real interface

**Memory-safety**: a crash via the project's real command/API (ASAN or a signal).
**Logical**: observable effect (file outside the sandbox, thread hung, memory grew)
through the project's real daemon/CLI/API. Not a self-written driver.

**Forbidden patterns** (the finding is not accepted):
- `#include "path/to/source.c"` — including the source to access `static`
- Self-written stubs/mocks instead of the real host/framework implementations
- A direct call to an internal function from your own `main()`, bypassing the dispatcher/protocol
- Manually constructing input structures in memory instead of the real call path
- Changing types/casts: the standalone **must** use the same types and
  `#define` as upstream (C11 §6.3.1.8)

**If the bug is in a library/plugin/module** — build the real host and reach it via
its public API. If you can't — don't file it, record the hypothesis in `progress.md`.

The sanitizer (`-fsanitize=address,undefined`) — by default. Impractical
slow → plain build (`-O2`), expect a crash on signal (not Killed/OOM).

## (e) Dependencies

Install the build dependencies for the project:
`sudo apt-get update && sudo apt-get install -y <packages>`.
`CC=${CC:-clang}`, check `git`/compiler at the start. Autotools mtime fix:
```sh
touch aclocal.m4 config.h.in configure.ac 2>/dev/null; sleep 1; touch configure
```
Do not silence the build log to `/dev/null`. Check that the binary is created. `set -euo pipefail`.

## Self-check (mandatory)

Before submitting, run `bash repro.sh` (or `bash poc.sh`) from an empty directory.
The script must clone, build, and drive to the effect by itself. Did not reproduce
— fix it and repeat. `asan.log` / `evidence.log` — from **exactly this** run.
