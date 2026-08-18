# Requirements for `repro.sh`

`repro.sh` — a SELF-CONTAINED reproduction script that works on any clean
on the host from an ordinary unprivileged user (no root, no artifacts
of the container).

**(a) No hardcoded paths.** Do NOT hardcode paths like `/app/workspace`. The working
create the directory via `mktemp -d`, and locate your own files relative to the script:

```sh
HERE="$(cd "$(dirname "$0")" && pwd)"
```

**(b) The script downloads the upstream sources ITSELF via git.** `git clone <repository>`
and `git checkout <exact commit>` on which the bug reproduces — this is the **current
commit of the upstream development branch** (the one on which you ran the audit). The same commit
specify in `description.md` and `code_location.txt`.

- **Do NOT download release tarballs** (`curl .../foo-X.Y.tar.gz`) and do not build from old
  released versions — only `git clone` + `git checkout <HEAD commit>`.
- The bug must reproduce exactly on this commit; those already fixed upstream
  don't file bugs (see the «Novelty check» section in SKILL.md).
- **Check cloning success explicitly.** Do NOT wrap `git clone` in a pipe with
  a filter and `|| true` — this way a clone error (hosting unavailable, requires
  auth, no such ref) gets swallowed, and the script fails obscurely at the next
  step. Do it like this:

  ```sh
  git clone --depth=1 <repository> "$WORK/src" || { echo "git clone failed" >&2; exit 1; }
  [ -d "$WORK/src/.git" ] || { echo "no $WORK/src/.git — clone did not happen" >&2; exit 1; }
  git -C "$WORK/src" checkout <commit>      || { echo "checkout failed" >&2; exit 1; }
  ```

**(c) The target is built FROM SOURCES inside the script.** All auxiliary files
(`fuzztarget.c`, mock/stubs, headers, PoC input) keep INSIDE the finding folder or
generate directly in the script. Do NOT reference files outside the finding's folder or outside
the cloned tree.

**(d) A crash on a real input via the project's REAL command.** Reproduce the crash
on real user/attacker input (a PoC file from the finding's folder or
generated in the script), exercising the real code path so the sanitizer produces
exactly that crash.

- **Run the built binary through its real interface** — the very command
  or API that the attacker uses in the threat model (e.g. `bash -c 'printf
  "%b" "$v"'`, `bash -c 'echo -e "$v"'`, a real CLI flag, a real HTTP request).
  **Do NOT write a self-written C driver that calls the internal function directly**
  (`ansicstr(buf, len, ...)` bypassing `printf`/`echo`) — this tests the function in
  a vacuum, and does not confirm that the bug is really reachable through the path by which
  the attacker will go. A crash through the real command is the only thing that confirms
  the finding; a separate auxiliary driver is not required and not needed if
  the real command crashes anyway.

- **Forbidden patterns (hard ban, not a recommendation).** A finding with such a
  `repro.sh`/`fuzztarget.c` **is not accepted**, even if the sanitizer fired:
  - `#include "path/to/module/source.c"` — direct inclusion of the project's source,
    to gain access to `static` functions bypassing the public API;
  - one's own `stub`/`mock` implementations of functions that in production are provided by
    the caller (framework, kernel, host process, a library one level up) —
    instead of their real implementation — just to link and call
    the internal entry point directly;
  - a direct call to the function found in `code_location.txt` from one's own
    `main()`, if in production this function is called only through an intermediate
    layer (dispatcher, protocol handler, VFS, callback mechanism, etc.) —
    even if formally it's a public function, not `static`/internal;
  - manual construction of input structures/state in memory (`memset(buf, 0xAA,
    ...)`, manually set struct fields) instead of obtaining this
    the state through a real call path of the program.

- **How to find the real interface if the bug is not in a standalone binary but in
  code that is called only by something else** (a library, plugin, module
  of the kernel, a protocol handler, a framework callback, etc.) — such code by itself
  does not run by itself, it's invoked by a host process/host program. «The real
  interface» in this case is the **host's public API/protocol**, not the internal
  the symbols of the found code:
  - If the host is realistic to build (open source, a lightweight build) —
    build the **real** host and reach the bug through its public API/protocol,
    the way real calling code does in production. Don't substitute the host
    self-written stubs — link/build with its real implementation.
  - If you run the entire real program that uses this code in
    production (a daemon, a CLI utility, a real protocol client), practical —
    this confirms the finding even more strongly; use that option if it does not
    will take an unreasonably long time.
  - If neither can be done in a reasonable time — **don't file** the finding
    as confirmed; you may record it as a hypothesis in `progress.md`
    («presumably vulnerable, not confirmed through a real call path»), but
    not to create `/app/findings/<id>/`.
- **Sanitizer (ASan/UBSan) — by default, but not at any cost.** Build with
  `-fsanitize=address,undefined`, if this fits within a reasonable time. But if
  a full run of the real command under a sanitizer is impractically slow (e.g.
  the trigger requires hundreds of megabytes of input, while ASan gives superlinear overhead on
  large buffers/realloc — that's what happened with BASH003: 10 MB already took more than a minute,
  512 MB threatened to take hours) — build WITHOUT sanitizers (plain `-O2`) and run the same
  the real command. Expect a clean signal crash (`Segmentation fault`,
  exit 128+11, etc.) — this is SUFFICIENT confirmation of the bug. Do NOT confuse a crash by
  by a signal with `Killed` (OOM, SIGKILL) or a timeout — if you got them instead of
  a signal crash, that's not confirmation, keep investigating.
- Into `asan.log` put the output of **exactly the run** actually produced by the current
  `repro.sh` — if it's a plain build with a signal crash, `asan.log` receives this
  output (not a fabricated ASan report).

**(e) Explicit and portable dependencies.** `CC=${CC:-clang}`, flags
`-fsanitize=address,undefined -g`. At the start, check for `git` and the compiler
and fail cleanly with a message if something is missing. Print which crash is expected, and
end with a real ASAN/UBSAN crash.

- **Build on a modern compiler.** Clang ≥ 16 treats implicit function
  declaration and implicit int as an **error**, so the old upstream C code
  (e.g. the bundled termcap in bash) doesn't build without flags. Add
  `-Wno-implicit-function-declaration -Wno-implicit-int` (or use the system
  the library instead of the bundled version), so the repro builds on fresh clang/gcc.
- **Do NOT rely on `autoconf`/`automake` on a clean host.** Projects with autotools
  usually keep the generated `configure` in git, but `git checkout` gives all
  the files roughly the same mtime, which makes `make` decide that `configure.ac`
  «newer» than `configure`, and tries to regenerate it via `autoconf` — which
  may not exist on a clean host. Check `git ls-files | grep -x configure`; if
  the file is tracked, fix the mtime order manually without invoking autotools:
  ```sh
  touch aclocal.m4 config.h.in configure.ac 2>/dev/null
  sleep 1
  touch configure
  ```
- **Do NOT silence build output to `/dev/null`.** You need to see a `configure`/`make` error.
  If you want a quiet build — write the log to a file and on failure print its tail:
  `make … >build.log 2>&1 || { tail -40 build.log; exit 1; }`.
- **After the build, check that the binary was actually created** (`[ -x "$BIN" ] || { echo
  "build produced no binary"; exit 1; }`), rather than relying on `make` having «seemingly
  passed».
- **Do not silence errors in pipes and `|| true`.** With `set -euo pipefail` a pipe
  `cmd | grep ... || true` hides the failure of `cmd`. If you need an output filter — preserve
  the command's return code (`cmd >log 2>&1 || { tail log; exit 1; }`), and don't swallow it.
  Each critical step (clone, checkout, configure, make, running the PoC) must either
  either succeed, or fail explicitly with a clear message.

## Mandatory self-check: run repro.sh from scratch

`repro.sh` without a successful run is not a finding. **Before creating/finalizing the folder
the finding, run the script yourself** in a clean temporary environment and make sure it
runs from start to finish:

0. **First check `repro.sh` and all embedded/attached C code for forbidden
   patterns from item (d)** — direct `#include`s of the project's sources, self-written
   stub/mock implementations of host-framework functions, a direct call to an internal function
   from its own `main()`, manually assembled input structures. If you find such a
   pattern — it's a self-written driver; rewrite the repro through a real public
   interface (see «How to find the real interface» above) **before** you continue
   the self-check. A finding with such a repro is not filed, even if steps 1–4 below
   are formally passed.
1. Run `bash repro.sh` from an empty directory (no artifacts of previous
   builds, only the files from the finding's folder).
2. Make sure the script **itself** clones, builds and **drives to a real
   of the crash through the project's real command** — not «halfway». The crash can be
   a sanitizer (ASan/UBSan) or a clean signal crash on a plain build
   (see item (d)) — both options are fine, if it's a report of the same bug.
   If the script fails at the build or doesn't reproduce the crash — fix it and run again.
   - The clone during self-check must **actually happen**. If
     `git clone` of upstream from the current environment fails (needs auth, proxy,
     no access to the hosting) — this must be resolved (working git access to the repository),
     otherwise the self-check can't be considered done, nor the finding ready.
3. Into `asan.log` put the output of **this exact** run of `repro.sh`, not some
   a different, successful manually assembled build. asan.log and repro.sh must
   match each other.
4. Only when `repro.sh` reliably reproduces the crash on a clean run —
   the finding can be considered complete.
