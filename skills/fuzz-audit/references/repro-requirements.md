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

**(d) A crash on a real input.** Reproduce the crash on a real
user/attacker input (a PoC file from the finding's folder or generated
in the script), exercising the real code path so the sanitizer produces exactly that crash.

**(e) Explicit and portable dependencies.** `CC=${CC:-clang}`, flags
`-fsanitize=address,undefined -g`. At the start, check for `git` and the compiler
and fail cleanly with a message if something is missing. Print which crash is expected, and
end with a real ASAN/UBSAN crash.

- **Build on a modern compiler.** Clang ≥ 16 treats implicit function
  declaration and implicit int as an **error**, so the old upstream C code
  (e.g. the bundled termcap in bash) doesn't build without flags. Add
  `-Wno-implicit-function-declaration -Wno-implicit-int` (or use the system
  the library instead of the bundled version), so the repro builds on fresh clang/gcc.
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

1. Run `bash repro.sh` from an empty directory (no artifacts of previous
   builds, only the files from the finding's folder).
2. Make sure the script **itself** clones, builds and **drives to a real
   ASAN/UBSAN crash** — not «halfway». If it fails at the build or does not
   reproduces the crash — fix the script and run it again.
   - The clone during self-check must **actually happen**. If
     `git clone` of upstream from the current environment fails (needs auth, proxy,
     no access to the hosting) — this must be resolved (working git access to the repository),
     otherwise the self-check can't be considered done, nor the finding ready.
3. Into `asan.log` put the output of **this exact** run of `repro.sh`, not some
   a different, successful manually assembled build. asan.log and repro.sh must
   match each other.
4. Only when `repro.sh` reliably reproduces the crash on a clean run —
   the finding can be considered complete.
