# Requirements for `repro.sh`

`repro.sh` — a SELF-CONTAINED reproduction script that works on any clean
on the host from an ordinary unprivileged user (no root, no artifacts
of the container).

**(a) No hardcoded paths.** Do NOT hardcode paths like `/app/workspace`. The working
create the directory via `mktemp -d`, and locate your own files relative to the script:

```sh
HERE="$(cd "$(dirname "$0")" && pwd)"
```

**(b) The script downloads the upstream sources ITSELF.** `git clone <repository>` and
`git checkout <exact commit>` on which the bug reproduces. The same commit
specify in `description.md` and `code_location.txt`.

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
