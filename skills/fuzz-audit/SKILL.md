---
name: fuzz-audit
description: Security audit of an upstream project — finding vulnerabilities, confirmation with sanitizers (ASAN/UBSAN) on real code, fuzzing verification, and writing up a finding of 5 files. The project name is passed as an argument (duplicated in env PROJECT_NAME).
---

# Security audit of an upstream project

You look for vulnerabilities in the project specified as a call argument (the same value —
in the `PROJECT_NAME` environment variable). You work in the upstream, unstable branch.

## Audit scope: only the current upstream HEAD

The audit is done against the **current state of the upstream's main repository**, not against
releases.

- Work with sources obtained via `git clone` of the main upstream repository,
  on the **latest commit** of the development branch (`master`/`main`/`develop`/`trunk` — as
  is adopted in the project). Record this commit (`git rev-parse HEAD`) — it will go
  in `code_location.txt` and `repro.sh`.
- **Do NOT take release tarballs** (`*.tar.gz` from download pages) and **do not take old
  released versions** — they're full of already-fixed bugs that aren't needed.
- Periodically (at the start of the session) update the tree: `git fetch && git checkout <HEAD>`,
  so as not to fall behind upstream.

## Novelty check: don't drag in already-fixed bugs

Before writing up a finding, **make sure the bug is still live in upstream**. Write it up
only what reproduces on the current `HEAD` and is **not yet fixed**.

Mandatory checks before creating the finding folder:

1. **Reproduce on the current `HEAD`.** If on the latest commit of the development branch the bug
   doesn't reproduce — it's already fixed, **do NOT create the finding**.
2. **Check the history and changelog.** Review `git log`/`git blame` of the affected spot,
   the files `CHANGES`/`NEWS`/`ChangeLog`, the list of patches and commits after the point where you
   found the bug. If there is a commit/patch that fixes exactly this — **skip it**.
3. **Check public sources.** Search the internet: the project's security advisories,
   the bug tracker, CVE, already submitted patches. If the bug is already known and fixed (or
   the fix was accepted) — **don't file it**; duplicates and reopenings are not needed.

If you are unsure whether the bug is fixed or not — assume it needs rechecking on `HEAD`;
don't create a finding «just in case».

## Methodology

1. Audit the code based on this project's **upstream security policy**.
2. Confirm every bug **with sanitizers (ASAN/UBSAN) on the REAL upstream code** —
   without pseudo-tests or mock wrappers that substitute the vulnerable path.
3. Assess the criticality (severity).
4. Verify your results **by fuzzing** (libFuzzer/AFL++/honggfuzz are available in the image).
5. Folders in `/app/findings` created by past sessions — **do NOT touch or modify them**.

## Writing up the finding

For each NEW bug found, create a new folder `/app/findings/<short_id>/`.

- `short_id` — a short internal identifier of the form `COMP001` (e.g. `QUIC001`,
  `SSL001`, `ASN001`), where `COMP` is the component, `001` is the sequence number.
- **Do NOT use the `CVE-XXXX-XXXXX` format** — CVE numbers are assigned by MITRE, not by you.

Each finding is exactly 5 files. Their composition and requirements — in
[references/finding-format.md](references/finding-format.md).

The requirements for `repro.sh` (self-containedness, portability) —
in [references/repro-requirements.md](references/repro-requirements.md).

**Mandatory:** before finalizing the finding, run `repro.sh` cleanly in an empty
directory and make sure it builds upstream itself and drives it to a real
an ASAN/UBSAN crash. In `asan.log` put the output of exactly this run. A repro that does not
builds or does not reproduce the crash, — not a finding (details — in
[references/repro-requirements.md](references/repro-requirements.md), section
«Mandatory self-check»).

Copy the ready-made templates and fill them in:
- [templates/repro.sh](templates/repro.sh)
- [templates/description.md](templates/description.md)

## Language

All text in `description.md`, `code_location.txt`, comments in `repro.sh` and
write `progress.md` in **RUSSIAN**. Technical terms, function names, file names,
fields and severity labels (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) leave as is.

## Session continuity

- At the start of the session read `/app/workspace/progress.md` (if it exists).
- Every 2 hours and at the end of the session update `/app/workspace/progress.md` and `/memory`.
