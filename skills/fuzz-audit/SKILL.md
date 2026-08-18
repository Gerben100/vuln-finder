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

1. **Reproduce the bug on a FRESHLY CLONED `HEAD` of the development branch.** Build and
   trigger the crash specifically on the tree obtained via `git clone` + `git checkout` of the latest
   commit of `master`/`main`/`develop` (see «Audit scope»). The crash must
   reproduce **on this commit** — otherwise the bug is already fixed, **do NOT
   create the finding**.
   - **A release tag and a release patch series are NOT `HEAD`.** Checks of «not fixed
     with patches `foo-5.2-001…037`» or «reproduces on tag `foo-5.2``»
     **NOT ENOUGH**: the development branch runs ahead of the release, and the bug may have been fixed
     there by a commit that is not in the release patch series. The only novelty criterion —
     reproduction on the current commit of the development branch.
2. **Check the history and changelog.** Review `git log`/`git blame` of the affected spot
   **in the development branch** (not just the release patches), the files `CHANGES`/`NEWS`/
   `ChangeLog`, commits after the point where you found the bug. If there is a commit that fixes
   exactly this — **skip it**.
3. **Check public sources.** Search the internet: the project's security advisories,
   the bug tracker, CVE, already submitted patches. If the bug is already known and fixed (or
   the fix was accepted) — **don't file it**; duplicates and reopenings are not needed.

If you are unsure whether the bug is fixed or not — assume it needs rechecking on `HEAD`;
don't create a finding «just in case».

## Cross-check with documentation: don't confuse documented behavior with a bug

Before writing up a finding, check **the project's own documentation** — is it not
whether the found behavior is described as expected rather than as a bug.

- Look in `doc/`, `docs/`, man pages (`man1`/`man3`/…), `README`, specifications
  of the protocol/format (RFC, etc.), the project's security policy — mentions
  the affected function/operation and such wordings as «no check for overflow»,
  «unspecified behavior», «not validated», «caller must ensure», «undefined if…»,
  «behavior is implementation-defined» and analogues in the project's language.
- For example, the bash man page says directly about `$(( ))` arithmetic:
  *«Evaluation is done in the largest fixed-width integers available, with no
  check for overflow»* — that is, overflow and wrapping of the result there is not
  a bug, but documented language behavior. The sanitizer (UBSan) in that case still
  may still shout about UB — but that's a signal of an **incorrect C implementation**
  intended behavior (relies on undefined behavior instead of
  overflow-safe arithmetic), and NOT about a vulnerability.
- If the behavior is **explicitly documented as expected/unverifiable** —
  **do NOT create the finding**, even if the sanitizer reports an error. A program
  that relies on such behavior contrary to the documentation is a bug in the program, not
  of the upstream you are auditing.
- If the documentation is **silent** about this spot (meaning the behavior is not declared as
  intentional) — the sanitizer report remains a candidate finding; continue
  calibration through the threat model (below).
- The line between "UB in the implementation vs a language bug" can be subtle: if the C code relies on UB
  for the sake of a documented result (like overflow-wrap in bash), this is **not
  a security finding** — at most it's worth noting as a code-quality observation in
  `progress.md`, but not file it as `/app/findings/<short_id>/`.

## Methodology

1. Audit the code based on this project's **upstream security policy**.
2. Confirm every bug **with sanitizers (ASAN/UBSAN) on the REAL upstream code** —
   without pseudo-tests or mock wrappers that substitute the vulnerable path.
3. Assess the criticality (severity).
4. Verify your results **by fuzzing** (libFuzzer/AFL++/honggfuzz are available in the image).
   `fuzztarget.c` — not a test for a single finding, but a full fuzzing target for the whole
   subsystem (a real libFuzzer/AFL++ harness that can be run as a campaign);
   details — in [references/finding-format.md](references/finding-format.md).
5. Folders in `/app/findings` created by past sessions — **do NOT touch or modify them**.

## Severity scoring: by the threat model, not by the fact of a crash

Severity reflects **the real threat per the project's security policy**, not «there is a crash →
MEDIUM». First do the cross-check with the documentation (above) — if the behavior
documented as expected, there should be no finding at all. Next, the key
question — **what the attacker controls**.

- **Vulnerability** — when the crash is caused by **untrusted DATA** that the program
  handles normally: a file, a network packet, input, an environment variable, an argument from
  a less-privileged party.
- **Self-inflicted crashes are usually NOT a vulnerability.** If triggering requires the victim to
  itself write/run a malicious **script/source/config** (the attacker
  controls the CODE, not the data) — by the policy of most projects this is not
  security bug. File such a thing as **LOW** or **don't file it** at all. Example: bash has
  a crash from the contents of the script itself (`for ((;${x[@]};))`, `${x//*}`, etc.) does not
  is considered a vulnerability — the shell executes what it was given to execute.
- **Calibration by impact and reachability:** RCE/memory corruption on attacker
  data via a real path → `HIGH`/`CRITICAL`; a crash/DoS on untrusted data →
  `MEDIUM`; requires nontrivial local access or unusual conditions → `LOW`.
- In `description.md` **explicitly describe the threat model:** who the attacker is, what they control
  (data or code), by what path the input reaches. No convincing threat model —
  severity **no higher than `LOW`**, and consider whether it's worth filing at all.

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
directory and make sure it builds upstream itself and drives it to a real crash
**through the project's real command/API**, not through a self-written driver around
an internal function (see item (d) in
[references/repro-requirements.md](references/repro-requirements.md)). The sanitizer
(ASan/UBSan) — by default, but if it's impractically slow at the needed size
input, a plain build with a clean crash on signal is acceptable — that is also
confirmation. In `asan.log` put the output of exactly this run. A reproduction that does not
build, does not reproduce the crash, or only hits an isolated function bypassing
the real program path, — not a finding (details — in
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
