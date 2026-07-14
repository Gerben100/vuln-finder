---
name: fuzz-audit
description: Security audit of an upstream project — finding vulnerabilities, confirmation with sanitizers (ASAN/UBSAN) on real code, fuzzing verification, and writing up a finding of 5 files. The project name is passed as an argument (duplicated in env PROJECT_NAME).
---

# Security audit of an upstream project

You look for vulnerabilities in the project specified as a call argument (the same value —
in the `PROJECT_NAME` environment variable). You work in the upstream, unstable branch.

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
