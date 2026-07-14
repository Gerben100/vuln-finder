---
name: verify-findings
description: Verification of existing findings in /app/findings — reproducing the bug, rewriting asan.log with real output, and adjusting Severity per the upstream security policy. Does NOT look for new bugs, one-shot. The project name is passed as an argument (duplicated in env PROJECT_NAME).
---

# Finding verification

ATTENTION: this is a **verification** task, NOT a search for new vulnerabilities.
Do NOT look for new bugs. Do NOT clone repositories if it is not needed for compilation.
**Do NOT run `/loop`.** Perform the task once and exit.

The project is specified as a call argument (the same value — in env `PROJECT_NAME`).

## Task

Go through each folder in `/app/findings/` and for each:

1. Read `description.md`, `code_location.txt`, `repro.sh`, `fuzztarget.c`.
2. Reproduce the bug: run `repro.sh`. If it does not work — compile
   `fuzztarget.c` with `-fsanitize=address,undefined` and run libFuzzer
   (30–60 seconds is enough).
3. Overwrite `asan.log` entirely with **real** ASAN/UBSAN output.
   - Reproduced → paste the crash log.
   - Not reproduced → write `NOT_REPRODUCED: <reason>`.
4. Find the project's upstream security policy on the internet. Fix the `Severity:` field
   in `description.md` per this policy (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) and
   add one sentence of justification **IN RUSSIAN**.

After processing all folders in `/app/findings/` — finish your work.
