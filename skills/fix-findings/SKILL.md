---
name: fix-findings
description: Completing incomplete findings in /app/findings — creates the missing ones of the 5 files (fuzztarget.c, repro.sh, asan.log, code_location.txt, description.md) based on the existing ones. Does NOT look for new bugs, one-shot. The project name is passed as an argument (duplicated in env PROJECT_NAME).
---

# Completing incomplete findings

ATTENTION: the task is **completing** incomplete findings. Do NOT look for new bugs.
**Do NOT run `/loop`.** Perform it once and exit.

The project is specified as a call argument (the same value — in env `PROJECT_NAME`).

## Task

Go through each folder in `/app/findings/`. For each, check for the presence of 5 files:
`fuzztarget.c`, `repro.sh`, `asan.log`, `code_location.txt`, `description.md`.

For folders that are MISSING files:

1. Study the existing files to understand what the bug is.
2. Create the missing files with real content:
   - `code_location.txt` — `file:line` in the project sources;
   - `description.md` — bug description, `Severity:` (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`),
     component, recommendation;
   - `repro.sh` — reproduction script based on `fuzztarget.c`.

   IMPORTANT: write all description text (`description.md`, comments) in **RUSSIAN**
   language; leave function/file/field names and severity labels as-is.
3. If `asan.log` is missing or empty — compile `fuzztarget.c`, run it,
   update `asan.log`.

Folders where all 5 files already exist — **do not touch**.
