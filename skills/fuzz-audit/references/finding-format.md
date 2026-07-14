# Finding format

Each finding is a folder `/app/findings/<short_id>/` of **5 files**.

## 1. `fuzztarget.c` (or `.cpp`)

A fuzzing target that runs the vulnerable code path on input data.

## 2. `repro.sh`

A self-contained reproduction script. Full requirements —
in [repro-requirements.md](repro-requirements.md). Skeleton — in
[../templates/repro.sh](../templates/repro.sh).

## 3. `asan.log`

ASAN/UBSAN/sanitizer output when running the repro. `asan.log` MUST be readable:

- Build the fuzzing target with the flags `-g -fno-omit-frame-pointer` (and `-O1` or `-O0`),
  **Do NOT strip** the binary — the stack trace must have function names and `file:line`,
  not raw addresses of the form `binary+0xADDR`.
- Symbolization is already enabled via `ASAN_OPTIONS`/`llvm-symbolizer`. If in the trace
  still raw addresses — run it through `llvm-symbolizer` or
  `addr2line -e <binary> -f -C` and save the already-symbolized version to `asan.log`.
- Keep in `asan.log` the essentials (the error, its type, the symbolized stack, the lines
  of the source). The bulky shadow bytes dump may be omitted.
- If the bug did NOT reproduce — instead of a crash log write `NOT_REPRODUCED: <reason>`.

## 4. `code_location.txt`

`file:line` in the project sources + exact commit on which the bug reproduces
(the same commit that `repro.sh` uses).

## 5. `description.md`

Severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), **threat model**, component, description, and
recommendation. Write the severity line as `Severity: HIGH` — the report computes from it
statistics. Set severity per the threat model (who the attacker is and what they control —
data or code), not by the fact of the crash; self-inflicted crashes — no higher than `LOW` (see
the «Severity assessment» section in SKILL.md). Skeleton — in
[../templates/description.md](../templates/description.md).
