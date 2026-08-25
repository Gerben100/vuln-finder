# Finding format

Each finding is a folder `/app/findings/<short_id>/` of **5 files**.

> The `session/` subfolder (transcript of the session that produced the finding: `session.log` +
> raw `lead-*.jsonl`/`worker-*.jsonl`) is added automatically by `instance.py`
> at session end — no need to create it manually.

## 1. `fuzztarget.c` (or `.cpp`)

**This is not a test of one finding — it is a full fuzzing target for the subsystem.**
The bug you found is only what this target has already caught; the target itself must
cover the entire input format/API of the subsystem, not just the branch with the found
bug:

- The format is a real fuzzer that can be run for a campaign, not
  a one-off run with a single input: `LLVMFuzzerTestOneInput(const uint8_t
  *data, size_t size)` for libFuzzer (`-fsanitize=fuzzer,address,undefined`)
  or a persistent-mode harness for AFL++/honggfuzz — whichever is more appropriate for the format
  input of this project.
- The target exercises **the same subsystem entry point** through which the attacker can reach it at all
  reaches the found bug (the whole parser/protocol/API, not a single function from
  `code_location.txt`), — this way fuzzing of this target can find other bugs
  in the same code path, not just hitting the already-known one again.
- Before marking the "fuzzing verification" item (SKILL.md, methodology,
  item 5) as done — actually run `fuzztarget.c` with a fuzzer for at least a few
  minutes, not a single iteration. A target that exists only to once
  reach a known crash, doesn't meet this and isn't considered a fuzzing target.
- `fuzztarget.c` — a research tool and a living artifact for future
  sessions (the next session can keep fuzzing this same target further), not
  part of the proof of a specific bug. Deterministic confirmation
  of exactly this crash through the project's real interface is the job of `repro.sh`
  (see below); `fuzztarget.c`, unlike it, is not required to be self-contained
  and portable to a clean host.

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
- For `INFO` findings (a real spot, but not exploitable) there is no crash by
  definition — write `NOT_REPRODUCED: <why it's not exploitable>` (which guard
  catches, why the read is in bounds, why it's correctness-not-security).

## 4. `code_location.txt`

`file:line` in the project sources + exact commit on which the bug reproduces
(the same commit that `repro.sh` uses).

## 5. `description.md`

Severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`), **threat model**, component,
description and recommendation. Write the severity line as `Severity: HIGH` — the report uses it
computes statistics. Set severity per the threat model (who the attacker is and what
controls — data or code), not by the fact of the crash; self-inflicted crashes — no higher than
`LOW`; a real but non-exploitable spot — `INFO` (see the «Severity scoring» section
in SKILL.md). For `INFO` the section **«why NOT exploitable»** is mandatory. Skeleton —
in [../templates/description.md](../templates/description.md).
