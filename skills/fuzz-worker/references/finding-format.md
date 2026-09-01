# Finding format

Two formats depending on the defect type. The `session/` subfolder is added by
`instance.py` automatically.

---

## Memory-safety (crash, OOB, UAF, overflow)

The folder `/app/workspace/candidates/<subsystem>/` — **5 files**:

### 1. `fuzztarget.c` (or `.cpp`)

**A full fuzzing target for the subsystem**, not a one-off test of a single bug.
The bug found is only what the target has already caught.

- `LLVMFuzzerTestOneInput` (libFuzzer) or persistent-mode AFL++/honggfuzz.
- Exercises the **real entry point** of the subsystem (parser/protocol/API), not a single
  the function from `code_location.txt`.
- Run the fuzzer for at least a few minutes before submitting.
- A living artifact for future sessions, not part of the proof of a specific bug.

### 2. `repro.sh`

A self-contained script: clones the project, builds with ASAN, drives it to a crash
through the **real interface**. Requirements —
[repro-requirements.md](repro-requirements.md). The template —
[../templates/repro.sh](../templates/repro.sh).

### 3. `asan.log`

Sanitizer output from **exactly the current `repro.sh`**. Build with `-g
-fno-omit-frame-pointer`; in the trace — function names and `file:line`, not raw
addresses. A plain build that crashes on a signal — acceptable (output of the same run).
Did not reproduce — **do not write it up**.

### 4. `code_location.txt`

`file:line` in the sources + exact commit (the same as in `repro.sh`).

### 5. `description.md`

The first line — `Severity: <LEVEL>` (canonical form, exactly so). Then: model
threat model, component, description, recommendation. Skeleton —
[../templates/description.md](../templates/description.md).

---

## Logic finding (path traversal, ordering bug, resource exhaustion, validation bypass)

The folder `/app/workspace/candidates/<subsystem>/` — **4 files**:

### 1. `poc.sh` (or `poc.py`)

A self-contained PoC script: clones the project, builds it, demonstrates the effect
through the project's **real interface** (a real daemon, CLI, API). Requirements
for self-sufficiency — the same as for `repro.sh`
([repro-requirements.md](repro-requirements.md)).

The effect is **observable**: a file appeared outside the sandbox, a thread hung, memory
grew, a response received/not received, privileges changed.

### 2. `evidence.log`

Real output under exploitation — from **exactly the current `poc.sh`**:
journald, strace, `ls -la`, curl, diff, ps, `/proc/*/status`, etc.
It must **prove** the effect, not describe it theoretically.

Not allowed: hypothetical/expected output, output from another script,
«ASAN not applicable, here is what should happen».

### 3. `code_location.txt`

`file:line` in the sources + exact commit.

### 4. `description.md`

The first line — `Severity: <LEVEL>`. Then: threat model, component, description,
recommendation. Skeleton — [../templates/description.md](../templates/description.md).
