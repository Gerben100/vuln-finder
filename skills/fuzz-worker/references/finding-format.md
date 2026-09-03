# Finding format

Two formats depending on the defect type. The `session/` subfolder is added by
`instance.py` automatically.

---

## Memory-safety (crash, OOB, UAF, overflow)

The folder `/app/workspace/candidates/<subsystem>/` — **3 files from fuzz-worker**
(repro-worker will add `repro.sh` and the final `asan.log`):

### 1. `fuzztarget.c` (or `.cpp`)

**A full fuzzing target for the subsystem**, not a one-off test of a single bug.
The bug found is only what the target has already caught.

- `LLVMFuzzerTestOneInput` (libFuzzer) or persistent-mode AFL++/honggfuzz.
- Exercises the **real entry point** of the subsystem (parser/protocol/API), not a single
  the function from `code_location.txt`.
- Run the fuzzer for at least a few minutes before submitting.
- A living artifact for future sessions, not part of the proof of a specific bug.

### 2. `code_location.txt`

**The first line must be strictly `<path/from/repo/root.c>:<line>`**, from it the orchestrator
takes the finding's `file_path`. After that — free text: commit, call stack,
explanations.

```
src/import/pull-oci.c:211
commit: 050378bb9a44695e696fb9d3cbcefa5a6de6c106

pull_job_payload_as_json_object() dereferences NULL when the response body is empty.
```

### 3. `description.md`

The first line — `Severity: <LEVEL>` (canonical form, exactly so). Then: model
threat model, component, description, recommendation, **reproduction path** (which
interface, which command, which input data — instructions for the repro-worker).
Template — [../templates/description.md](../templates/description.md).

### repro-worker adds

- `repro.sh` — a self-contained reproduction script
- `asan.log` — from exactly the current `repro.sh`

---

## Logic finding (path traversal, ordering bug, resource exhaustion, validation bypass)

The folder `/app/workspace/candidates/<subsystem>/` — **2 files from fuzz-worker**
(repro-worker will add `poc.sh` and `evidence.log`):

### 1. `code_location.txt`

The same format as above: the first line — `<file>:<line>`, then free
text with the commit.

### 2. `description.md`

The first line — `Severity: <LEVEL>`. Then: threat model, component, description,
recommendation, **reproduction path**.
Template — [../templates/description.md](../templates/description.md).

### repro-worker adds

- `poc.sh` (or `poc.py`) — a self-contained PoC
- `evidence.log` — real output from exactly the current `poc.sh`
