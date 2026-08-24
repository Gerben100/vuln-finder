# Adversarial check of a candidate (done by the LEAD)

The verification is performed **over the entire subsystem process** (audit → confirmation
by a sanitizer → fuzzing check → threat model), not for a single step. The **lead** (`fuzz-lead`) conducts it over
candidate that the apprentice returned — yourself in the skeptic role or with a separate
with a skeptic sub-agent via the `Agent` tool («try to prove that this
the candidate is false»). The skeptic's goal is to **disprove**; what reaches `/app/findings/` is
only what survived the check.

Run the verification on the candidate from `/app/workspace/candidates/<subsystem>/`
**before** moving it into `/app/findings/<id>/`. By default treat the candidate as false,
until the skeptic is convinced otherwise on all the points below.

## Skeptic checklist

**(a) The repro actually crashes via the real interface.**
- `repro.sh` has been run cleanly in an empty directory and drives to the crash by itself (requirements
  and «Mandatory self-check» — in the `fuzz-worker` skill,
  `references/repro-requirements.md`).
- The crash goes through the project's real command/API, and **not** through a self-written
  a driver, `#include` of a source, mock/stub of host functions, or a direct call
  the internal function (forbidden patterns — in the same place, item (d)).
- A crash is an ASan/UBSan report or a clean crash on a signal, not `Killed`
  (OOM) and not a timeout.
- `asan.log` matches exactly the current `repro.sh`, not some other manual build.

**(b) The input is untrusted, not self-inflicted.**
- Triggering comes from data that the program processes normally (file, packet,
  input, an argument from a less-privileged party), and not because the victim
  itself wrote/ran malicious code/script/config.
- Is there a clear threat model: who the attacker is and what they control (data, not code),
  by what path the input reaches the bug. No model — severity no higher than `LOW`.

**(c) Severity is honest.**
- Set according to the threat model and upstream security policy
  (`/app/workspace/security-policy.md`), not on the fact of a crash.
- Self-inflicted and "requires nontrivial local access" — not above `LOW`.
- Behavior documented by upstream — not a finding at all (record the cross-check with
  with the documentation, the apprentice does in `fuzz-worker`; re-check if in doubt).

**(d) Novelty and non-duplicate.**
- The bug is alive on the current HEAD of the development branch (not fixed).
- Not a duplicate of something already known: `git log`/`blame` of the affected spot were checked,
  `CHANGES`/`NEWS`, public advisories/CVE/bug tracker, and also **already
  filed findings** in `/app/findings/` (don't reopen your own).

## Verdict

- Survived all items → move the candidate into `/app/findings/<SHORT_ID>/`.
- Failed any item → **do not file**; record the reason in `progress.md`
  of rejection (what exactly wasn't confirmed), so as not to run apprentices over this
  subsystem again.
