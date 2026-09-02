# What is NOT a vulnerability

Severity — by the threat model and security policy, not by the fact of a crash.
Scale: `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`.

Not written up as a finding (even if the crash reproduces):
- **DoS by an authorized actor with valid input** — resource consumption that the actor
  is entitled to. The same goes for bypassing a timeout/cancellation due to the absence of an interruption point.
- **Input from a trusted source** (peer service, trusted node, admin config).
- **UB/correctness without a memory-safety effect** — a wrong result, not security.
- **Self-inflicted** — the attacker controls the code, not the data.
- **Documented behavior** — `docs/`, man pages, `SECURITY.md`, `CAVEATS`.

Write up a DoS only if it strikes **beyond** the trust boundary: untrusted input up to
authentication, or a less privileged actor breaks through to another's resource.
