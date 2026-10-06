# Report format for the security mailing list

This format is for the EXTERNAL report to maintainers (security@project, oss-security),
NOT for the internal description.md.

## Principles

1. **At most 30 lines** (excluding PoC code). Maintainers are overloaded. The shorter
   the report — the higher the chance it gets read.

2. **Inline PoC.** If the PoC is ≤ 5 lines — paste it directly into the body of the email.
   If longer — attach it, but give a one-liner for a quick check.
   Example: `(printf '\x30\x0c...'; sleep 2) | nc <host> 389`

3. **Show understanding of the project.** Mention:
   - The specific commit that introduced the bug (git blame)
   - Why the existing guards don't protect (with file:line)
   - Which component is affected and who its maintainer is (if known)
   - Which distributions are affected (Debian/Fedora/RHEL package names)

4. **No AI markers:**
   - Do NOT use: "I've identified", "Upon analysis", "It's worth noting"
   - Do NOT use a templated structure (Summary → Impact → Steps → Fix)
   - Do NOT list "affected versions" without checking each one
   - Do NOT write "responsible disclosure" — it's implied
   - Write it like a letter to a colleague: directly, without preambles

5. **Structure (free-form, not templated):**
   - Subject: bug type + component (not "vulnerability in X")
   - First line: what happens and why it's dangerous (one sentence)
   - Code: file:line + 3-5 lines of the problematic code
   - Fix: the specific patch (diff or description)
   - PoC: inline or "available on request"
   - Signature: name

6. **Propose a fix.** Concrete, minimal. Preferably a one-line diff,
   than abstract recommendations. Show that you understand the codebase.

## Anti-patterns (from real AI reports rejected by maintainers)

- 200+ lines with repetitive explanations of a single bug
- "Comprehensive analysis" without an inline PoC
- Listing all possible CVE scores without justification
- Repetition of the project name in every paragraph
- Bullet points with identical structure for every item
