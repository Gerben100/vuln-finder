Severity: <CRITICAL|HIGH|MEDIUM|LOW>

# <SHORT_ID>: <short name>

**Component:** <subsystem/module>

**Commit:** <the exact HEAD commit on which it reproduces>

## Threat model

<Who the attacker is, what they control (data or code), the entry path to the vulnerable spot,
whether it is beyond the trust boundary.>

## Description

<What the vulnerability is, under which input data, why it is a bug.>

## Bug type

<heap-buffer-overflow / path-traversal / resource-exhaustion / …>

## Recommendation

<How to fix.>

## Confidence

```
conf_audit:    <1-10>
conf_fuzzing:  <1-10>
conf_repro:    <1-10>
conf_evidence: <1-10>
```
