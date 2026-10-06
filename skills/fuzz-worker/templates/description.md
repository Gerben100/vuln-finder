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

## Reproduction path

<Through which interface/binary/API, which command, which input data.
This is an instruction for repro-worker to write repro.sh/poc.sh.>

## Confidence

```
conf_audit:    <1-10>
conf_fuzzing:  <1-10>
```

## Deployability (filled in by the skeptic)
- **Last commit:** <date, hash>
- **Configuration:** default / opt-in (<flag>) / opt-out (<flag>)
- **Production crash:** yes (SIGSEGV) / no (ASAN only) / not checked
- **Real impact:** <description>
conf_deployability: N  — deployment footprint / cost to the maintainer
