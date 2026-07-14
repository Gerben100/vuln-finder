# <short_id>: <short bug name>

**Severity:** <CRITICAL|HIGH|MEDIUM|LOW>

**Component:** <subsystem/module of the project>

**Commit:** <the exact commit of the development branch (HEAD) on which it reproduces>

## Threat model

<Who the attacker is and what they control: untrusted DATA (file/packet/input/env) or
CODE (a script/source the victim runs themselves)? By what path does the entry reach
the vulnerable spot? If this is a self-inflicted crash (the attacker controls the code, not
data) — severity no higher than LOW. In Russian.>

## Description

<What the vulnerability is, under which input data it triggers, why it is a bug.
In Russian.>

## Bug type

<heap-buffer-overflow / use-after-free / stack-overflow / integer-overflow / … —
as the sanitizer classifies it.>

## Recommendation

<How to fix or what to check. In Russian.>
