"""Unified severity parser used by db.py, orchestrator.py, generate_report.py."""
import re

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
_VALID = set(SEVERITY_ORDER[:-1])
_ALIAS = {"INFORMATIONAL": "INFO", "INFORMATIVE": "INFO"}

_PATTERNS = [
    # "Severity: HIGH" / "**Severity**: HIGH"
    re.compile(r'\*{0,2}severity\*{0,2}\s*:?\s*\**(\w+)', re.IGNORECASE),
    # "| Severity | HIGH |"
    re.compile(r'\|\s*severity\s*\|\s*\**(\w+)', re.IGNORECASE),
]


def parse_severity(text: str) -> str:
    """Extract severity from description.md text. Returns normalized value or UNKNOWN."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        for pat in _PATTERNS:
            m = pat.search(line)
            if m:
                sev = _ALIAS.get(m.group(1).upper(), m.group(1).upper())
                if sev in _VALID:
                    return sev
        # "## Severity" heading — take next non-empty line
        if re.match(r'#+\s*severity\s*$', line, re.IGNORECASE):
            for next_line in lines[i + 1:]:
                word = re.sub(r'[*`_\[\]]', '', next_line).strip().split()[0] if next_line.strip() else ""
                sev = _ALIAS.get(word.upper(), word.upper())
                if sev in _VALID:
                    return sev
                if word:
                    break
    return "UNKNOWN"
