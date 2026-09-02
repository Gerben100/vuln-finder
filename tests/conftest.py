"""Shared fixtures for vuln-finder tests."""
import textwrap

import pytest


@pytest.fixture
def sample_description():
    """Standard description.md content with all fields."""
    return textwrap.dedent("""\
        Severity: HIGH

        # http-parser-001: Heap buffer overflow in header parsing

        **Component:** http/parser

        **Commit:** abc1234def5678

        ## Threat model

        A network attacker sends an HTTP request with a long header.

        ## Description

        Heap overflow when parsing an HTTP header longer than 8192 bytes.

        ## Bug type

        heap-buffer-overflow

        ## Recommendation

        Add a length check before memcpy.

        ## Confidence

        ```
        conf_audit:    8
        conf_fuzzing:  7
        conf_repro:    5→9
        conf_evidence: 6→8
        conf_format:      8
        conf_code_review: 7
        conf_guards:      9
        conf_trust:       8
        conf_novelty:     7
        conf_severity:    8
        ```
    """)


@pytest.fixture
def sample_session_log():
    """Standard session log content with ctx-metrics."""
    return textwrap.dedent("""\
        === Claude-Fuzz session 5 ===
        project : qemu
        model   : claude-sonnet-4-6
        started : 2026-08-15T10:00:00
        ============================================================

        [claude] Starting audit...

        [ctx-metrics]
        | lead | 150000 | 75% |
        | worker 1 | 120000 | 60% |
        | mapper 1 | 80000 | 40% |

        [session ended: timeout rc=0 at 2026-08-15T18:00:00]
    """)
