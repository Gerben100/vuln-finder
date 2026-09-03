"""Tests for instance.py classification and helper functions."""
import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import instance


class TestClassifyCause:
    def test_quota(self):
        assert instance._classify_cause("Error: usage limit exceeded") == "QUOTA"

    def test_auth(self):
        assert instance._classify_cause("401 Unauthorized") == "AUTH"

    def test_model(self):
        assert instance._classify_cause("unknown model claude-bad") == "MODEL"

    def test_session_limit(self):
        assert instance._classify_cause("session limit reached for this billing period") == "QUOTA"

    def test_multiple(self):
        result = instance._classify_cause("401 Unauthorized usage limit")
        assert "QUOTA" in result
        assert "AUTH" in result

    def test_unknown(self):
        assert instance._classify_cause("some random error") == "UNKNOWN"

    def test_empty(self):
        assert instance._classify_cause("") == "UNKNOWN"

    def test_case_insensitive(self):
        assert instance._classify_cause("USAGE LIMIT EXCEEDED") == "QUOTA"


class TestBuildPrompt:
    def test_fuzz_mode(self):
        with patch.object(instance, "CLAUDE_MODE", "fuzz"):
            assert instance.build_prompt("qemu") == "/fuzz-lead qemu"

    def test_fix_mode(self):
        with patch.object(instance, "CLAUDE_MODE", "fix"):
            assert instance.build_prompt("qemu") == "/fix-findings qemu"


class TestCtxTotal:
    def test_all_fields(self):
        usage = {"input_tokens": 100, "cache_read_input_tokens": 200,
                 "cache_creation_input_tokens": 50}
        assert instance._ctx_total(usage) == 350

    def test_missing_fields(self):
        assert instance._ctx_total({}) == 0
        assert instance._ctx_total({"input_tokens": 100}) == 100


class TestDetectRole:
    def test_worker(self, tmp_path):
        p = tmp_path / "test.jsonl"
        p.write_text(json.dumps({
            "type": "user",
            "message": {"content": "Read fuzz-worker skill and audit"}
        }) + "\n")
        assert instance._detect_role(p) == "worker"

    def test_skeptic(self, tmp_path):
        p = tmp_path / "test.jsonl"
        p.write_text(json.dumps({
            "type": "user",
            "message": {"content": "Read skeptic skill and verify"}
        }) + "\n")
        assert instance._detect_role(p) == "skeptic"

    def test_mapper(self, tmp_path):
        p = tmp_path / "test.jsonl"
        p.write_text(json.dumps({
            "type": "user",
            "message": {"content": "Read mapper skill and pick"}
        }) + "\n")
        assert instance._detect_role(p) == "mapper"

    def test_empty_file(self, tmp_path):
        p = tmp_path / "test.jsonl"
        p.write_text("")
        assert instance._detect_role(p) == "worker"

    def test_invalid_json(self, tmp_path):
        p = tmp_path / "test.jsonl"
        p.write_text("not json\n")
        assert instance._detect_role(p) == "worker"


class TestDetectRoleRepro:
    """repro-worker used to fall into the default branch and was counted as a worker:
    its context leaked into the apprentice's metrics, and the log went with the prefix [worker N]."""

    def _jsonl(self, tmp_path, prompt):
        p = tmp_path / "a.jsonl"
        p.write_text(json.dumps({"type": "user", "message": {"content": prompt}}) + "\n")
        return p

    def test_repro_worker(self, tmp_path):
        p = self._jsonl(
            tmp_path,
            "Read the repro-worker skill "
            "(/app/workspace/.claude/skills/repro-worker/SKILL.md) and write repro.sh")
        assert instance._detect_role(p) == "repro"

    def test_repro_not_confused_with_worker(self, tmp_path):
        p = self._jsonl(tmp_path, "Work per fuzz-worker, return candidates/foo/")
        assert instance._detect_role(p) == "worker"

    def test_worker_prompt_mentioning_repro_in_body(self, tmp_path):
        # Regression: the real fuzz-worker prompt reads its own skill, but in the body
        # the guide mentions repro-worker and skeptic. The role — by the skill path,
        # which is read, not by a random mention.
        p = self._jsonl(
            tmp_path,
            "Read the fuzz-worker skill: /app/workspace/.claude/skills/fuzz-worker/SKILL.md\n"
            "repro.sh/poc.sh is not your job — repro-worker writes them, "
            "and the skeptic verifies.")
        assert instance._detect_role(p) == "worker"

    def test_skeptic_path_wins_over_repro_mention(self, tmp_path):
        p = self._jsonl(
            tmp_path,
            "Read the skeptic skill (/app/workspace/.claude/skills/skeptic/SKILL.md). "
            "If repro is broken — call repro-worker.")
        assert instance._detect_role(p) == "skeptic"

    def test_skeptic_spawned_repro(self, tmp_path):
        p = self._jsonl(
            tmp_path,
            "Read the repro-worker skill. Fix repro.sh for the candidate. "
            "Problem: build fails")
        assert instance._detect_role(p) == "repro"
