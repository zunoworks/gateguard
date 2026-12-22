"""Regression tests for the hold-until-observed retry rule, strict
evidence matching, high-risk re-gating and fail-closed behavior.

Each test pins a hole that was reproduced against v0.7.0:
  - a second call issued in the same batch as a denied one passed
  - a search in an unrelated directory vouched for a file
  - substring matching let any pattern containing the stem vouch for it
  - one ceremony exempted a high-risk file for the rest of the session
  - malformed state crashed the hook, and a crashed hook blocks nothing
"""

from __future__ import annotations

import io
import json
import time

import pytest

from gateguard import audit, hook, read_tracker
from gateguard.audit import HIGH_RISK_PASS_TTL_SEC, evidence_level, post_deny_evidence
from gateguard.config import Config
from gateguard.messages import DEFAULT_EDIT, DEFAULT_WRITE
from gateguard.state import _state_file, load_state, update_state


def _invoke(monkeypatch: pytest.MonkeyPatch, payload: dict | list) -> dict | None:
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf)
    hook.main()
    raw = buf.getvalue()
    return json.loads(raw) if raw.strip() else None


def _track(monkeypatch: pytest.MonkeyPatch, payload: dict) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    read_tracker.main()


def _denied(out: dict | None) -> bool:
    return bool(out) and out["hookSpecificOutput"]["permissionDecision"] == "deny"


def _project(tmp_path):
    """project/src/pricing.py (read) + project/other/ + a foreign tree."""
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "other").mkdir()
    target = root / "src" / "pricing.py"
    target.write_text("rate = 1\n", encoding="utf-8")
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    update_state(lambda s: {**s, "read_files": [str(target)]})
    return root, target, foreign


def _edit(target, tool_use_id: str) -> dict:
    return {
        "tool_name": "Edit",
        "tool_use_id": tool_use_id,
        "tool_input": {"file_path": str(target), "old_string": "rate = 1",
                       "new_string": "rate = 2"},
    }


# ---------- same-batch retries ----------

def test_same_batch_second_edit_stays_denied(tmp_path, monkeypatch):
    _, target, _ = _project(tmp_path)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    # Issued alongside the first call: nothing was investigated in between.
    second = _invoke(monkeypatch, _edit(target, "toolu_2"))
    assert _denied(second)
    assert "still holding" in second["hookSpecificOutput"]["permissionDecisionReason"]
    assert str(target) not in load_state()["gated_targets"]


def test_retry_after_observed_search_passes(tmp_path, monkeypatch):
    root, target, _ = _project(tmp_path)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    _track(monkeypatch, {"tool_name": "Grep", "cwd": str(root),
                         "tool_input": {"pattern": "pricing"}})
    assert _invoke(monkeypatch, _edit(target, "toolu_2")) is None
    state = load_state()
    assert str(target) in state["gated_targets"]
    assert str(target) not in state.get("pending", {})
    # Approved: later edits in the session pass without a new ceremony.
    assert _invoke(monkeypatch, _edit(target, "toolu_3")) is None


def test_retry_after_search_elsewhere_stays_denied(tmp_path, monkeypatch):
    _, target, foreign = _project(tmp_path)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    # Names the file, but ran in a tree that cannot contain it.
    _track(monkeypatch, {"tool_name": "Grep", "cwd": str(foreign),
                         "tool_input": {"pattern": "pricing", "path": str(foreign)}})
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_2")))


def test_search_before_the_deny_does_not_release(tmp_path, monkeypatch):
    root, target, _ = _project(tmp_path)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    hold_ts = load_state()["pending"][str(target)]["ts"]
    update_state(lambda s: {**s, "evidence": [
        {"kind": "glob", "target": str(root / "other"), "pattern": "*",
         "cwd": str(root), "ts": hold_ts - 1},
    ]})
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_2")))


def test_replayed_tool_use_id_never_passes(tmp_path, monkeypatch):
    root, target, _ = _project(tmp_path)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    _track(monkeypatch, {"tool_name": "Grep", "cwd": str(root),
                         "tool_input": {"pattern": "pricing"}})
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))


def test_retry_rule_can_be_switched_off(tmp_path, monkeypatch):
    _, target, _ = _project(tmp_path)
    cfg = Config()
    cfg.gates.retry_requires_evidence = False
    monkeypatch.setattr(hook, "load_config", lambda: cfg)
    assert _denied(_invoke(monkeypatch, _edit(target, "toolu_1")))
    assert _invoke(monkeypatch, _edit(target, "toolu_2")) is None


def test_same_batch_destructive_command_stays_denied(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "rm -rf build"}}
    assert _denied(_invoke(monkeypatch, {**payload, "tool_use_id": "toolu_1"}))
    second = _invoke(monkeypatch, {**payload, "tool_use_id": "toolu_2"})
    assert _denied(second)
    assert "still holding" in second["hookSpecificOutput"]["permissionDecisionReason"]


def test_gate_messages_no_longer_claim_a_time_window():
    for msg in (DEFAULT_EDIT, DEFAULT_WRITE):
        assert "2 seconds" not in msg
        assert "same batch" in msg


# ---------- strict evidence matching ----------

def _state(target, *entries) -> dict:
    return {"read_files": [str(target)], "evidence": list(entries)}


def test_substring_of_stem_is_not_evidence(tmp_path):
    target = tmp_path / "format.py"
    target.write_text("x = 1\n", encoding="utf-8")
    now = time.time()
    state = _state(target, {"kind": "grep", "target": "", "pattern": "reformatted",
                            "ts": now - 5})
    assert evidence_level(str(target), state, now) == "touched"
    state = _state(target, {"kind": "grep", "target": "", "pattern": r"from \.format import",
                            "ts": now - 5})
    assert evidence_level(str(target), state, now) == "deep"


def test_named_search_in_unrelated_directory_is_not_evidence(tmp_path):
    _, target, foreign = _project(tmp_path)
    now = time.time()
    state = _state(target, {"kind": "grep", "target": str(foreign), "pattern": "pricing",
                            "cwd": str(foreign), "ts": now - 5})
    assert evidence_level(str(target), state, now) == "touched"


def test_named_search_in_sibling_directory_of_same_project_counts(tmp_path):
    root, target, _ = _project(tmp_path)
    now = time.time()
    state = _state(target, {"kind": "grep", "target": str(root / "other"),
                            "pattern": "pricing", "cwd": str(root), "ts": now - 5})
    assert evidence_level(str(target), state, now) == "deep"


def test_relative_target_is_resolved_against_cwd(tmp_path):
    root, target, _ = _project(tmp_path)
    now = time.time()
    state = _state(target, {"kind": "glob", "target": "src", "pattern": "*.py",
                            "cwd": str(root), "ts": now - 5})
    assert evidence_level(str(target), state, now) == "deep"


def test_filesystem_root_and_home_scans_are_not_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    _, target, _ = _project(tmp_path)
    now = time.time()
    for broad in ("/", str(tmp_path)):
        state = _state(target, {"kind": "glob", "target": broad, "pattern": "**/*",
                                "ts": now - 5})
        assert evidence_level(str(target), state, now) == "touched", broad


def test_generic_stem_is_identified_by_its_directory(tmp_path):
    pkg = tmp_path / "billingcore"
    pkg.mkdir()
    target = pkg / "utils.py"
    target.write_text("x = 1\n", encoding="utf-8")
    now = time.time()
    state = _state(target, {"kind": "grep", "target": "", "pattern": "utils", "ts": now - 5})
    assert evidence_level(str(target), state, now) == "touched"
    state = _state(target, {"kind": "grep", "target": "", "pattern": "billingcore",
                            "ts": now - 5})
    assert evidence_level(str(target), state, now) == "deep"


def test_post_deny_evidence_ignores_reads_and_stale_entries(tmp_path):
    root, target, _ = _project(tmp_path)
    now = time.time()
    state = {"evidence": [
        {"kind": "read", "target": str(target), "pattern": "", "ts": now - 1},
        {"kind": "grep", "target": "", "pattern": "pricing", "cwd": str(root),
         "ts": now - 50},
    ]}
    assert post_deny_evidence(str(target), state, now - 10, now) == []
    assert len(post_deny_evidence(str(target), state, now - 100, now)) == 1


def test_tracker_records_cwd_and_observation(tmp_path, monkeypatch):
    _track(monkeypatch, {"tool_name": "Grep", "cwd": str(tmp_path),
                         "tool_input": {"pattern": "x"}})
    state = load_state()
    assert state["evidence"][-1]["cwd"] == str(tmp_path)
    first = state["last_observation_ts"]

    # `ls` is not ledger evidence, but it is an observation.
    _track(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "ls -la"}})
    state = load_state()
    assert len(state["evidence"]) == 1
    assert state["last_observation_ts"] >= first

    # A mutating command is neither.
    before = state["last_observation_ts"]
    _track(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "npm install"}})
    assert load_state()["last_observation_ts"] == before


# ---------- high-risk re-gating ----------

def _auth_file(tmp_path):
    root = tmp_path / "project"
    (root / "auth").mkdir(parents=True)
    target = root / "auth" / "handler.py"
    target.write_text("flow = True\n", encoding="utf-8")
    update_state(lambda s: {**s, "read_files": [str(target)]})
    return root, target


def test_high_risk_approval_expires(tmp_path, monkeypatch):
    root, target = _auth_file(tmp_path)
    payload = {"tool_name": "Edit", "tool_input": {
        "file_path": str(target), "old_string": "flow = True", "new_string": "flow = False"}}

    first = _invoke(monkeypatch, {**payload, "tool_use_id": "toolu_1"})
    assert _denied(first)
    assert "high-impact" in first["hookSpecificOutput"]["permissionDecisionReason"]
    _track(monkeypatch, {"tool_name": "Grep", "cwd": str(root),
                         "tool_input": {"pattern": "handler"}})
    assert _invoke(monkeypatch, {**payload, "tool_use_id": "toolu_2"}) is None
    # Inside the approval window further edits pass.
    assert _invoke(monkeypatch, {**payload, "tool_use_id": "toolu_3"}) is None

    # Window closed: the file is gated again, with the high-risk demand.
    update_state(lambda s: {**s, "high_risk_passes": {str(target): time.time() - 1}})
    again = _invoke(monkeypatch, {**payload, "tool_use_id": "toolu_4"})
    assert _denied(again)
    assert "high-impact" in again["hookSpecificOutput"]["permissionDecisionReason"]


def test_gated_high_risk_file_without_pass_is_regated(tmp_path, monkeypatch):
    """State written by v0.7.0 (gated, no approval window) must not carry
    a permanent exemption across the upgrade."""
    _, target = _auth_file(tmp_path)
    update_state(lambda s: {**s, "gated_targets": [str(target)]})
    out = _invoke(monkeypatch, {"tool_name": "Edit", "tool_input": {
        "file_path": str(target), "old_string": "flow = True", "new_string": "flow = 0"}})
    assert _denied(out)


def test_high_risk_pass_ttl_is_short():
    assert 0 < HIGH_RISK_PASS_TTL_SEC <= audit.SCOPE_PASS_TTL_SEC


# ---------- fail closed ----------

def test_internal_error_denies_instead_of_crashing(tmp_path, monkeypatch):
    def boom(_data):
        raise RuntimeError("state backend exploded")

    monkeypatch.setattr(hook, "_run", boom)
    out = _invoke(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
    assert _denied(out)
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "internal error" in reason and "RuntimeError" in reason


def test_error_after_partial_output_still_yields_one_valid_decision(monkeypatch):
    def half_then_boom(_data):
        print('{"hookSpecificOutput": {"permissionDecision": "allow"', end="")
        raise ValueError("late failure")

    monkeypatch.setattr(hook, "_run", half_then_boom)
    out = _invoke(monkeypatch, {"tool_name": "Edit", "tool_input": {"file_path": "/x.py"}})
    assert _denied(out)


@pytest.mark.parametrize("payload", [
    ["not", "an", "object"],
    {"tool_name": "Edit", "tool_input": ["/tmp/x.py"]},
])
def test_malformed_payload_is_denied(monkeypatch, payload):
    assert _denied(_invoke(monkeypatch, payload))


def test_malformed_state_does_not_open_the_gate(tmp_path, monkeypatch):
    _, target, _ = _project(tmp_path)
    sf = _state_file()
    sf.write_text(json.dumps({
        "read_files": [str(target), {"x": 1}, None],
        "gated_targets": [{"unhashable": True}, 7],
        "pending": "nonsense",
        "evidence": {"not": "a list"},
        "scope_passes": [1, 2],
        "high_risk_passes": 3,
        "last_observation_ts": "soon",
    }), encoding="utf-8")
    out = _invoke(monkeypatch, _edit(target, "toolu_1"))
    assert _denied(out)
    # A normal fact-forcing deny — the garbage was ignored, not fatal.
    assert "internal error" not in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_unparseable_payload_is_denied(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO('{"tool_name": "Bash", "tool_inp'))
    buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf)
    hook.main()
    assert _denied(json.loads(buf.getvalue()))


def test_empty_payload_is_not_an_error(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf)
    hook.main()
    assert buf.getvalue() == ""
