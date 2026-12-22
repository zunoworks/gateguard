"""PostToolUse(Read|Grep|Glob|Bash) hook — the observation side of GateGuard.

v0.1–v0.5 tracked Read calls for Gate 1 (Read-before-Edit). v0.6.0 widens
this into the evidence ledger: Grep, Glob, and investigative Bash commands
are recorded as observed investigation. The PreToolUse gate consults the
ledger and skips the fact-forcing ceremony when the investigation already
happened — recognition is judged from behavior, not from self-report.

This hook never denies anything. Recording and enforcement are kept in
separate hooks on purpose: the recorder that also polices stops being a
trustworthy recorder.

Stdin: {"tool_name": "Read|Grep|Glob|Bash", "tool_input": {...}, ...}
Stdout: nothing (PostToolUse hooks don't affect tool execution).
"""

from __future__ import annotations

import json
import os
import sys
import time

from .audit import evidence_entry, record_evidence
from .config import load_config
from .log import log_event
from .readonly import is_readonly_bash
from .state import update_state


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except (json.JSONDecodeError, ValueError):
        data = {}

    if not isinstance(data, dict):
        data = {}
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    now = time.time()

    # Where the tool ran — lets the ledger tell a search of this project
    # from a search elsewhere that merely mentions the same file name.
    cwd = data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()

    entry = evidence_entry(tool_name, tool_input, now, cwd=str(cwd))
    file_path = tool_input.get("file_path", "") if tool_name == "Read" else ""

    # Any read-only look counts as an observation (wider than the ledger:
    # `ls` proves nothing about one file, but it does prove the AI looked
    # at something after a deny — which is what releases a held command).
    observed = entry is not None or (
        tool_name == "Bash" and is_readonly_bash(str(tool_input.get("command", "") or ""))
    )

    if not observed and not file_path:
        return

    def _record(state: dict) -> dict:
        if observed:
            state["last_observation_ts"] = now
        if file_path:
            read_files = list(state.get("read_files", []))
            if file_path not in read_files:
                read_files.append(file_path)
            state["read_files"] = read_files
        if entry is not None:
            record_evidence(state, entry, now)
        return state

    update_state(_record)

    # v0.7.0: mirror observed investigation into the audit trail, so
    # `gateguard audit` renders the full timeline — what the AI checked,
    # then what it changed. Only ledger-worthy events are logged (the
    # same filter as the ledger itself); enforcement still lives
    # exclusively in the PreToolUse hook.
    if entry is not None and load_config().insurance.evidence_log:
        log_event(tool_name, tool_input, "evidence", "observe")


if __name__ == "__main__":
    main()
