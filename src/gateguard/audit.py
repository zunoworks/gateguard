"""Recognition audit (v0.6.0) — evidence ledger, risk tiers, scope passes.

The fact-forcing gate (v0.1–v0.5) demands that the AI present facts, then
trusts the retry. That leaves one final piece of self-report inside
GateGuard itself: the gate cannot tell whether the investigation actually
happened. v0.6.0 removes it.

Three mechanisms, all computed from OBSERVED tool history — never from
what the AI claims:

  Evidence ledger
      The read-tracker hook (PostToolUse on Read|Grep|Glob|Bash) records
      investigation actions into session state. Before firing the
      fact-forcing gate, the hook consults the ledger: if the target was
      actually investigated within the TTL, the gate is skipped. The
      AI's own behavior — not its answer — is the passport.

  Risk tiers
      trivial   — comment/blank-line-only edits pass without ceremony.
      elevated  — signature changes (def/class/import/export) require
                  deep evidence: the dependents must have been searched.
      high      — auth / payment / migration / config / CI paths are
                  never exempted by evidence, and add an explicit
                  user-confirmation demand to the gate message.

  Scope passes
      Passing the gate (or deep evidence) grants the file's directory a
      time-limited pass. Files in a recently-verified directory that have
      been Read skip the ceremony; moving to a new directory re-gates.
      This resolves the "same confirmation over and over in long
      sessions" complaint structurally instead of by loosening gates.

All functions are pure over the state dict (bughunt.py style); I/O stays
in hook.py / read_tracker.py.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

# Ledger freshness window and physical cap (unbounded growth in state
# files is a known failure mode for hook ecosystems — keep both bounds).
EVIDENCE_TTL_SEC = 1800.0
EVIDENCE_MAX_ENTRIES = 200

# Directory pass lifetime after a gate pass / deep-evidence pass.
SCOPE_PASS_TTL_SEC = 1800.0

# High-risk approvals are time-limited: completing the ceremony for an
# auth/payment/config file opens a short editing window, after which
# the next operation on that file is gated again. (Before this, one
# ceremony exempted the file for the rest of the session — the exact
# "session state" exemption the high tier promises not to have.)
HIGH_RISK_PASS_TTL_SEC = 600.0

# Physical cap on held (denied, not yet re-approved) operations.
PENDING_MAX_ENTRIES = 200

# File stems too generic to identify a file in a search pattern. For
# these the parent directory name is the identifying token instead
# (`pkg/__init__.py` is found by searching for "pkg").
GENERIC_STEMS = frozenset({
    "index", "main", "utils", "util", "init", "__init__", "app", "test",
    "tests", "config", "types", "constants", "helpers", "common", "base",
    "core", "mod", "lib", "setup",
})
MIN_STEM_TOKEN_LEN = 3

# Bash commands that count as investigation. The ledger records only
# these — execution policy is the PreToolUse hook's job, not the
# recorder's.
INVESTIGATIVE_BASH = re.compile(
    r"\b(grep|rg|find|fd|fdfind|tree|wc|stat|cat|head|tail"
    r"|git\s+(?:log|show|diff|blame|grep|status|ls-files))\b"
)

# High tier: matched against path segments split on [._-] so that
# substrings never misfire (tokenizer.py must not match "token").
# Deliberately narrow — generic words (config/env/token) are left out of
# the token set; risky FILENAMES are matched separately below.
HIGH_RISK_PATH_TOKENS = frozenset({
    "auth", "login", "oauth", "sso", "payment", "payments", "billing",
    "checkout", "secret", "secrets", "credential", "credentials",
    "migration", "migrations",
})
HIGH_RISK_FILENAME_RE = re.compile(
    r"^\.env(\..+)?$|^settings(\.local)?\.json$|\.plist$"
    # v0.7.0 self-protection: the guardrail's own config must never be
    # editable on evidence alone — otherwise "disable the gate" is one
    # ordinary gated edit away.
    r"|^\.gateguard\.ya?ml$",
    re.IGNORECASE,
)
HIGH_RISK_PATH_RE = re.compile(r"\.github/workflows/", re.IGNORECASE)

# Elevated tier: lines that define a public surface.
SIGNATURE_LINE_RE = re.compile(
    r"^\s*(async\s+def\s|def\s|class\s|import\s|from\s+\S+\s+import\s"
    r"|export\s|function\s|interface\s|type\s+\S+\s*=)"
)

# Trivial detection: full-line comments only. Inline markers ("#fff" in
# a color value) are deliberately NOT stripped — stripping them would
# misclassify a real change as a comment change.
COMMENT_LINE_RE = re.compile(r"^\s*(#|//|/\*|\*/|\*|<!--|--\s)")


# ---------- recording (called by read_tracker) ----------

def evidence_entry(tool_name: str, tool_input: dict, now: float, cwd: str = ""):
    """Build a ledger entry for an observed tool call, or None if the
    call is not investigation.

    `cwd` is the directory the tool ran in (the hook payload's cwd). It
    is what lets the ledger consult tell a search of THIS project from a
    search somewhere else that merely mentions the same file name.
    """
    entry = None
    if tool_name == "Read":
        fp = tool_input.get("file_path", "")
        if not fp:
            return None
        entry = {"kind": "read", "target": fp, "pattern": "", "ts": now}
    elif tool_name == "Grep":
        entry = {"kind": "grep", "target": tool_input.get("path", "") or "",
                 "pattern": tool_input.get("pattern", "") or "", "ts": now}
    elif tool_name == "Glob":
        entry = {"kind": "glob", "target": tool_input.get("path", "") or "",
                 "pattern": tool_input.get("pattern", "") or "", "ts": now}
    elif tool_name == "Bash":
        cmd = tool_input.get("command", "") or ""
        if not cmd or not INVESTIGATIVE_BASH.search(cmd):
            return None
        entry = {"kind": "bash", "target": "", "pattern": cmd[:300], "ts": now}
    if entry is not None and cwd:
        entry["cwd"] = str(cwd)
    return entry


def record_evidence(state: dict, entry: dict, now: float) -> dict:
    """Append a ledger entry, pruning stale entries and enforcing the cap."""
    raw = state.get("evidence", [])
    if not isinstance(raw, list):
        raw = []
    fresh = []
    for e in raw:
        if not isinstance(e, dict):
            continue
        try:
            if now - float(e.get("ts", 0) or 0) < EVIDENCE_TTL_SEC:
                fresh.append(e)
        except (TypeError, ValueError):
            continue
    fresh.append(entry)
    state["evidence"] = fresh[-EVIDENCE_MAX_ENTRIES:]
    return state


# ---------- classification ----------

def _normalized_code_lines(text: str) -> list:
    """Lines with comments/blanks dropped and trailing whitespace ignored.

    Leading indentation is preserved — in Python indentation is semantic,
    so an indentation change must never classify as trivial.
    """
    return [
        line.rstrip()
        for line in text.splitlines()
        if line.strip() and not COMMENT_LINE_RE.match(line)
    ]


def is_trivial_change(tool_name: str, tool_input: dict) -> bool:
    """True if an Edit touches only comments / blank lines / trailing space."""
    if tool_name != "Edit":
        return False
    old = tool_input.get("old_string", "") or ""
    new = tool_input.get("new_string", "") or ""
    if not old:
        return False
    return _normalized_code_lines(old) == _normalized_code_lines(new)


def risk_tier(tool_name: str, tool_input: dict, file_path: str) -> str:
    """'high' | 'elevated' | 'normal' by change location and content."""
    p = Path(file_path)
    tokens = set()
    for part in p.parts:
        tokens.update(t for t in re.split(r"[._\-]+", part.lower()) if t)
    if tokens & HIGH_RISK_PATH_TOKENS:
        return "high"
    if HIGH_RISK_FILENAME_RE.search(p.name):
        return "high"
    if HIGH_RISK_PATH_RE.search(file_path):
        return "high"
    if tool_name == "Edit":
        # Elevated only when a signature line itself CHANGED. old_string
        # often contains an unchanged def line purely as anchoring
        # context — that must not escalate.
        old = tool_input.get("old_string", "") or ""
        new = tool_input.get("new_string", "") or ""
        old_sigs = [ln.rstrip() for ln in old.splitlines()
                    if SIGNATURE_LINE_RE.match(ln)]
        new_sigs = [ln.rstrip() for ln in new.splitlines()
                    if SIGNATURE_LINE_RE.match(ln)]
        if old_sigs != new_sigs:
            return "elevated"
    return "normal"


# ---------- ledger consult ----------

def _norm_path(path: str, cwd: str = "") -> str:
    """Absolute, normalized form of `path` (resolved against `cwd` when
    relative). An unresolvable relative path is normalized as-is."""
    if not path:
        return ""
    expanded = os.path.expanduser(str(path))
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def _is_under(path: str, root: str) -> bool:
    if not path or not root:
        return False
    return path == root or path.startswith(root.rstrip("/\\") + os.sep) \
        or path.startswith(root.rstrip("/\\") + "/")


def _too_broad(directory: str) -> bool:
    """Filesystem root, the home directory, and anything above home are
    not "the file's surroundings" — a scan there proves nothing about
    one particular file."""
    if not directory:
        return True
    if os.path.dirname(directory) == directory:
        return True
    home = os.path.normpath(os.path.expanduser("~"))
    return directory == home or _is_under(home, directory)


def _identity_token(file_path: str) -> str:
    """The word a search must contain to count as naming this file."""
    p = Path(file_path)
    stem = p.stem
    if stem.lower() in GENERIC_STEMS or len(stem) < MIN_STEM_TOKEN_LEN:
        stem = p.parent.name
        if stem.lower() in GENERIC_STEMS or len(stem) < MIN_STEM_TOKEN_LEN:
            return ""
    return stem


def _names_token(token: str, text: str) -> bool:
    """Whole-word match. Substring matching let a search for
    "reformat" vouch for `format.py`."""
    if not token or not text:
        return False
    return re.search(
        r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])", text
    ) is not None


def _entry_scope(e: dict) -> tuple[str, str, str]:
    """(explicit target, cwd, effective search scope) of a ledger entry,
    all normalized. Any of them may be empty when unknown."""
    cwd = _norm_path(str(e.get("cwd", "") or ""))
    target = _norm_path(str(e.get("target", "") or ""), cwd)
    return target, cwd, target or cwd


def _fresh(e: dict, now: float) -> bool:
    try:
        return now - float(e.get("ts", 0) or 0) <= EVIDENCE_TTL_SEC
    except (TypeError, ValueError):
        return False


def _entry_matches(e: dict, file_norm: str, parent: str, token: str) -> bool:
    """Does this (non-read) ledger entry vouch for the file?

    Two ways to qualify:
      named   — the search names the file (whole-word token) AND ran
                where it could see the file: over a directory containing
                it, or inside the same project. A search for the same
                name in some other tree does not count.
      scanned — the search explicitly targeted the file's directory or
                an ancestor of it (never the filesystem root or home).
    """
    target, cwd, scope = _entry_scope(e)
    raw_target = str(e.get("target", "") or "")
    pattern = str(e.get("pattern", "") or "")

    if _names_token(token, pattern) or _names_token(token, raw_target):
        if not scope:
            return True  # legacy entry without location — cannot verify
        if _is_under(file_norm, scope):
            return True
        if cwd and _is_under(file_norm, cwd) and _is_under(scope, cwd):
            return True  # dependents live in a sibling directory
    if target and not _too_broad(target) and _is_under(parent, target):
        return True
    return False


def matching_evidence(
    file_path: str, state: dict, now: float, limit: int = 8
) -> list[dict]:
    """Fresh ledger entries that justify recognition of `file_path`.

    v0.7.0: this is also the causal link the audit trail records — when
    a pass is granted on evidence, the entries returned here go into the
    log record, so `gateguard audit` can answer "what did the AI
    actually check before this mutation". Read entries of the file
    itself are included for the trail; evidence_level() ignores them
    (reads are tracked via read_files).
    """
    entries = state.get("evidence", [])
    if not isinstance(entries, list):
        entries = []

    file_norm = _norm_path(file_path)
    parent = os.path.dirname(file_norm)
    token = _identity_token(file_path)
    out: list[dict] = []
    for e in entries:
        if not isinstance(e, dict) or not _fresh(e, now):
            continue
        if e.get("kind") == "read":
            if str(e.get("target", "") or "") == file_path:
                out.append(e)
            continue
        if _entry_matches(e, file_norm, parent, token):
            out.append(e)
    return out[-limit:]


def post_deny_evidence(
    file_path: str, state: dict, since: float, now: float
) -> list[dict]:
    """Investigation of `file_path` observed AFTER a deny at `since`.

    This is what turns a held operation back into an allowed one. A
    retry issued in the same batch as the denied call cannot have any:
    nothing was investigated in between. Slightly wider than
    matching_evidence — after a deny the search is deliberate, so any
    search that ran over the file's location counts, named or not.
    """
    entries = state.get("evidence", [])
    if not isinstance(entries, list):
        return []
    file_norm = _norm_path(file_path)
    parent = os.path.dirname(file_norm)
    token = _identity_token(file_path)
    out: list[dict] = []
    for e in entries:
        if not isinstance(e, dict) or e.get("kind") == "read":
            continue
        if not _fresh(e, now):
            continue
        try:
            if float(e.get("ts", 0) or 0) <= since:
                continue
        except (TypeError, ValueError):
            continue
        if _entry_matches(e, file_norm, parent, token):
            out.append(e)
            continue
        _, _, scope = _entry_scope(e)
        if scope and not _too_broad(scope) and _is_under(file_norm, scope):
            out.append(e)
    return out


def observed_since(state: dict, since: float) -> bool:
    """True if ANY read-only observation was recorded after `since`."""
    try:
        return float(state.get("last_observation_ts", 0) or 0) > since
    except (TypeError, ValueError):
        return False


# ---------- held operations ----------

def get_pending(state: dict, key: str) -> dict | None:
    """The hold record for `key`, or None. A hold exists from the moment
    an operation is denied until its retry is accepted."""
    pending = state.get("pending", {})
    if not isinstance(pending, dict):
        return None
    rec = pending.get(key)
    if not isinstance(rec, dict):
        return None
    try:
        ts = float(rec.get("ts", 0) or 0)
    except (TypeError, ValueError):
        ts = 0.0
    return {"ts": ts, "tool_use_id": str(rec.get("tool_use_id", "") or "")}


def set_pending(state: dict, key: str, now: float, tool_use_id: str = "") -> dict:
    raw = state.get("pending", {})
    pending = dict(raw) if isinstance(raw, dict) else {}
    pending[key] = {"ts": now, "tool_use_id": str(tool_use_id or "")}
    if len(pending) > PENDING_MAX_ENTRIES:
        def _ts(item) -> float:
            try:
                return float(item[1].get("ts", 0) or 0)
            except (AttributeError, TypeError, ValueError):
                return 0.0
        pending = dict(sorted(pending.items(), key=_ts)[-PENDING_MAX_ENTRIES:])
    state["pending"] = pending
    return state


def clear_pending(state: dict, key: str) -> dict:
    raw = state.get("pending", {})
    pending = dict(raw) if isinstance(raw, dict) else {}
    pending.pop(key, None)
    state["pending"] = pending
    return state


# ---------- high-risk approvals ----------

def valid_high_risk_pass(file_path: str, state: dict, now: float) -> bool:
    passes = state.get("high_risk_passes", {})
    if not isinstance(passes, dict):
        return False
    try:
        expiry = passes.get(file_path)
        return expiry is not None and float(expiry) > now
    except (TypeError, ValueError):
        return False


def grant_high_risk_pass(state: dict, file_path: str, now: float) -> dict:
    raw = state.get("high_risk_passes", {}) or {}
    passes = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            try:
                if float(v) > now:
                    passes[k] = v
            except (TypeError, ValueError):
                continue
    passes[file_path] = now + HIGH_RISK_PASS_TTL_SEC
    state["high_risk_passes"] = passes
    return state


def evidence_level(file_path: str, state: dict, now: float) -> str:
    """'deep' | 'touched' | 'none' — observed recognition of the target.

    deep    — the file was Read (not required for brand-new files) AND
              the ledger holds fresh surrounding investigation: a
              grep/glob/bash mentioning the file's stem, or a scan of
              its directory.
    touched — Read, but no surrounding investigation observed.
    none    — neither.
    """
    read_files = set(state.get("read_files", []))
    touched = file_path in read_files
    hit = any(
        e.get("kind") != "read"
        for e in matching_evidence(file_path, state, now, limit=EVIDENCE_MAX_ENTRIES)
    )

    p = Path(file_path)
    if hit and (touched or not p.exists()):
        return "deep"
    if touched:
        return "touched"
    return "none"


# ---------- scope passes ----------

def valid_scope_pass(file_path: str, state: dict, now: float) -> bool:
    """True if the file's directory holds an unexpired pass."""
    passes = state.get("scope_passes", {})
    if not isinstance(passes, dict):
        return False
    expiry = passes.get(str(Path(file_path).parent))
    try:
        return expiry is not None and float(expiry) > now
    except (TypeError, ValueError):
        return False


def grant_scope_pass(state: dict, file_path: str, now: float) -> dict:
    """Grant the file's directory a pass and sweep expired passes."""
    raw = state.get("scope_passes", {}) or {}
    passes = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            try:
                if float(v) > now:
                    passes[k] = v
            except (TypeError, ValueError):
                continue
    passes[str(Path(file_path).parent)] = now + SCOPE_PASS_TTL_SEC
    state["scope_passes"] = passes
    return state
