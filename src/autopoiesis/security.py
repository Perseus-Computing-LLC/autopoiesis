"""OpSec diff secret scanning and Argus hash-chain verification (Pareto Gate M4)."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ARGUS_SRC_ENV = "AUTOPOIESIS_ARGUS_SRC"
_GENESIS_PREV_HASH = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# High-confidence credential patterns scanned on added diff lines and newly created target files.
# Findings emit ONLY rule name, source, and line number — never the matched secret value.
_SECRET_RULES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.ASCII)),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", re.ASCII),
    ),
    (
        "provider_api_key",
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b", re.ASCII),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", re.ASCII)),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b", re.ASCII)),
]

_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:api_key|secret_key|private_key|access_token|auth_token|client_secret|password|passwd|passphrase)\b\s*[:=]\s*["']([^"'\n]{8,})["']"""
)

_PLACEHOLDER_MARKERS = (
    "example",
    "dummy",
    "placeholder",
    "changeme",
    "redacted",
    "your_",
    "your-",
    "xxxx",
    "****",
    "<",
    "fake_",
    "test_",
    "sample_",
    "not-a-secret",
    "not_a_secret",
)


def _normalize_rel_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if not low or len(set(low)) <= 2:
        return True
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


def _scan_line(line: str, source: str, lineno: int) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for rule_name, pattern in _SECRET_RULES:
        if pattern.search(line):
            hits.append({"rule": rule_name, "source": source, "line": lineno})
    for match in _ASSIGNMENT_RE.finditer(line):
        if not _is_placeholder(match.group(1)):
            hits.append({"rule": "hardcoded_secret_assignment", "source": source, "line": lineno})
            break
    return hits


def scan_diff_for_secrets(
    diff_text: str,
    worktree: Optional[Path] = None,
    target_files: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Scan added diff lines AND all target files on disk for hardcoded credentials.

    Returns a list of sanitized findings `{rule, source, line}` containing no secret material.
    """
    findings: List[Dict[str, Any]] = []
    seen: set[Tuple[str, str, int]] = set()

    def _add_finding(item: Dict[str, Any]) -> None:
        key = (str(item["rule"]), str(item["source"]), int(item["line"]))
        if key not in seen:
            seen.add(key)
            findings.append(item)

    current_source = "diff"
    line_num = 0
    in_hunk = False
    expect_plus_header = False

    # Split strictly on LF ('\n') because unified diff lines are LF-delimited;
    # str.splitlines() would split on \x0c/\r/\u2028 inside source content and drop hunk state.
    for raw_line in (diff_text or "").split("\n"):
        if raw_line.startswith("diff --git "):
            in_hunk = False
            expect_plus_header = False
            current_source = "diff"
            line_num = 0
            continue
        if not in_hunk and raw_line.startswith("--- "):
            expect_plus_header = True
            continue
        if (not in_hunk or expect_plus_header) and raw_line.startswith("+++ "):
            header = raw_line[4:].strip()
            if header.startswith("b/"):
                header = header[2:]
            current_source = _normalize_rel_path(header) or "diff"
            line_num = 0
            in_hunk = False
            expect_plus_header = False
            continue
        if raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                line_num = int(m.group(1)) - 1
            in_hunk = True
            expect_plus_header = False
            continue
        if in_hunk:
            if raw_line.startswith("+"):
                line_num += 1
                for hit in _scan_line(raw_line[1:], current_source, max(line_num, 1)):
                    _add_finding(hit)
            elif raw_line.startswith(" "):
                line_num += 1
            elif raw_line.startswith("-"):
                continue
            elif raw_line.startswith("\\"):
                continue
            else:
                in_hunk = False

    # Always scan every target file directly on disk (never allow diff headers to exempt disk scan).
    if worktree is not None and target_files:
        wt_resolved = Path(worktree).resolve()
        for rel in target_files:
            rel_norm = _normalize_rel_path(rel)
            raw_cand = wt_resolved / rel
            try:
                lst = os.lstat(raw_cand)
            except FileNotFoundError:
                continue
            except OSError:
                _add_finding({"rule": "unreadable_target_file", "source": rel_norm, "line": 0})
                continue
            if stat.S_ISLNK(lst.st_mode):
                _add_finding({"rule": "symlink_escape", "source": rel_norm, "line": 0})
                continue
            if stat.S_ISDIR(lst.st_mode):
                _add_finding({"rule": "disallowed_directory_target", "source": rel_norm, "line": 0})
                continue
            if not stat.S_ISREG(lst.st_mode):
                _add_finding({"rule": "disallowed_nonregular_target", "source": rel_norm, "line": 0})
                continue
            try:
                cand = raw_cand.resolve(strict=True)
            except OSError:
                _add_finding({"rule": "unreadable_target_file", "source": rel_norm, "line": 0})
                continue
            if not cand.is_relative_to(wt_resolved):
                _add_finding({"rule": "sandbox_path_escape", "source": rel_norm, "line": 0})
                continue
            try:
                raw_bytes = cand.read_bytes()
            except OSError:
                _add_finding({"rule": "unreadable_target_file", "source": rel_norm, "line": 0})
                continue
            text = raw_bytes.decode("utf-8", errors="replace")
            for idx, line in enumerate(text.split("\n"), start=1):
                for hit in _scan_line(line, rel_norm, idx):
                    _add_finding(hit)

    return findings


def run_outbound_gate(
    outbound_gate_cmd: str,
    worktree: Path,
    target_files: List[str],
    env: Dict[str, str],
    timeout_seconds: int = 60,
) -> Tuple[bool, Optional[str]]:
    """Execute a configured external outbound privacy/secret gate on candidate target files.

    Runs from a neutral temporary cwd with PYTHONPATH stripped and PYTHONNOUSERSITE=1 so
    untrusted files in the sandbox worktree (e.g. sitecustomize.py) cannot hijack the gate.
    """
    if not outbound_gate_cmd or not outbound_gate_cmd.strip():
        return (True, None)

    wt_resolved = Path(worktree).resolve()
    paths_to_scan: List[str] = []
    for rel in target_files:
        raw_cand = wt_resolved / rel
        try:
            lst = os.lstat(raw_cand)
        except FileNotFoundError:
            continue
        except OSError:
            return (False, f"target file is unreadable: {rel}")
        if stat.S_ISLNK(lst.st_mode):
            return (False, f"target file is a symlink: {rel}")
        if stat.S_ISDIR(lst.st_mode):
            return (False, f"target path is a directory/nested repo: {rel}")
        if not stat.S_ISREG(lst.st_mode):
            return (False, f"target path is not a regular file: {rel}")
        try:
            cand = raw_cand.resolve(strict=True)
        except OSError:
            return (False, f"target file is unreadable: {rel}")
        if not cand.is_relative_to(wt_resolved):
            return (False, f"target file escapes sandbox worktree: {rel}")
        paths_to_scan.append(str(cand))

    if not paths_to_scan:
        return (True, None)

    try:
        cmd_tokens = shlex.split(outbound_gate_cmd)
    except ValueError as exc:
        return (False, f"invalid outbound_gate_cmd: {exc}")
    if not cmd_tokens:
        return (True, None)

    # Isolate the external gate from the untrusted worktree's import search path and cwd.
    gate_env = dict(env)
    gate_env.pop("PYTHONPATH", None)
    gate_env.pop("PYTHONSTARTUP", None)
    gate_env["PYTHONNOUSERSITE"] = "1"
    gate_env["PYTHONDONTWRITEBYTECODE"] = "1"

    try:
        with tempfile.TemporaryDirectory(prefix="autopoiesis_gate_") as neutral_cwd:
            res = subprocess.run(
                [*cmd_tokens, *paths_to_scan],
                cwd=neutral_cwd,
                env=gate_env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
    except subprocess.TimeoutExpired:
        return (False, f"outbound gate timed out after {timeout_seconds}s")
    except OSError as exc:
        return (False, f"outbound gate execution error: {exc}")

    if res.returncode != 0:
        return (False, f"outbound gate exited {res.returncode}")
    return (True, None)


def _try_import_argus(argus_src: Optional[Path] = None) -> Tuple[bool, Optional[str]]:
    """Attempt to import argus_ledger; return (ok, explicit_config_error_or_none)."""
    explicit_src = argus_src if argus_src is not None else os.environ.get(ARGUS_SRC_ENV)
    if explicit_src is not None:
        src_path = Path(explicit_src)
        if not src_path.is_dir():
            return (False, f"configured argus_src directory does not exist: {src_path}")
        if str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))
        try:
            import argus_ledger  # type: ignore  # noqa: F401
            return (True, None)
        except ImportError as exc:
            return (False, f"configured argus_src could not import argus_ledger: {exc}")

    try:
        import argus_ledger  # type: ignore  # noqa: F401
        return (True, None)
    except ImportError:
        return (False, None)


def _verify_structural_jsonl_chain(ledger_path: Path) -> Dict[str, Any]:
    """Fallback structural chain verifier when argus_ledger package is not installed."""
    expected_seq = 1
    expected_prev: Optional[str] = None
    total = 0

    try:
        with open(ledger_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                total += 1
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"malformed JSON at record {expected_seq}: {exc}",
                    }
                if not isinstance(rec, dict):
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"non-object record at sequence {expected_seq}",
                    }
                seq = rec.get("sequence")
                # Reject booleans (isinstance(True, int) is True in Python).
                if type(seq) is not int or seq != expected_seq:
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"sequence discontinuity: expected {expected_seq}, got {seq!r}",
                    }
                prev_hash = rec.get("prev_hash")
                event_hash = rec.get("event_hash")
                if not isinstance(event_hash, str) or not _HEX64_RE.match(event_hash):
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"invalid event_hash at sequence {expected_seq}",
                    }
                if expected_prev is None:
                    if not isinstance(prev_hash, str) or prev_hash != _GENESIS_PREV_HASH:
                        return {
                            "valid": False,
                            "verifier": "structural_jsonl",
                            "total_events": total,
                            "first_broken_sequence": 1,
                            "error_detail": f"unexpected genesis prev_hash: {prev_hash!r}",
                        }
                elif prev_hash != expected_prev:
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": (
                            f"broken prev_hash at sequence {expected_seq}: "
                            f"expected {expected_prev}, got {prev_hash}"
                        ),
                    }
                expected_prev = event_hash
                expected_seq += 1
    except (OSError, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "verifier": "structural_jsonl",
            "total_events": total,
            "first_broken_sequence": expected_seq,
            "error_detail": f"failed reading ledger: {exc}",
        }

    if total == 0:
        return {
            "valid": False,
            "verifier": "structural_jsonl",
            "total_events": 0,
            "first_broken_sequence": None,
            "error_detail": "audit ledger is empty (0 events); cannot verify chain continuity",
        }

    return {
        "valid": True,
        "verifier": "structural_jsonl",
        "total_events": total,
        "first_broken_sequence": None,
        "error_detail": None,
    }


def _audit_chain_result(
    *,
    valid: bool,
    verifier: str,
    total_events: int = 0,
    first_broken_sequence: Optional[int] = None,
    legacy_timestamp_regressions: int = 0,
    error_detail: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "valid": valid,
        "verifier": verifier,
        "total_events": total_events,
        "first_broken_sequence": first_broken_sequence,
        "legacy_timestamp_regressions": legacy_timestamp_regressions,
        "error_detail": error_detail,
    }


def verify_audit_chain(
    ledger_path: Path,
    argus_src: Optional[Path] = None,
    legacy_timestamps_before: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify hash-chain continuity of a configured Argus audit ledger (fail-closed)."""
    if legacy_timestamps_before is not None and (
        isinstance(legacy_timestamps_before, bool)
        or not isinstance(legacy_timestamps_before, int)
        or legacy_timestamps_before < 1
    ):
        return _audit_chain_result(
            valid=False,
            verifier="preflight",
            error_detail=(
                f"invalid legacy_timestamps_before cutoff (must be >= 1): "
                f"{legacy_timestamps_before!r}"
            ),
        )
    lp = Path(ledger_path)
    try:
        st = os.lstat(lp)
    except OSError as exc:
        return _audit_chain_result(
            valid=False,
            verifier="preflight",
            error_detail=f"ledger file unavailable: {exc}",
        )
    if not stat.S_ISREG(st.st_mode):
        return _audit_chain_result(
            valid=False,
            verifier="preflight",
            error_detail=f"ledger path is not a regular file: {lp}",
        )
    if st.st_size == 0:
        return _audit_chain_result(
            valid=False,
            verifier="preflight",
            error_detail="audit ledger is empty (0 bytes); cannot verify chain continuity",
        )

    argus_ok, argus_err = _try_import_argus(argus_src)
    if argus_err is not None:
        return _audit_chain_result(
            valid=False,
            verifier="argus_ledger",
            error_detail=argus_err,
        )

    if argus_ok:
        try:
            from argus_ledger.ledger import AppendOnlyLedger  # type: ignore

            ledger_obj = AppendOnlyLedger(str(lp))
            if legacy_timestamps_before is not None:
                rep = ledger_obj.verify_chain(
                    legacy_timestamps_before=legacy_timestamps_before
                )
            else:
                rep = ledger_obj.verify_chain()
            total_events = int(getattr(rep, "total_events", 0))
            if total_events == 0:
                return _audit_chain_result(
                    valid=False,
                    verifier=getattr(rep, "verifier", "argus_ledger"),
                    error_detail="audit ledger is empty (0 events); cannot verify chain continuity",
                )
            return _audit_chain_result(
                valid=bool(rep.valid),
                verifier=getattr(rep, "verifier", "argus_ledger"),
                total_events=total_events,
                first_broken_sequence=getattr(rep, "first_broken_sequence", None),
                legacy_timestamp_regressions=int(
                    getattr(rep, "legacy_timestamp_regressions", 0) or 0
                ),
                error_detail=getattr(rep, "error_detail", None),
            )
        except Exception as exc:
            return _audit_chain_result(
                valid=False,
                verifier="argus_ledger",
                error_detail=f"argus verifier exception: {exc}",
            )

    if legacy_timestamps_before is not None:
        return _audit_chain_result(
            valid=False,
            verifier="argus_ledger",
            error_detail=(
                "legacy_timestamps_before requires argus_ledger "
                "(install argus_ledger or configure argus_src / AUTOPOIESIS_ARGUS_SRC)"
            ),
        )

    res = _verify_structural_jsonl_chain(lp)
    res.setdefault("legacy_timestamp_regressions", 0)
    return res
