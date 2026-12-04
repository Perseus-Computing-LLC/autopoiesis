"""OpSec diff secret scanning and Argus hash-chain verification (Pareto Gate M4)."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ARGUS_SRC_ENV = "AUTOPOIESIS_ARGUS_SRC"
_GENESIS_PREV_HASH = "0" * 64

# High-confidence credential patterns scanned on added diff lines and newly created target files.
# Findings emit ONLY rule name, source, and line number — never the matched secret value.
_SECRET_RULES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "provider_api_key",
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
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
    """Scan added diff lines (and untracked target files) for hardcoded credentials.

    Returns a list of sanitized findings `{rule, source, line}` containing no secret material.
    """
    findings: List[Dict[str, Any]] = []
    files_in_diff: set[str] = set()
    current_source = "diff"
    line_num = 0

    for raw_line in (diff_text or "").splitlines():
        if raw_line.startswith("+++ "):
            header = raw_line[4:].strip()
            if header.startswith("b/"):
                header = header[2:]
            current_source = header
            files_in_diff.add(header)
            line_num = 0
            continue
        if raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                line_num = int(m.group(1)) - 1
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            line_num += 1
            findings.extend(_scan_line(raw_line[1:], current_source, max(line_num, 1)))
        elif not raw_line.startswith("-"):
            line_num += 1

    # Also scan newly created target files that may not appear in `git diff` (untracked files)
    if worktree is not None and target_files:
        wt_resolved = Path(worktree).resolve()
        for rel in target_files:
            rel_norm = rel.lstrip("./")
            if rel_norm in files_in_diff:
                continue
            cand = (wt_resolved / rel).resolve()
            if not cand.is_relative_to(wt_resolved) or not cand.is_file():
                continue
            try:
                text = cand.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for idx, line in enumerate(text.splitlines(), start=1):
                findings.extend(_scan_line(line, rel_norm, idx))

    return findings


def run_outbound_gate(
    outbound_gate_cmd: str,
    worktree: Path,
    target_files: List[str],
    env: Dict[str, str],
    timeout_seconds: int = 60,
) -> Tuple[bool, Optional[str]]:
    """Execute a configured external outbound privacy/secret gate on candidate target files."""
    if not outbound_gate_cmd or not outbound_gate_cmd.strip():
        return (True, None)

    wt_resolved = Path(worktree).resolve()
    paths_to_scan: List[str] = []
    for rel in target_files:
        cand = (wt_resolved / rel).resolve()
        if not cand.is_relative_to(wt_resolved):
            return (False, f"target file escapes sandbox worktree: {rel}")
        if cand.is_file():
            paths_to_scan.append(str(cand))

    if not paths_to_scan:
        return (True, None)

    try:
        cmd_tokens = shlex.split(outbound_gate_cmd)
    except ValueError as exc:
        return (False, f"invalid outbound_gate_cmd: {exc}")
    if not cmd_tokens:
        return (True, None)

    try:
        res = subprocess.run(
            [*cmd_tokens, *paths_to_scan],
            cwd=str(wt_resolved),
            env=env,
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


def _try_import_argus(argus_src: Optional[Path] = None) -> bool:
    try:
        import argus_ledger  # type: ignore  # noqa: F401
        return True
    except ImportError:
        pass
    src = argus_src or os.environ.get(ARGUS_SRC_ENV)
    if not src or not Path(src).is_dir():
        return False
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    try:
        import argus_ledger  # type: ignore  # noqa: F401
        return True
    except ImportError:
        return False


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
                if seq != expected_seq:
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"sequence discontinuity: expected {expected_seq}, got {seq!r}",
                    }
                prev_hash = rec.get("prev_hash")
                event_hash = rec.get("event_hash")
                if not isinstance(event_hash, str) or not event_hash:
                    return {
                        "valid": False,
                        "verifier": "structural_jsonl",
                        "total_events": total,
                        "first_broken_sequence": expected_seq,
                        "error_detail": f"missing event_hash at sequence {expected_seq}",
                    }
                if expected_prev is None:
                    if prev_hash not in (_GENESIS_PREV_HASH, "genesis", ""):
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

    return {
        "valid": True,
        "verifier": "structural_jsonl",
        "total_events": total,
        "first_broken_sequence": None,
        "error_detail": None,
    }


def verify_audit_chain(
    ledger_path: Path,
    argus_src: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify hash-chain continuity of a configured Argus audit ledger (fail-closed)."""
    lp = Path(ledger_path)
    try:
        st = os.lstat(lp)
    except OSError as exc:
        return {
            "valid": False,
            "verifier": "preflight",
            "total_events": 0,
            "first_broken_sequence": None,
            "error_detail": f"ledger file unavailable: {exc}",
        }
    if not stat.S_ISREG(st.st_mode):
        return {
            "valid": False,
            "verifier": "preflight",
            "total_events": 0,
            "first_broken_sequence": None,
            "error_detail": f"ledger path is not a regular file: {lp}",
        }

    if _try_import_argus(argus_src):
        try:
            from argus_ledger.ledger import AppendOnlyLedger  # type: ignore

            rep = AppendOnlyLedger(str(lp)).verify_chain()
            return {
                "valid": bool(rep.valid),
                "verifier": getattr(rep, "verifier", "argus_ledger"),
                "total_events": int(getattr(rep, "total_events", 0)),
                "first_broken_sequence": getattr(rep, "first_broken_sequence", None),
                "error_detail": getattr(rep, "error_detail", None),
            }
        except Exception as exc:
            return {
                "valid": False,
                "verifier": "argus_ledger",
                "total_events": 0,
                "first_broken_sequence": None,
                "error_detail": f"argus verifier exception: {exc}",
            }

    return _verify_structural_jsonl_chain(lp)
