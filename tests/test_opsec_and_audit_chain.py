"""Tests for M4 OpSec secret scanning, external outbound gate, and Argus audit chain verification."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from autopoiesis.evaluator import SubprocessFitnessEvaluator
from autopoiesis.gate import ParetoGate
from autopoiesis.models import MutationProposal
from autopoiesis.security import (
    _verify_structural_jsonl_chain,
    scan_diff_for_secrets,
    verify_audit_chain,
)


def _init_mini_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "test_app.py").write_text("from app import add\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return repo


def test_secret_scanner_detects_credentials_and_never_leaks_value():
    tok = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    aws_id = "AKIA" + "1234567890ABCDEF"
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    diff = (
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,2 +1,5 @@\n"
        "-OLD_TOKEN = 'removed'\n"
        f"+TOKEN = '{tok}'\n"
        f"+AWS = '{aws_id}'\n"
        f"+KEY = '{pem_hdr}'\n"
        "+api_key = 'example_placeholder_value'\n"
    )
    findings = scan_diff_for_secrets(diff)
    rules = {f["rule"] for f in findings}
    assert "github_token" in rules
    assert "aws_access_key" in rules
    assert "private_key" in rules
    # Placeholder assignment should not trigger false positive
    assert "hardcoded_secret_assignment" not in rules
    # Secret values must never appear in sanitized findings
    serialized = json.dumps(findings)
    assert tok not in serialized
    assert aws_id not in serialized
    assert pem_hdr not in serialized


def test_secret_scanner_ignores_removed_lines_only():
    tok = "ghp" + "_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
    diff = (
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,2 +1,1 @@\n"
        f"-TOKEN = '{tok}'\n"
        "+TOKEN = os.environ.get('TOKEN')\n"
    )
    assert scan_diff_for_secrets(diff) == []


def test_evaluator_blocks_mutation_with_secret_in_diff(tmp_path: Path):
    repo = _init_mini_repo(tmp_path)
    synth = repo / "test_synth.py"
    synth.write_text("from app import add\ndef test_s():\n    assert add(2, 3) == 5\n", encoding="utf-8")

    leaked = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"
    diff = f"--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,3 @@\n+KEY = '{leaked}'\n def add(a, b):\n     return a + b\n"
    mutation = MutationProposal(
        proposal_id="p_sec",
        cluster_id="c1",
        target_repo=str(repo),
        worktree_path=str(repo),
        branch_name="cand",
        target_files=["app.py"],
        diff=diff,
        rationale="leak",
    )

    ev = SubprocessFitnessEvaluator(golden_test_cmd=f"{sys.executable} -m pytest -q test_app.py")
    baseline = ev.evaluate_baseline(repo)
    report = ev.evaluate(mutation, [synth])

    assert report.opsec_passed is False
    assert report.details["opsec"]["findings"]
    assert leaked not in json.dumps(report.details)

    verdict = ParetoGate().evaluate_candidate(report, baseline_report=baseline)
    assert verdict.is_pareto_dominant is False
    assert verdict.security_verified is False
    assert any("Security failure" in r and "OpSec violation" in r for r in verdict.rejection_reasons)


def test_evaluator_runs_configured_outbound_gate_cmd(tmp_path: Path):
    repo = _init_mini_repo(tmp_path)
    synth = repo / "test_synth.py"
    synth.write_text("from app import add\ndef test_s():\n    assert add(2, 3) == 5\n", encoding="utf-8")

    gate_script = tmp_path / "gate.py"
    gate_script.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")

    mutation = MutationProposal(
        proposal_id="p_gate",
        cluster_id="c1",
        target_repo=str(repo),
        worktree_path=str(repo),
        branch_name="cand",
        target_files=["app.py"],
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b\n+    return a + b\n",
        rationale="clean diff failing external gate",
    )
    ev = SubprocessFitnessEvaluator(
        golden_test_cmd=f"{sys.executable} -m pytest -q test_app.py",
        outbound_gate_cmd=f"{sys.executable} {gate_script}",
    )
    report = ev.evaluate(mutation, [synth])
    assert report.opsec_passed is False
    assert "exited 1" in (report.details["opsec"]["outbound_gate_error"] or "")


def test_structural_audit_chain_verification_valid_and_tampered(tmp_path: Path):
    ledger = tmp_path / "audit.jsonl"
    rec1 = {
        "sequence": 1,
        "timestamp": "2026-12-04T00:00:00Z",
        "event_type": "tool_execution",
        "prev_hash": "0" * 64,
        "event_hash": "a" * 64,
        "payload": {"tool": "t"},
    }
    rec2 = {
        "sequence": 2,
        "timestamp": "2026-12-04T00:01:00Z",
        "event_type": "tool_execution",
        "prev_hash": "a" * 64,
        "event_hash": "b" * 64,
        "payload": {"tool": "t"},
    }
    ledger.write_text(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n", encoding="utf-8")

    ok = _verify_structural_jsonl_chain(ledger)
    assert ok["valid"] is True
    assert ok["total_events"] == 2

    # Tamper with prev_hash link on record 2
    rec2["prev_hash"] = "f" * 64
    ledger.write_text(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n", encoding="utf-8")
    bad = _verify_structural_jsonl_chain(ledger)
    assert bad["valid"] is False
    assert bad["first_broken_sequence"] == 2

    # Missing file fails closed
    missing = verify_audit_chain(tmp_path / "does_not_exist.jsonl")
    assert missing["valid"] is False


def test_verify_audit_chain_and_evaluator_fail_closed_on_tampered_ledger(tmp_path: Path):
    repo = _init_mini_repo(tmp_path)
    synth = repo / "test_synth.py"
    synth.write_text("from app import add\ndef test_s():\n    assert add(2, 3) == 5\n", encoding="utf-8")

    ledger = tmp_path / "argus.jsonl"
    try:
        from argus_ledger.ledger import AppendOnlyLedger  # type: ignore

        al = AppendOnlyLedger(str(ledger))
        al.append("tool_execution", "autopoiesis-test", {"tool": "t", "status": "ok"})
        al.append("tool_execution", "autopoiesis-test", {"tool": "t", "status": "ok"})
        res_ok = verify_audit_chain(ledger)
        assert res_ok["valid"] is True
        assert res_ok["total_events"] == 2
    except ImportError:
        # Fallback environment without argus_ledger installed
        rec1 = {"sequence": 1, "prev_hash": "0" * 64, "event_hash": "a" * 64}
        rec2 = {"sequence": 2, "prev_hash": "a" * 64, "event_hash": "b" * 64}
        ledger.write_text(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n", encoding="utf-8")
        res_ok = verify_audit_chain(ledger)
        assert res_ok["valid"] is True

    # Tamper record 2 in ledger and ensure evaluator + ParetoGate reject
    lines = ledger.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["prev_hash"] = "9" * 64
    lines[1] = json.dumps(tampered)
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

    mutation = MutationProposal(
        proposal_id="p_chain",
        cluster_id="c1",
        target_repo=str(repo),
        worktree_path=str(repo),
        branch_name="cand",
        target_files=["app.py"],
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b\n+    return a + b\n",
        rationale="valid patch on tampered ledger",
    )
    ev = SubprocessFitnessEvaluator(
        golden_test_cmd=f"{sys.executable} -m pytest -q test_app.py",
        audit_ledger_path=ledger,
    )
    baseline = ev.evaluate_baseline(repo)
    report = ev.evaluate(mutation, [synth])
    assert report.audit_chain_valid is False
    verdict = ParetoGate().evaluate_candidate(report, baseline_report=baseline)
    assert verdict.is_pareto_dominant is False
    assert verdict.security_verified is False
    assert any("Security failure" in r and "audit chain discontinuity" in r for r in verdict.rejection_reasons)


def test_audit_legacy_timestamps_before_config_validation_and_forwarding(tmp_path: Path, monkeypatch):
    import types
    import pytest
    from autopoiesis.config import AutopoiesisConfig
    from autopoiesis.engine import AutopoiesisEngine
    from autopoiesis import security as sec_mod

    cfg = AutopoiesisConfig.from_dict(
        {
            "evaluation": {
                "audit_ledger_path": "audit.jsonl",
                "audit_legacy_timestamps_before": 34938,
            }
        }
    )
    assert cfg.evaluation.audit_legacy_timestamps_before == 34938

    for bad in (-1, 0, True, False, "34938", 1.5):
        with pytest.raises(ValueError, match="audit_legacy_timestamps_before"):
            AutopoiesisConfig.from_dict({"evaluation": {"audit_legacy_timestamps_before": bad}})

    # Direct verify_audit_chain rejects invalid cutoffs (< 1) fail-closed and includes normalized schema.
    dummy = tmp_path / "dummy.jsonl"
    rec1 = {"sequence": 1, "prev_hash": "0" * 64, "event_hash": "a" * 64}
    dummy.write_text(json.dumps(rec1) + "\n", encoding="utf-8")
    for bad_cut in (-5, 0):
        res_bad = verify_audit_chain(dummy, legacy_timestamps_before=bad_cut)
        assert res_bad["valid"] is False
        assert res_bad["legacy_timestamp_regressions"] == 0
        assert "invalid legacy_timestamps_before" in (res_bad["error_detail"] or "")

    # Fail closed when legacy_timestamps_before is set but argus_ledger is unavailable.
    with monkeypatch.context() as mp:
        mp.setattr(sec_mod, "_try_import_argus", lambda _src=None: (False, None))
        res_unavail = verify_audit_chain(dummy, legacy_timestamps_before=10)
        assert res_unavail["valid"] is False
        assert res_unavail["legacy_timestamp_regressions"] == 0
        assert "requires argus_ledger" in (res_unavail["error_detail"] or "")

        # Structural fallback without cutoff returns normalized schema including legacy_timestamp_regressions.
        res_struct = verify_audit_chain(dummy)
        assert res_struct["valid"] is True
        assert res_struct["legacy_timestamp_regressions"] == 0

    # End-to-end wiring via AutopoiesisEngine.from_config -> SubprocessFitnessEvaluator -> verify_audit_chain
    # using a fake argus_ledger module so this runs deterministically in CI even without argus_ledger installed.
    seen_cutoffs = []

    class _FakeReport:
        valid = True
        verifier = "fake_argus"
        total_events = 2
        first_broken_sequence = None
        legacy_timestamp_regressions = 1
        error_detail = None

    class _FakeLedger:
        def __init__(self, path):
            self.path = path

        def verify_chain(self, legacy_timestamps_before=None):
            seen_cutoffs.append(legacy_timestamps_before)
            return _FakeReport()

    fake_pkg = types.ModuleType("argus_ledger")
    fake_mod = types.ModuleType("argus_ledger.ledger")
    fake_mod.AppendOnlyLedger = _FakeLedger

    repo = tmp_path / "e2e_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "test_app.py").write_text("from app import add\ndef test_ok(): assert add(1, 2) == 3\n", encoding="utf-8")
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    telem = tmp_path / "telem.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "app",
                "status": "error",
                "error_message": "boom",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    with monkeypatch.context() as mp:
        mp.setitem(sys.modules, "argus_ledger", fake_pkg)
        mp.setitem(sys.modules, "argus_ledger.ledger", fake_mod)
        mp.setattr(sec_mod, "_try_import_argus", lambda _src=None: (True, None))
        e2e_cfg = AutopoiesisConfig.from_dict(
            {
                "project": {"name": "demo", "repo_path": str(repo)},
                "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
                "evaluation": {
                    "test_command": f"{sys.executable} -m pytest -q",
                    "enforce_red_first": False,
                    "audit_ledger_path": str(dummy),
                    "audit_legacy_timestamps_before": 34938,
                },
                "deployment": {"branch": "main", "auto_merge": False},
            }
        )
        cycle_res = AutopoiesisEngine.from_config(e2e_cfg).run_cycle(dry_run=True)
        assert seen_cutoffs == [34938]
        assert cycle_res["audit_chain"]["valid"] is True
        assert cycle_res["audit_chain"]["legacy_timestamp_regressions"] == 1
        assert cycle_res["audit_chain"]["total_events"] == 2
        assert cycle_res["verdict"]["security_verified"] is True

    # Exercise forwarding against a real argus_ledger if available in this environment.
    try:
        from argus_ledger.ledger import AppendOnlyLedger  # type: ignore

        ledger_path = tmp_path / "legacy_ts.jsonl"
        ledger = AppendOnlyLedger(str(ledger_path))
        ledger.append("tool_execution", "agent", {"step": 1})
        ledger.append("tool_execution", "agent", {"step": 2})

        lines = [json.loads(ln) for ln in ledger_path.read_text(encoding="utf-8").splitlines()]
        from argus_ledger.ledger import _compute_event_hash  # type: ignore

        lines[1]["timestamp"] = "2020-01-01T00:00:00+00:00"
        lines[1]["event_hash"] = _compute_event_hash(
            sequence=lines[1]["sequence"],
            timestamp=lines[1]["timestamp"],
            event_type=lines[1]["event_type"],
            actor=lines[1]["actor"],
            payload=lines[1]["payload"],
            prev_hash=lines[1]["prev_hash"],
        )
        ledger_path.write_text("\n".join(json.dumps(r) for r in lines) + "\n", encoding="utf-8")

        strict_res = verify_audit_chain(ledger_path)
        assert strict_res["valid"] is False
        assert strict_res["first_broken_sequence"] == 2

        tight_res = verify_audit_chain(ledger_path, legacy_timestamps_before=2)
        assert tight_res["valid"] is False

        ok_res = verify_audit_chain(ledger_path, legacy_timestamps_before=3)
        assert ok_res["valid"] is True
        assert ok_res["legacy_timestamp_regressions"] == 1
        assert ok_res["total_events"] == 2
    except ImportError:
        pass

