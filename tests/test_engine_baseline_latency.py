"""Regression tests for Work Item 3: Latency baseline measurement and enforcement."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from autopoiesis.curriculum import CurriculumGenerator
from autopoiesis.deployment import GitPromotionManager
from autopoiesis.engine import AutopoiesisEngine
from autopoiesis.evaluator import SubprocessFitnessEvaluator
from autopoiesis.gate import ParetoGate
from autopoiesis.models import FailureCluster, FitnessReport, MutationProposal
from autopoiesis.mutation import PatchApplicatorMutationEngine, WorktreeManager
from autopoiesis.telemetry import ClusterEngine, JsonlTelemetrySource


class _ResolveChallenge(CurriculumGenerator):
    def generate_curriculum(self, cluster: FailureCluster, mutation: MutationProposal | None, sandbox_path: Path):
        d = sandbox_path / "tests" / "autopoiesis_synthetic"
        d.mkdir(parents=True, exist_ok=True)
        f = d / f"test_cluster_{cluster.cluster_id}.py"
        f.write_text(
            "import app\ndef test_remediated():\n    assert app.resolve_cmd('foo') == '/usr/bin/foo'\n",
            encoding="utf-8",
        )
        return [f]


def _setup_repo_and_telemetry(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True)
    (repo / "app.py").write_text("def run():\n    return 'hello'\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "import app\ndef test_app():\n    assert app.run() == 'hello'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-qm", "seed"], cwd=str(repo), check=True)

    log_file = tmp_path / "telemetry.jsonl"
    log_file.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T00:00:00Z",
                "tool": "terminal",
                "status": "error",
                "error_message": "exit 127: command not found: foo",
                "exit_code": 127,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return repo, log_file


def test_evaluate_baseline_reports_health_and_counts(tmp_path: Path):
    (tmp_path / "test_ok.py").write_text(
        "def test_a():\n    assert 1 == 1\ndef test_b():\n    assert 2 == 2\n",
        encoding="utf-8",
    )
    ev = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q test_ok.py")
    base = ev.evaluate_baseline(tmp_path)
    assert base.candidate_id == "baseline"
    assert base.golden_tests_passed == 2
    assert base.golden_tests_failed == 0
    assert base.p95_latency_ms > 0
    assert base.details["baseline_healthy"] is True

    (tmp_path / "test_bad.py").write_text("def test_fail():\n    assert 1 == 2\n", encoding="utf-8")
    ev_bad = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q test_bad.py")
    base_bad = ev_bad.evaluate_baseline(tmp_path)
    assert base_bad.golden_tests_failed == 1
    assert base_bad.details["baseline_healthy"] is False


def test_engine_rejects_candidate_exceeding_baseline_latency_envelope(tmp_path: Path):
    repo, log_file = _setup_repo_and_telemetry(tmp_path)

    def _slow_fix(cluster: FailureCluster, sandbox_path: Path):
        (sandbox_path / "app.py").write_text(
            "import time\n"
            "def run():\n    time.sleep(0.08)\n    return 'hello'\n\n"
            "def resolve_cmd(name: str) -> str:\n    return f'/usr/bin/{name}'\n",
            encoding="utf-8",
        )
        return ["app.py"]

    engine = AutopoiesisEngine(
        telemetry_source=JsonlTelemetrySource(log_file),
        cluster_engine=ClusterEngine(),
        worktree_manager=WorktreeManager(repo, tmp_path / "worktrees"),
        mutation_engine=PatchApplicatorMutationEngine("repo", mutator_fn=_slow_fix),
        curriculum_generator=_ResolveChallenge(),
        fitness_evaluator=SubprocessFitnessEvaluator(golden_test_cmd="pytest -q test_app.py"),
        pareto_gate=ParetoGate(max_allowed_latency_degradation_pct=2.0),
        deployment_manager=GitPromotionManager(repo, release_branch="main"),
        enforce_red_first=True,
    )

    report = engine.run_cycle(dry_run=False)
    assert report["baseline"] is not None
    assert report["baseline"]["tests_passed"] == 1
    assert report["baseline"]["tests_failed"] == 0
    assert report["baseline"]["healthy"] is True
    assert report["promoted"] is False
    assert report["status"] == "evaluated_not_promoted"
    assert report["verdict"]["is_pareto_dominant"] is False
    assert report["verdict"]["performance_acceptable"] is False
    assert any("Performance degradation" in r for r in report["verdict"]["rejection_reasons"])


def test_pareto_gate_latency_boundary_2pct():
    gate = ParetoGate(max_allowed_latency_degradation_pct=2.0)

    def _rep(cid: str, latency: float) -> FitnessReport:
        return FitnessReport(
            candidate_id=cid,
            test_pass_rate=1.0,
            golden_tests_passed=10,
            golden_tests_failed=0,
            synthetic_tests_passed=1,
            synthetic_tests_failed=0,
            target_defect_rate=0.0,
            p95_latency_ms=latency,
            memory_peak_mb=50.0,
            opsec_passed=True,
            audit_chain_valid=True,
        )

    baseline = _rep("baseline", 100.0)
    assert gate.evaluate_candidate(_rep("c_ok", 102.0), baseline_report=baseline).is_pareto_dominant is True

    slow = gate.evaluate_candidate(_rep("c_slow", 102.1), baseline_report=baseline)
    assert slow.is_pareto_dominant is False
    assert slow.performance_acceptable is False
    assert any("Performance degradation" in r for r in slow.rejection_reasons)

    dropped = _rep("c_dropped", 100.0)
    dropped.golden_tests_passed = 9
    verdict_dropped = gate.evaluate_candidate(dropped, baseline_report=baseline)
    assert verdict_dropped.is_pareto_dominant is False
    assert verdict_dropped.zero_regression is False
    assert any("golden passed count dropped" in r for r in verdict_dropped.rejection_reasons)
