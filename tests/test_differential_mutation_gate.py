"""Regression tests for Work Item 2: Differential mutation testing & anti-trivial gate."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from autopoiesis.evaluator import SubprocessFitnessEvaluator, _is_trivial_test_file
from autopoiesis.gate import ParetoGate
from autopoiesis.models import FitnessReport, MutationProposal


def _init_git_repo(repo: Path, app_src: str, test_src: str) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True)
    (repo / "calc.py").write_text(app_src, encoding="utf-8")
    (repo / "test_calc.py").write_text(test_src, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-qm", "seed"], cwd=str(repo), check=True)


def test_evaluator_wires_differential_mutation_tester_and_kills_all_mutants(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_git_repo(
        repo,
        app_src="def compute(x):\n    return x\n",
        test_src="import calc\ndef test_compute():\n    assert calc.compute(10) == 15\n",
    )
    # Apply minimal patch
    (repo / "calc.py").write_text("def compute(x):\n    return x + 5\n", encoding="utf-8")
    diff = subprocess.check_output(["git", "-C", str(repo), "diff"], text=True)

    synth = repo / "test_synth.py"
    synth.write_text("import calc\ndef test_s():\n    assert calc.compute(2) == 7\n", encoding="utf-8")

    proposal = MutationProposal(
        proposal_id="mut_clean",
        cluster_id="c_mut",
        target_repo="repo",
        target_files=["calc.py"],
        diff=diff,
        branch_name="cand",
        worktree_path=str(repo),
        rationale="fix compute",
    )
    ev = SubprocessFitnessEvaluator(
        golden_test_cmd="pytest -q test_calc.py",
        enable_mutation_testing=True,
    )
    report = ev.evaluate(proposal, [synth])

    assert report.mutation_kill_score == 1.0
    mt = report.details["mutation_testing"]
    assert mt["measured"] is True
    assert mt["total_mutants"] == 2
    assert mt["killed_mutants"] == 2
    assert mt["survived_mutants"] == 0
    # Worktree cleanliness: mutation testing must not pollute sandbox with .pytest_cache or __pycache__
    assert not (repo / ".pytest_cache").exists()
    assert list(repo.rglob("__pycache__")) == []

    verdict = ParetoGate(min_mutation_kill_score=1.0).evaluate_candidate(report)
    assert verdict.is_pareto_dominant is True


def test_evaluator_and_gate_reject_patch_with_surviving_mutants(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_git_repo(
        repo,
        app_src="def compute(x):\n    return x\n",
        test_src="import calc\ndef test_compute():\n    assert calc.compute(10) == 15\n",
    )
    # Patch includes dead bloat line whose mutants are never killed by tests
    (repo / "calc.py").write_text(
        "def compute(x):\n    bloat = x + 99\n    return x + 5\n",
        encoding="utf-8",
    )
    diff = subprocess.check_output(["git", "-C", str(repo), "diff"], text=True)

    synth = repo / "test_synth.py"
    synth.write_text("import calc\ndef test_s():\n    assert calc.compute(2) == 7\n", encoding="utf-8")

    proposal = MutationProposal(
        proposal_id="mut_bloated",
        cluster_id="c_mut",
        target_repo="repo",
        target_files=["calc.py"],
        diff=diff,
        branch_name="cand",
        worktree_path=str(repo),
        rationale="bloated fix",
    )
    ev = SubprocessFitnessEvaluator(
        golden_test_cmd="pytest -q test_calc.py",
        min_mutation_kill_score=1.0,
    )
    report = ev.evaluate(proposal, [synth])

    assert report.mutation_kill_score is not None
    assert report.mutation_kill_score < 1.0
    assert report.details["mutation_testing"]["survived_mutants"] >= 2

    verdict = ParetoGate(min_mutation_kill_score=1.0).evaluate_candidate(report)
    assert verdict.is_pareto_dominant is False
    assert any("Mutation Kill Score failure" in r for r in verdict.rejection_reasons)


def test_pareto_gate_rejects_unmeasured_mutation_score_when_required_unless_exempt():
    gate = ParetoGate(min_mutation_kill_score=0.8)

    unmeasured = FitnessReport(
        candidate_id="mut_unmeasured",
        test_pass_rate=1.0,
        golden_tests_passed=5,
        golden_tests_failed=0,
        synthetic_tests_passed=1,
        synthetic_tests_failed=0,
        target_defect_rate=0.0,
        p95_latency_ms=10.0,
        memory_peak_mb=50.0,
        opsec_passed=True,
        audit_chain_valid=True,
        mutation_kill_score=None,
        details={"mutation_testing": {"measured": False, "reason": "no mutant could be generated"}},
    )
    verdict = gate.evaluate_candidate(unmeasured)
    assert verdict.is_pareto_dominant is False
    assert any("Mutation Kill Score unmeasured" in r for r in verdict.rejection_reasons)

    exempt = FitnessReport(
        candidate_id="mut_exempt",
        test_pass_rate=1.0,
        golden_tests_passed=5,
        golden_tests_failed=0,
        synthetic_tests_passed=1,
        synthetic_tests_failed=0,
        target_defect_rate=0.0,
        p95_latency_ms=10.0,
        memory_peak_mb=50.0,
        opsec_passed=True,
        audit_chain_valid=True,
        mutation_kill_score=None,
        details={"mutation_testing_exempt": True},
    )
    verdict_exempt = gate.evaluate_candidate(exempt)
    assert verdict_exempt.is_pareto_dominant is True


@pytest.mark.parametrize(
    "body",
    [
        "assert True",
        "assert 1",
        "assert 'nonempty'",
        "assert not False",
        "assert not 0",
        "assert 1 == 1",
        "assert 'a' == 'a'",
        "assert 2 + 2 == 4",
        "assert True and (3 > 1)",
        "x = 42\n    assert 1 == 1",
        "x = 42\n    assert x == x",
        "import app\n    assert True or app.broken()",
        "import app\n    assert 1 or app.broken()",
        "import app\n    assert (True if True else app.broken())",
        "import app\n    assert (app.broken() if False else True)",
        "import app\n    if False:\n        assert app.broken()\n    assert True",
        "1 + 1",
        "return None",
        "x = 1",
        "pass",
    ],
)
def test_trivial_assertion_bypasses_are_detected(tmp_path: Path, body: str):
    f = tmp_path / "test_triv.py"
    f.write_text(f"def test_sneaky():\n    {body}\n", encoding="utf-8")
    assert _is_trivial_test_file(f) is True


@pytest.mark.parametrize(
    "body",
    [
        "import app\n    assert app.run() == 'ok'",
        "assert False",
        "import pytest\n    with pytest.raises(ValueError):\n        int('bad')",
    ],
)
def test_non_trivial_assertions_are_allowed(tmp_path: Path, body: str):
    f = tmp_path / "test_real.py"
    f.write_text(f"def test_real():\n    {body}\n", encoding="utf-8")
    assert _is_trivial_test_file(f) is False
