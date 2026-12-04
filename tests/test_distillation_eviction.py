"""Regression tests for Work Item 4: Harpe/Kibisis active invariants eviction."""

from __future__ import annotations

import json
import math
import subprocess
from pathlib import Path

import pytest

from autopoiesis.config import AutopoiesisConfig, load_config
from autopoiesis.curriculum import CurriculumGenerator
from autopoiesis.deployment import GitPromotionManager, PromotionError
from autopoiesis.engine import AutopoiesisEngine
from autopoiesis.models import FailureCluster, MutationProposal, ParetoVerdict
from autopoiesis.mutation import PatchApplicatorMutationEngine


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _write_live_like_invariants(tmp_path: Path) -> tuple[Path, Path, str]:
    inv_json = tmp_path / "active_invariants.json"
    inv_txt = tmp_path / "active_invariants.txt"
    cmd_content = (
        "terminal: 'command not found' (exit 127) recurs; "
        "confirm the binary is on PATH (command -v NAME) before invoking it."
    )
    payload = {
        "schema_version": 3,
        "engine_version": "3.14.0",
        "tokens_consumed": 100,
        "budget_available": 400,
        "included_count": 3,
        "active_invariants": [
            {
                "id": "terminal.command_not_found",
                "priority": 1,
                "status": "regressed",
                "content": cmd_content,
            },
            {
                "id": "terminal.foreground_background",
                "priority": 2,
                "status": "regressed",
                "content": "terminal: never end a foreground command with '&'.",
            },
            {
                "id": "execute_code.timeout",
                "priority": 43,
                "status": "graduated",
                "content": "execute_code: calls are timing out; reduce batch size.",
            },
        ],
    }
    inv_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    inv_txt.write_text(
        "\n".join(f"- {r['content']}" for r in payload["active_invariants"]) + "\n",
        encoding="utf-8",
    )
    return inv_json, inv_txt, cmd_content


def _setup_promotion_worktree(tmp_path: Path, monkeypatch, cluster_id: str = "terminal.command_not_found"):
    for k, v in (
        ("GIT_AUTHOR_NAME", "t"),
        ("GIT_AUTHOR_EMAIL", "t@example.com"),
        ("GIT_COMMITTER_NAME", "t"),
        ("GIT_COMMITTER_EMAIL", "t@example.com"),
    ):
        monkeypatch.setenv(k, v)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("v = 1\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".autopoiesis/\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "seed")

    wt = tmp_path / "wt1"
    _git(repo, "worktree", "add", "-q", "-b", "cand1", str(wt), "main")
    (wt / "app.py").write_text("v = 2\n", encoding="utf-8")

    mutation = MutationProposal(
        proposal_id="mut_distill_1",
        cluster_id=cluster_id,
        target_repo="repo",
        target_files=["app.py"],
        diff="+v = 2",
        branch_name="cand1",
        worktree_path=str(wt),
        rationale=f"fix {cluster_id}",
    )
    verdict = ParetoVerdict(
        candidate_id="mut_distill_1",
        is_pareto_dominant=True,
        zero_regression=True,
        defect_eliminated=True,
        performance_acceptable=True,
        security_verified=True,
        reclaimed_prompt_tokens=35,
    )
    return repo, wt, mutation, verdict


def test_config_loads_invariants_paths_and_eval_options(tmp_path: Path):
    cfg_path = tmp_path / "autopoiesis.yaml"
    cfg_path.write_text(
        "version: 1\n"
        "project:\n  name: p\n  repo_path: '.'\n"
        "evaluation:\n"
        "  enable_mutation_testing: true\n"
        "  min_mutation_kill_score: 0.9\n"
        "  env_strip: ['CI', 'SECRET']\n"
        "  python_path: 'src'\n"
        "deployment:\n"
        "  branch: 'main'\n"
        "  auto_merge: false\n"
        "  invariants_json_path: '/tmp/inv.json'\n"
        "  invariants_txt_path: '/tmp/inv.txt'\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.evaluation.enable_mutation_testing is True
    assert cfg.evaluation.min_mutation_kill_score == 0.9
    assert cfg.evaluation.env_strip == ["CI", "SECRET"]
    assert cfg.evaluation.python_path == "src"
    assert cfg.deployment.invariants_json_path == "/tmp/inv.json"
    assert cfg.deployment.invariants_txt_path == "/tmp/inv.txt"


def test_promotion_evicts_invariant_preserves_prompt_graduated_and_is_idempotent(tmp_path: Path, monkeypatch):
    inv_json, inv_txt, cmd_content = _write_live_like_invariants(tmp_path)
    repo, _wt, mutation, verdict = _setup_promotion_worktree(
        tmp_path, monkeypatch, cluster_id="terminal.command_not_found"
    )

    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    receipt = mgr.promote_mutation(mutation, verdict)

    expected_tokens = math.ceil(len(cmd_content) / 4)
    assert receipt.distilled_prompt_invariants == ["terminal.command_not_found"]
    assert receipt.reclaimed_prompt_tokens == expected_tokens

    updated = json.loads(inv_json.read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in updated["active_invariants"]}
    assert by_id["terminal.command_not_found"]["status"] == "graduated_to_code"
    distilled_meta = by_id["terminal.command_not_found"]["distilled"]
    assert distilled_meta["release_id"] == receipt.release_id
    assert distilled_meta["commit_sha"] == receipt.commit_sha
    assert distilled_meta["at"] == receipt.merged_at
    # Other active invariants are untouched, including Telarch's prompt-active "graduated" status
    assert by_id["terminal.foreground_background"]["status"] == "regressed"
    assert by_id["execute_code.timeout"]["status"] == "graduated"
    assert updated["included_count"] == 2
    assert updated["tokens_consumed"] == 100 - expected_tokens

    txt = inv_txt.read_text(encoding="utf-8")
    assert "command not found" not in txt
    assert "foreground command" in txt
    assert "execute_code: calls are timing out" in txt

    # Attestation card records real reclaimed tokens
    card = json.loads((repo / ".autopoiesis" / "attestations" / f"{receipt.release_id}.json").read_text())
    assert card["reclaimed_tokens"] == expected_tokens

    # Idempotency: re-promoting for the same already-graduated invariant does not corrupt JSON or double-count
    wt2 = tmp_path / "wt2"
    _git(repo, "worktree", "add", "-q", "-b", "cand2", str(wt2), "main")
    (wt2 / "app.py").write_text("v = 3\n", encoding="utf-8")
    mut2 = MutationProposal(
        proposal_id="mut_distill_2",
        cluster_id="terminal.command_not_found",
        target_repo="repo",
        target_files=["app.py"],
        diff="+v = 3",
        branch_name="cand2",
        worktree_path=str(wt2),
        rationale="second pass",
    )
    receipt2 = mgr.promote_mutation(mut2, verdict)
    assert receipt2.distilled_prompt_invariants == []
    assert receipt2.reclaimed_prompt_tokens == 0

    after_second = json.loads(inv_json.read_text(encoding="utf-8"))
    by_id2 = {r["id"]: r for r in after_second["active_invariants"]}
    assert by_id2["terminal.command_not_found"]["distilled"] == distilled_meta
    assert "command not found" not in inv_txt.read_text(encoding="utf-8")


def test_failed_promotion_does_not_touch_invariants_files(tmp_path: Path, monkeypatch):
    inv_json, inv_txt, _ = _write_live_like_invariants(tmp_path)
    before_json = inv_json.read_text(encoding="utf-8")
    before_txt = inv_txt.read_text(encoding="utf-8")

    repo, wt, mutation, verdict = _setup_promotion_worktree(tmp_path, monkeypatch)
    # Revert worktree change so commit fails -> PromotionError
    (wt / "app.py").write_text("v = 1\n", encoding="utf-8")

    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    with pytest.raises(PromotionError):
        mgr.promote_mutation(mutation, verdict)

    assert inv_json.read_text(encoding="utf-8") == before_json
    assert inv_txt.read_text(encoding="utf-8") == before_txt


def test_corrupt_invariants_json_fails_closed_before_advancing_release_branch(tmp_path: Path, monkeypatch):
    inv_json = tmp_path / "active_invariants.json"
    inv_txt = tmp_path / "active_invariants.txt"
    inv_json.write_text("{not valid json", encoding="utf-8")
    inv_txt.write_text("- keep me\n", encoding="utf-8")

    repo, _wt, mutation, verdict = _setup_promotion_worktree(tmp_path, monkeypatch)
    tip_before = _git(repo, "rev-parse", "main")

    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    with pytest.raises(PromotionError, match="unreadable or corrupt"):
        mgr.promote_mutation(mutation, verdict)

    # Release branch must remain at old tip; no unattested partial promotion
    assert _git(repo, "rev-parse", "main") == tip_before
    assert not (repo / ".autopoiesis" / "attestations").exists()

    # Non-UTF-8 bytes in invariants_json also fail closed before touching main
    inv_json.write_bytes(b"\xff\xfeinvalid")
    with pytest.raises(PromotionError, match="unreadable or corrupt"):
        mgr.promote_mutation(mutation, verdict)
    assert _git(repo, "rev-parse", "main") == tip_before


def test_non_utf8_invariants_txt_recovers_atomically_without_skipping_attestation(tmp_path: Path, monkeypatch):
    inv_json, inv_txt, _ = _write_live_like_invariants(tmp_path)
    inv_txt.write_bytes(b"\xff\xfeinvalid")

    repo, _wt, mutation, verdict = _setup_promotion_worktree(
        tmp_path, monkeypatch, cluster_id="terminal.command_not_found"
    )
    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    receipt = mgr.promote_mutation(mutation, verdict)
    assert receipt.distilled_prompt_invariants == ["terminal.command_not_found"]
    assert (repo / ".autopoiesis" / "attestations" / f"{receipt.release_id}.json").is_file()
    # active_invariants.txt was atomically healed to valid UTF-8 excluding the graduated rule
    healed = inv_txt.read_text(encoding="utf-8")
    assert "command not found" not in healed
    assert "foreground command" in healed


def test_signature_match_preserves_negations_and_multiword_slugs(tmp_path: Path, monkeypatch):
    inv_json = tmp_path / "active_invariants.json"
    inv_txt = tmp_path / "active_invariants.txt"
    payload = {
        "schema_version": 3,
        "active_invariants": [
            {
                "id": "terminal.command_not_found",
                "status": "regressed",
                "content": "terminal: command not found",
            },
            {
                "id": "skill_view.not_found",
                "status": "regressed",
                "content": "skill_view: target not found",
            },
        ],
    }
    inv_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    repo, _wt, mutation, verdict = _setup_promotion_worktree(
        tmp_path, monkeypatch, cluster_id="c_file_missing"
    )
    mutation.rationale = "fix file not found"
    cluster_term = FailureCluster(
        cluster_id="c_file_missing",
        tool="terminal",
        failure_class="terminal.missing_path",
        template="file not found: /tmp/foo",
        occurrences=2,
        recent_24h_occurrences=2,
    )
    mgr = GitPromotionManager(
        repo, release_branch="main", invariants_json_path=inv_json, invariants_txt_path=inv_txt
    )
    receipt = mgr.promote_mutation(mutation, verdict, cluster=cluster_term)
    assert receipt.distilled_prompt_invariants == []
    by_id = {r["id"]: r for r in json.loads(inv_json.read_text())["active_invariants"]}
    assert by_id["terminal.command_not_found"]["status"] == "regressed"
    assert by_id["skill_view.not_found"]["status"] == "regressed"

    # Also verify negation is never dropped on skill_view.not_found
    wt2 = tmp_path / "wt_skill"
    _git(repo, "worktree", "add", "-q", "-b", "cand_skill", str(wt2), "main")
    (wt2 / "app.py").write_text("v = 3\n", encoding="utf-8")
    mut2 = MutationProposal(
        proposal_id="mut_skill",
        cluster_id="c_yaml",
        target_repo="repo",
        target_files=["app.py"],
        diff="+v = 3",
        branch_name="cand_skill",
        worktree_path=str(wt2),
        rationale="found malformed yaml in skill",
    )
    cluster_skill = FailureCluster(
        cluster_id="c_yaml",
        tool="skill_view",
        failure_class="skill_view.parse_err",
        template="found malformed yaml in skill",
        occurrences=2,
        recent_24h_occurrences=2,
    )
    receipt2 = mgr.promote_mutation(mut2, verdict, cluster=cluster_skill)
    assert receipt2.distilled_prompt_invariants == []
    by_id2 = {r["id"]: r for r in json.loads(inv_json.read_text())["active_invariants"]}
    assert by_id2["skill_view.not_found"]["status"] == "regressed"


def test_signature_match_does_not_falsely_evict_unrelated_or_retired_invariants(tmp_path: Path, monkeypatch):
    inv_json = tmp_path / "active_invariants.json"
    inv_txt = tmp_path / "active_invariants.txt"
    payload = {
        "schema_version": 3,
        "tokens_consumed": 80,
        "included_count": 2,
        "active_invariants": [
            {
                "id": "terminal.foreground_background",
                "status": "regressed",
                "content": "terminal: never end a foreground command with '&'.",
            },
            {
                "id": "io",
                "status": "regressed",
                "content": "short id that must not substring-match 'remediation'.",
            },
            {
                "id": "terminal.old_rule",
                "status": "retired",
                "content": "already retired rule should never be re-credited.",
            },
        ],
        "invariants": {
            "terminal.foreground_background": {"status": "regressed", "injectable": True},
        },
        "efficacy_tracker": {
            "terminal.foreground_background": {"status": "regressed", "injectable": True},
        },
    }
    inv_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    repo, _wt, mutation, verdict = _setup_promotion_worktree(
        tmp_path, monkeypatch, cluster_id="hashed_cluster_xyz"
    )
    mutation.rationale = "Autogenous remediation for cluster hashed_cluster_xyz (command failed with exit code <NUM>)"
    cluster = FailureCluster(
        cluster_id="hashed_cluster_xyz",
        tool="terminal",
        failure_class="terminal.generic_failure",
        template="command failed with exit code <NUM>",
        occurrences=3,
        recent_24h_occurrences=3,
    )
    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    receipt = mgr.promote_mutation(mutation, verdict, cluster=cluster)
    assert receipt.distilled_prompt_invariants == []
    assert receipt.reclaimed_prompt_tokens == 0

    after = json.loads(inv_json.read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in after["active_invariants"]}
    assert by_id["terminal.foreground_background"]["status"] == "regressed"
    assert by_id["io"]["status"] == "regressed"
    assert by_id["terminal.old_rule"]["status"] == "retired"
    assert after["invariants"]["terminal.foreground_background"]["status"] == "regressed"


def test_eviction_syncs_telarch_v3_invariants_and_efficacy_tracker_maps(tmp_path: Path, monkeypatch):
    inv_json, inv_txt, _ = _write_live_like_invariants(tmp_path)
    data = json.loads(inv_json.read_text(encoding="utf-8"))
    data["invariants"] = {
        "terminal.command_not_found": {
            "id": "terminal.command_not_found",
            "status": "regressed",
            "injectable": True,
            "distilled": None,
        }
    }
    data["efficacy_tracker"] = {
        "terminal.command_not_found": {
            "status": "regressed",
            "injectable": True,
        }
    }
    inv_json.write_text(json.dumps(data, indent=2), encoding="utf-8")

    repo, _wt, mutation, verdict = _setup_promotion_worktree(
        tmp_path, monkeypatch, cluster_id="terminal.command_not_found"
    )
    mgr = GitPromotionManager(
        repo,
        release_branch="main",
        invariants_json_path=inv_json,
        invariants_txt_path=inv_txt,
    )
    receipt = mgr.promote_mutation(mutation, verdict)
    updated = json.loads(inv_json.read_text(encoding="utf-8"))
    assert updated["invariants"]["terminal.command_not_found"]["status"] == "graduated_to_code"
    assert updated["invariants"]["terminal.command_not_found"]["injectable"] is False
    assert updated["invariants"]["terminal.command_not_found"]["distilled"]["release_id"] == receipt.release_id
    assert updated["efficacy_tracker"]["terminal.command_not_found"]["status"] == "graduated_to_code"
    assert updated["efficacy_tracker"]["terminal.command_not_found"]["injectable"] is False



def test_engine_end_to_end_evicts_matching_invariant_by_tool_and_signature(tmp_path: Path):
    inv_json, inv_txt, cmd_content = _write_live_like_invariants(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "app.py").write_text("def run():\n    return 'hello'\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "import app\ndef test_app():\n    assert app.run() == 'hello'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "seed")

    telemetry = tmp_path / "telemetry.jsonl"
    telemetry.write_text(
        json.dumps(
            {
                "sequence": 1,
                "tool": "terminal",
                "status": "error",
                "exit_code": 127,
                "error_message": "exit 127: command not found: foo",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    class _Challenge(CurriculumGenerator):
        def generate_curriculum(self, cluster: FailureCluster, mutation, sandbox_path: Path):
            d = sandbox_path / "tests" / "autopoiesis_synthetic"
            d.mkdir(parents=True, exist_ok=True)
            f = d / f"test_cluster_{cluster.cluster_id}.py"
            f.write_text(
                "import app\ndef test_fix():\n    assert app.resolve_cmd('foo') == '/usr/bin/foo'\n",
                encoding="utf-8",
            )
            return [f]

    def _apply_fix(cluster: FailureCluster, sandbox_path: Path):
        (sandbox_path / "app.py").write_text(
            "def run():\n    return 'hello'\n\ndef resolve_cmd(name):\n    return f'/usr/bin/{name}'\n",
            encoding="utf-8",
        )
        return ["app.py"]

    config = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "repo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telemetry)},
            "mutation": {"sandbox_dir": str(tmp_path / "sandboxes")},
            "evaluation": {
                "test_command": "pytest -q test_app.py",
                "enforce_red_first": True,
            },
            "deployment": {
                "branch": "main",
                "auto_merge": True,
                "invariants_json_path": str(inv_json),
                "invariants_txt_path": str(inv_txt),
            },
        }
    )
    engine = AutopoiesisEngine.from_config(
        config,
        mutation_engine=PatchApplicatorMutationEngine("repo", mutator_fn=_apply_fix),
        curriculum_generator=_Challenge(),
    )
    report = engine.run_cycle(dry_run=False)

    expected_tokens = math.ceil(len(cmd_content) / 4)
    assert report["status"] == "promoted"
    assert report["promoted"] is True
    assert report["receipt"]["distilled_rules"] == ["terminal.command_not_found"]
    assert report["reclaimed_prompt_tokens"] == expected_tokens
    assert report["reclaimed_tokens"] == expected_tokens
    assert "command not found" not in inv_txt.read_text(encoding="utf-8")
    assert "foreground command" in inv_txt.read_text(encoding="utf-8")
