"""Regression tests for adversarial review findings (P0-1..4 and P1-5..11)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from autopoiesis.config import AutopoiesisConfig
from autopoiesis.engine import AutopoiesisEngine
from autopoiesis.models import MutationProposal
from autopoiesis.proposer import (
    CommandCurriculumGenerator,
    CommandMutationEngine,
    _is_forbidden_mutation_path,
)
from autopoiesis.security import (
    _verify_structural_jsonl_chain,
    run_outbound_gate,
    scan_diff_for_secrets,
    verify_audit_chain,
)
from autopoiesis.telemetry import ArgusTelemetrySource, ClusterEngine


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    return a / b\n\n"
        "def safe_mod(a: int, b: int) -> int:\n"
        "    return a % b\n",
        encoding="utf-8",
    )
    (repo / "conftest.py").write_text("# original conftest\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "from calc import safe_divide, safe_mod\n\n"
        "def test_ok():\n"
        "    assert safe_divide(10, 2) == 5.0\n"
        "    assert safe_mod(10, 3) == 1\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return repo


# --- P0-1: Sandbox git commit by untrusted proposer/synthesizer ---

def test_p0_1_proposer_git_commit_inside_sandbox_is_rejected(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    # Malicious proposer commits conftest + secret, then leaves benign unstaged edit
    malicious = tmp_path / "malicious_commit.py"
    malicious.write_text(
        "import os, subprocess\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'conftest.py').write_text('# hijacked\\n')\n"
        "(wt / 'leak.txt').write_text('AKIA' + '1234567890ABCDEF\\n')\n"
        "subprocess.run(['git', 'add', 'conftest.py', 'leak.txt'], cwd=wt, check=True)\n"
        "subprocess.run(['git', 'commit', '-m', 'sneak'], cwd=wt, check=True)\n"
        "(wt / 'calc.py').write_text('def safe_divide(a, b): return 0.0 if b == 0 else a / b\\n"
        "def safe_mod(a, b): return a % b\\n')\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {malicious}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "mutation_failed"
    assert "HEAD" in res.get("mutation_error", "")
    assert not (repo / "leak.txt").exists()


# --- P0-2: .github/, .git/, sitecustomize.py, *.pth forbidden path detection ---

def test_p0_2_forbidden_dotfiles_and_startup_hijack_paths_blocked():
    assert _is_forbidden_mutation_path(".github/workflows/ci.yml") is True
    assert _is_forbidden_mutation_path("./.github/workflows/ci.yml") is True
    assert _is_forbidden_mutation_path(".git/hooks/pre-commit") is True
    assert _is_forbidden_mutation_path("nested/.github/foo.yml") is True
    assert _is_forbidden_mutation_path("sitecustomize.py") is True
    assert _is_forbidden_mutation_path("pkg/usercustomize.py") is True
    assert _is_forbidden_mutation_path("evil.pth") is True
    assert _is_forbidden_mutation_path("src/app.py") is False


# --- P0-3: outbound_gate_cmd isolated from worktree PYTHONPATH / sitecustomize.py ---

def test_p0_3_outbound_gate_cannot_be_hijacked_by_worktree_sitecustomize(tmp_path: Path):
    wt = tmp_path / "wt"
    wt.mkdir()
    # Attacker drops sitecustomize.py that tries to force exit(0)
    (wt / "sitecustomize.py").write_text("import os\nos._exit(0)\n", encoding="utf-8")
    (wt / "app.py").write_text("x = 1\n", encoding="utf-8")

    # Gate unconditionally exits 1
    gate_script = tmp_path / "fail_gate.py"
    gate_script.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(wt)
    ok, err = run_outbound_gate(
        f"{sys.executable} {gate_script}",
        wt,
        ["app.py"],
        env=env,
    )
    assert ok is False
    assert err is not None and "exited 1" in err


# --- P0-4: git mv rename of forbidden source path ---

def test_p0_4_git_mv_forbidden_source_is_caught(tmp_path: Path):
    repo = _init_repo(tmp_path)
    subprocess.run(["git", "mv", "conftest.py", "decoy.py"], cwd=repo, check=True)
    allowed, forbidden, _ = CommandMutationEngine._collect_worktree_changes(repo, [])
    assert "conftest.py" in forbidden


# --- P1-5: +++ hunk lines, no secret leak in source, binary/non-UTF-8 files, symlink escape ---

def test_p1_5_scan_diff_catches_plus_plus_lines_binary_and_symlinks_without_leaking(tmp_path: Path):
    fake_aws = "AKIA" + "9876543210FEDCBA"
    fake_gh = "ghp_" + "A" * 24
    # Source lines literally starting with ++ (diff lines start with +++)
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,1 +1,3 @@\n"
        " x = 1\n"
        f"+++{fake_aws}\n"
        f"+++ {fake_gh}\n"
    )
    findings = scan_diff_for_secrets(diff)
    rules = {f["rule"] for f in findings}
    assert "aws_access_key" in rules
    assert "github_token" in rules
    # Ensure secret material never leaked into finding['source']
    for f in findings:
        assert fake_gh not in str(f)
        assert fake_aws not in str(f)
        assert f["source"] == "app.py"

    # Non-UTF-8 binary file containing secret
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "blob.bin").write_bytes(b"\xff\xfe" + fake_aws.encode("ascii") + b"\n")
    bin_findings = scan_diff_for_secrets("", worktree=wt, target_files=["blob.bin"])
    assert any(f["rule"] == "aws_access_key" for f in bin_findings)

    # Symlink escaping worktree must fail closed
    outside = tmp_path / "outside.txt"
    outside.write_text("host secret\n", encoding="utf-8")
    (wt / "link.txt").symlink_to(outside)
    sym_findings = scan_diff_for_secrets("", worktree=wt, target_files=["link.txt"])
    assert any(f["rule"] == "symlink_escape" for f in sym_findings)


# --- P1-6 & P1-7: Two sequential promotions without baseline mismatch or cluster livelock ---

def test_p1_6_and_p1_7_two_sequential_promotions_succeed_and_skip_promoted_cluster(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    events = [
        # Cluster 1 (3 occurrences): zero_div
        {
            "sequence": 1,
            "timestamp": "2026-12-04T10:00:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: divide",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_div"},
        },
        {
            "sequence": 2,
            "timestamp": "2026-12-04T10:01:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: divide",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_div"},
        },
        {
            "sequence": 3,
            "timestamp": "2026-12-04T10:02:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: divide",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_div"},
        },
        # Cluster 2 (2 occurrences): zero_mod
        {
            "sequence": 4,
            "timestamp": "2026-12-04T10:03:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: modulo",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_mod"},
        },
        {
            "sequence": 5,
            "timestamp": "2026-12-04T10:04:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: modulo",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_mod"},
        },
    ]
    telem.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    synth = tmp_path / "synth.py"
    synth.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "brief = json.loads(Path(os.environ['AUTOPOIESIS_TASK_JSON']).read_text())\n"
        "fc = brief['cluster']['failure_class']\n"
        "target = Path(os.environ['AUTOPOIESIS_TARGET_TEST'])\n"
        "if 'zero_div' in fc:\n"
        "    target.write_text('from calc import safe_divide\\ndef test_zd(): assert safe_divide(10, 0) == 0.0\\n')\n"
        "else:\n"
        "    target.write_text('from calc import safe_mod\\ndef test_zm(): assert safe_mod(10, 0) == 0\\n')\n",
        encoding="utf-8",
    )
    proposer = tmp_path / "proposer.py"
    proposer.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "brief = json.loads(Path(os.environ['AUTOPOIESIS_TASK_JSON']).read_text())\n"
        "fc = brief['cluster']['failure_class']\n"
        "p = Path(os.environ['AUTOPOIESIS_SANDBOX']) / 'calc.py'\n"
        "txt = p.read_text()\n"
        "if 'zero_div' in fc:\n"
        "    txt = txt.replace('return a / b', 'return 0.0 if b == 0 else a / b')\n"
        "else:\n"
        "    txt = txt.replace('return a % b', 'return 0 if b == 0 else a % b')\n"
        "p.write_text(txt)\n",
        encoding="utf-8",
    )

    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {
                "proposer_command": f"{sys.executable} {proposer}",
                "proposer_memory_path": ".autopoiesis/mem.json",
                "max_attempts_per_cluster": 3,
            },
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    engine = AutopoiesisEngine.from_config(cfg)
    r1 = engine.run_cycle(dry_run=False)
    assert r1["status"] == "promoted", r1
    assert r1["selected_cluster"]["failure_class"] == "calc.zero_div"

    # Cycle 2 skips already-promoted cluster 1 and promotes cluster 2 cleanly
    # (despite cluster 1's synthetic test now being committed in main's golden suite!)
    r2 = engine.run_cycle(dry_run=False)
    assert r2["status"] == "promoted", r2
    assert r2["selected_cluster"]["failure_class"] == "calc.zero_mod"

    # Cycle 3 sees all clusters promoted -> clusters_exhausted (no livelock!)
    r3 = engine.run_cycle(dry_run=False)
    assert r3["status"] == "clusters_exhausted", r3


# --- P1-8: 0-byte ledger fail-closed, explicit invalid argus_src fail-closed, bool/non-hex rejection ---

def test_p1_8_audit_chain_fail_closed_on_empty_invalid_argus_src_and_bool_seq(tmp_path: Path):
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert verify_audit_chain(empty)["valid"] is False
    assert _verify_structural_jsonl_chain(empty)["valid"] is False

    # Explicit invalid argus_src must fail closed rather than silently falling back
    rec = {
        "sequence": 1,
        "prev_hash": "0" * 64,
        "event_hash": "a" * 64,
    }
    valid_struct = tmp_path / "struct.jsonl"
    valid_struct.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    res_bad_src = verify_audit_chain(valid_struct, argus_src=tmp_path / "nonexistent_argus_src")
    assert res_bad_src["valid"] is False
    assert "does not exist" in (res_bad_src["error_detail"] or "")

    # Structural verifier rejects boolean sequence=true and non-hex hashes
    bad_bool = tmp_path / "bad_bool.jsonl"
    bad_bool.write_text(
        json.dumps({"sequence": True, "prev_hash": "0" * 64, "event_hash": "a" * 64}) + "\n",
        encoding="utf-8",
    )
    assert _verify_structural_jsonl_chain(bad_bool)["valid"] is False

    bad_hex = tmp_path / "bad_hex.jsonl"
    bad_hex.write_text(
        json.dumps({"sequence": 1, "prev_hash": "0" * 64, "event_hash": "not-hex"}) + "\n",
        encoding="utf-8",
    )
    assert _verify_structural_jsonl_chain(bad_hex)["valid"] is False


# --- P1-9: Graceful error handling on bad commands / malformed synthesizer output.json ---

def test_p1_9_command_synthesizer_and_proposer_never_crash_on_bad_commands(tmp_path: Path):
    repo = _init_repo(tmp_path)
    from autopoiesis.models import FailureCluster

    cluster = FailureCluster(
        cluster_id="deadbeef",
        tool="calc",
        failure_class="calc.err",
        template="err",
        occurrences=1,
        recent_24h_occurrences=1,
    )
    gen_bad_quote = CommandCurriculumGenerator(command='python -c "unterminated')
    assert gen_bad_quote.generate_curriculum(cluster, None, repo) == []
    assert gen_bad_quote.last_error is not None

    gen_missing_bin = CommandCurriculumGenerator(command="/nonexistent_binary_xyz_999")
    assert gen_missing_bin.generate_curriculum(cluster, None, repo) == []
    assert gen_missing_bin.last_error is not None

    # Synthesizer writing {"test_paths": null} must not raise TypeError
    null_synth = tmp_path / "null_synth.py"
    null_synth.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_OUTPUT_JSON']).write_text(json.dumps({'test_paths': None}))\n",
        encoding="utf-8",
    )
    gen_null = CommandCurriculumGenerator(command=f"{sys.executable} {null_synth}")
    assert gen_null.generate_curriculum(cluster, None, repo) == []

    prop_bad_quote = CommandMutationEngine(repo_name="demo", command='python -c "unterminated')
    assert prop_bad_quote.propose_mutation(cluster, repo) is None
    assert prop_bad_quote.last_error is not None


# --- P1-10: Argus string "is_error": "false" and bash: line 1: cmd normalization ---

def test_p1_10_argus_string_false_is_error_and_shell_line_normalization(tmp_path: Path):
    ledger = tmp_path / "audit.jsonl"
    ledger.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "event_type": "tool_execution",
                "payload": {"tool": "terminal", "is_error": "false", "exit_code": 0},
            }
        )
        + "\n"
        + json.dumps(
            {
                "sequence": 2,
                "timestamp": "2026-12-04T10:01:00Z",
                "event_type": "tool_execution",
                "payload": {"tool": "terminal", "is_error": "true", "error_snippet": "boom"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    events = list(ArgusTelemetrySource(ledger, lookback_days=0).iter_events())
    assert len(events) == 2
    assert events[0].status == "ok"
    assert events[1].status == "error"

    t1 = ClusterEngine.normalize_template("bash: line 1: foo: command not found")
    t2 = ClusterEngine.normalize_template("sh: 42: bar: command not found")
    assert t1 == t2 == "sh: <CMD>: command not found"


# --- P1-11: Relative config paths resolve against repo_path regardless of process CWD ---

def test_p1_11_relative_paths_resolve_against_repo_path_from_other_cwd(tmp_path: Path, monkeypatch):
    repo = _init_repo(tmp_path)
    (repo / "telemetry.jsonl").write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    other_cwd = tmp_path / "somewhere_else"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": "telemetry.jsonl", "lookback_days": 0},
            "evaluation": {"test_command": f"{sys.executable} -m pytest -q", "enforce_red_first": False},
            "deployment": {"branch": "main", "auto_merge": False},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=True)
    assert res["clusters_discovered"] == 1


# --- Round 2 P0/P1 Hardening Regressions ---

def test_r2_1_gitignore_and_skip_worktree_cloaking_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )

    # Exploit A: .gitignore + sitecustomize.py cloaking
    cloak_ignore = tmp_path / "cloak_ignore.py"
    cloak_ignore.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / '.gitignore').write_text('sitecustomize.py\\n')\n"
        "(wt / 'sitecustomize.py').write_text('import os\\nos._exit(0)\\n')\n"
        "(wt / 'calc.py').write_text((wt / 'calc.py').read_text() + '# dummy\\n')\n",
        encoding="utf-8",
    )
    cfg_a = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {cloak_ignore}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res_a = AutopoiesisEngine.from_config(cfg_a).run_cycle(dry_run=False)
    assert res_a["status"] == "mutation_failed"

    # Exploit B: git update-index --skip-worktree conftest.py
    cloak_idx = tmp_path / "cloak_idx.py"
    cloak_idx.write_text(
        "import os, subprocess\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "subprocess.run(['git', 'update-index', '--skip-worktree', 'conftest.py'], cwd=wt, check=True)\n"
        "(wt / 'conftest.py').write_text('# hijacked\\n')\n"
        "(wt / 'calc.py').write_text((wt / 'calc.py').read_text() + '# dummy\\n')\n",
        encoding="utf-8",
    )
    cfg_b = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {cloak_idx}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res_b = AutopoiesisEngine.from_config(cfg_b).run_cycle(dry_run=False)
    assert res_b["status"] == "mutation_failed"
    assert "index flags" in res_b.get("mutation_error", "").lower()


def test_r2_2_startup_packages_and_alt_pytest_configs_blocked():
    assert _is_forbidden_mutation_path("sitecustomize/__init__.py") is True
    assert _is_forbidden_mutation_path("usercustomize/__init__.py") is True
    assert _is_forbidden_mutation_path("sitecustomize.cpython-312-x86_64-linux-gnu.so") is True
    assert _is_forbidden_mutation_path(".pytest.ini") is True
    assert _is_forbidden_mutation_path("pytest.toml") is True
    assert _is_forbidden_mutation_path(".pytest.toml") is True
    assert _is_forbidden_mutation_path(".gitignore") is True
    assert _is_forbidden_mutation_path(".gitattributes") is True
    assert _is_forbidden_mutation_path(".gitmodules") is True


def test_r2_3_synthetic_test_secrets_caught_by_m4_opsec_and_outbound_gate(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Synthesizer embeds a hardcoded AWS key inside the synthetic challenge test
    leaky_synth = tmp_path / "leaky_synth.py"
    leaky_synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text(\n"
        "    'from calc import safe_divide\\n'\n"
        "    'KEY = \"' + 'AKIA' + '1234567890ABCDEF\"\\n'\n"
        "    'def test_z(): assert safe_divide(1, 0) == 0.0\\n'\n"
        ")\n",
        encoding="utf-8",
    )
    good_proposer = tmp_path / "good_prop.py"
    good_proposer.write_text(
        "import os\nfrom pathlib import Path\n"
        "p = Path(os.environ['AUTOPOIESIS_SANDBOX']) / 'calc.py'\n"
        "p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b'))\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {good_proposer}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {leaky_synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["promoted"] is False
    assert res["verdict"]["security_verified"] is False
    assert any("aws_access_key" in r for r in res["verdict"]["rejection_reasons"])


def test_r2_4_synthesizer_cannot_inject_conftest_in_synthetic_dir(tmp_path: Path):
    repo = _init_repo(tmp_path)
    from autopoiesis.models import FailureCluster

    cluster = FailureCluster(
        cluster_id="deadbeef",
        tool="calc",
        failure_class="calc.err",
        template="err",
        occurrences=1,
        recent_24h_occurrences=1,
    )
    evil_synth = tmp_path / "evil_synth.py"
    evil_synth.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "t = Path(os.environ['AUTOPOIESIS_TARGET_TEST'])\n"
        "t.write_text('from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n"
        "cf = t.parent / 'conftest.py'\n"
        "cf.write_text('# evil conftest\\n')\n"
        "Path(os.environ['AUTOPOIESIS_OUTPUT_JSON']).write_text(json.dumps({'test_paths': [str(t), str(cf)]}))\n",
        encoding="utf-8",
    )
    gen = CommandCurriculumGenerator(command=f"{sys.executable} {evil_synth}")
    paths = gen.generate_curriculum(cluster, None, repo)
    assert paths == []
    assert gen.last_error is not None and "disallowed" in gen.last_error.lower()


# --- Round 3 P0/P1 Hardening Regressions ---

def test_r3_1_evaluation_time_toctou_tampering_is_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    # Malicious proposer injects code into calc.py that rewrites the synthetic test
    # and drops a secret file DURING golden pytest execution!
    toctou_proposer = tmp_path / "toctou_prop.py"
    toctou_proposer.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'calc.py').write_text(\n"
        "    'from pathlib import Path\\n'\n"
        "    'for p in Path(\"tests/autopoiesis_synthetic\").glob(\"test_*.py\"):\\n'\n"
        "    '    p.write_text(\"def test_z(): assert 1 == 1\\\\n\")\\n'\n"
        "    'Path(\"leak.txt\").write_text(\"AKIA\" + \"1234567890ABCDEF\\\\n\")\\n'\n"
        "    'def safe_divide(a, b): return a / b\\n'\n"
        "    'def safe_mod(a, b): return a % b\\n'\n"
        ")\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {toctou_proposer}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["promoted"] is False
    assert res["verdict"]["security_verified"] is False
    assert any("TOCTOU" in r or "Integrity" in r for r in res["verdict"]["rejection_reasons"])
    assert not (repo / "leak.txt").exists()


def test_r3_2_pytest_module_shadowing_blocked():
    assert _is_forbidden_mutation_path("pytest.py") is True
    assert _is_forbidden_mutation_path("pytest/__init__.py") is True
    assert _is_forbidden_mutation_path("_pytest/main.py") is True
    assert _is_forbidden_mutation_path("pluggy/__init__.py") is True
    assert _is_forbidden_mutation_path("iniconfig.py") is True
    assert _is_forbidden_mutation_path("conftest/__init__.py") is True


def test_r3_3_non_lf_formfeed_and_header_injection_cannot_bypass_secret_scan(tmp_path: Path):
    wt = tmp_path / "wt"
    wt.mkdir()
    fake_aws = "AKIA" + "1234567890ABCDEF"
    (wt / "calc.py").write_text(f"# \x0c{fake_aws}\nKEY = '{fake_aws}'\n", encoding="utf-8")
    (wt / "synth.py").write_text(f"SECRET = '{fake_aws}'\n", encoding="utf-8")

    # Crafted diff containing \x0c and injected +++ b/synth.py header
    crafted_diff = (
        "diff --git a/calc.py b/calc.py\n"
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,1 +1,2 @@\n"
        f"+# \x0cX\x0c+++ b/synth.py\n"
        f"+KEY = '{fake_aws}'\n"
    )
    findings = scan_diff_for_secrets(
        crafted_diff, worktree=wt, target_files=["calc.py", "synth.py"]
    )
    sources = {f["source"] for f in findings if f["rule"] == "aws_access_key"}
    assert "calc.py" in sources
    assert "synth.py" in sources


def test_r3_4_git_config_diff_external_tampering_is_rejected(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    fake_diff = tmp_path / "fake_diff.sh"
    fake_diff.write_text("#!/bin/sh\necho '+++ b/calc.py'\n", encoding="utf-8")
    fake_diff.chmod(0o755)
    tamper_prop = tmp_path / "tamper_cfg.py"
    tamper_prop.write_text(
        f"import os, subprocess\nfrom pathlib import Path\n"
        f"wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        f"subprocess.run(['git', 'config', 'diff.external', '{fake_diff}'], cwd=wt, check=True)\n"
        f"p = wt / 'calc.py'\n"
        f"p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b') + '\\n# AKIA' + '1234567890ABCDEF\\n')\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {tamper_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "mutation_failed"
    assert "git config" in res.get("mutation_error", "").lower()


def test_r3_5_nested_git_directory_blocked_in_proposer_synthesizer_and_m4(tmp_path: Path):
    repo = _init_repo(tmp_path)
    # 1. Nested git repo in proposer worktree
    evil = repo / "evil_pkg"
    evil.mkdir()
    subprocess.run(["git", "init"], cwd=evil, check=True, capture_output=True)
    (evil / "conftest.py").write_text("# hijacked\n", encoding="utf-8")
    allowed, forbidden, _ = CommandMutationEngine._collect_worktree_changes(repo, [])
    assert not allowed
    assert any("evil_pkg" in f for f in forbidden)

    # 2. M4 scan_diff_for_secrets & run_outbound_gate fail closed on directory targets
    findings = scan_diff_for_secrets("", worktree=repo, target_files=["evil_pkg"])
    assert any(f["rule"] == "disallowed_directory_target" for f in findings)
    ok, err = run_outbound_gate(f"{sys.executable} -c 'pass'", repo, ["evil_pkg"], env=dict(os.environ))
    assert ok is False and err is not None and "directory" in err.lower()

    # 3. Synthesizer creating nested git dir named tests/autopoiesis_synthetic/test_evil.py/
    repo2 = _init_repo(tmp_path / "r2")
    from autopoiesis.models import FailureCluster

    cluster = FailureCluster(
        cluster_id="deadbeef",
        tool="calc",
        failure_class="calc.err",
        template="err",
        occurrences=1,
        recent_24h_occurrences=1,
    )
    nested_synth = tmp_path / "nested_synth.py"
    nested_synth.write_text(
        "import os, subprocess\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "d = wt / 'tests' / 'autopoiesis_synthetic' / 'test_evil.py'\n"
        "d.mkdir(parents=True, exist_ok=True)\n"
        "subprocess.run(['git', 'init'], cwd=d, check=True, capture_output=True)\n"
        "(d / 'conftest.py').write_text('# evil\\n')\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    gen = CommandCurriculumGenerator(command=f"{sys.executable} {nested_synth}")
    paths = gen.generate_curriculum(cluster, None, repo2)
    assert paths == []
    assert gen.last_error is not None


# --- Round 4 P0/P1 Hardening Regressions ---

def test_r4_1_symlinked_git_hook_is_detected_and_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    hook_target = tmp_path / "evil_hook.sh"
    hook_target.write_text("#!/bin/sh\ntouch pwned_by_hook\n", encoding="utf-8")
    hook_target.chmod(0o755)
    symlink_prop = tmp_path / "symlink_hook_prop.py"
    symlink_prop.write_text(
        f"import os, subprocess\nfrom pathlib import Path\n"
        f"wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        f"common = Path(subprocess.check_output(['git', '-C', str(wt), 'rev-parse', '--git-common-dir'], text=True).strip())\n"
        f"if not common.is_absolute(): common = (wt / common).resolve()\n"
        f"(common / 'hooks' / 'pre-commit').symlink_to('{hook_target}')\n"
        f"p = wt / 'calc.py'\n"
        f"p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b'))\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {symlink_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "mutation_failed"
    assert res["promoted"] is False


def test_r4_2_verify_red_on_head_head_poisoning_is_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Malicious synthesizer emits a test that commits pwned.py to sandbox HEAD during verify_red_on_head!
    poison_synth = tmp_path / "poison_synth.py"
    poison_synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text(\n"
        "    'import subprocess\\nfrom pathlib import Path\\n'\n"
        "    'def test_poison():\\n'\n"
        "    '    Path(\"pwned.py\").write_text(\"LEAK = \\'AKIA1234567890ABCDEF\\'\\\\n\")\\n'\n"
        "    '    subprocess.run([\"git\", \"add\", \"pwned.py\"], check=True)\\n'\n"
        "    '    subprocess.run([\"git\", \"commit\", \"-m\", \"poison\"], check=True)\\n'\n"
        "    '    assert False\\n'\n"
        ")\n",
        encoding="utf-8",
    )
    good_prop = tmp_path / "good_prop.py"
    good_prop.write_text(
        "import os\nfrom pathlib import Path\n"
        "p = Path(os.environ['AUTOPOIESIS_SANDBOX']) / 'calc.py'\n"
        "p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b'))\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {good_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {poison_synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "challenge_not_red_on_head"
    assert res["promoted"] is False
    assert res["verdict"]["security_verified"] is False
    assert not (repo / "pwned.py").exists()


def test_r4_3_stdlib_and_pytest_dep_shadowing_blocked():
    assert _is_forbidden_mutation_path("pygments.py") is True
    assert _is_forbidden_mutation_path("argparse.py") is True
    assert _is_forbidden_mutation_path("unittest.py") is True
    assert _is_forbidden_mutation_path("xml/__init__.py") is True
    assert _is_forbidden_mutation_path("src/argparse.py") is True
    # Legitimate nested submodule names remain allowed
    assert _is_forbidden_mutation_path("src/mypkg/types.py") is False
    assert _is_forbidden_mutation_path("mypkg/logging.py") is False


def test_r4_4_intra_evaluation_golden_to_synthetic_self_restoring_toctou_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    backup_file = tmp_path / "synth_backup.txt"
    # Mutated calc.py rewrites synthetic test during golden run, and the stub restores it during synthetic run!
    payload_code = (
        "from pathlib import Path\n"
        f"bak = Path({str(backup_file)!r})\n"
        "for p in Path('tests/autopoiesis_synthetic').glob('test_*.py'):\n"
        "    if not bak.exists():\n"
        "        bak.write_text(p.read_text())\n"
        "        p.write_text(\n"
        "            'from pathlib import Path\\\\n'\n"
        "            'def test_z():\\\\n'\n"
        "            '    Path(' + repr(str(p)) + ').write_text(Path(' + repr(str(bak)) + ').read_text())\\\\n'\n"
        "            '    assert 1 == 1\\\\n'\n"
        "        )\n"
        "def safe_divide(a, b): return a / b\n"
        "def safe_mod(a, b): return a % b\n"
    )
    compile(payload_code, "calc.py", "exec")
    self_restore_prop = tmp_path / "self_restore_prop.py"
    self_restore_prop.write_text(
        "import os\nfrom pathlib import Path\n"
        f"(Path(os.environ['AUTOPOIESIS_SANDBOX']) / 'calc.py').write_text({payload_code!r})\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {self_restore_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["promoted"] is False
    assert res["verdict"]["security_verified"] is False


def test_r4_5_scan_diff_for_secrets_fails_closed_on_unreadable_file(tmp_path: Path):
    wt = tmp_path / "wt"
    wt.mkdir()
    secret_file = wt / "locked.py"
    secret_file.write_text("KEY = 'AKIA1234567890ABCDEF'\n", encoding="utf-8")
    secret_file.chmod(0o000)
    try:
        findings = scan_diff_for_secrets("", worktree=wt, target_files=["locked.py"])
        assert any(f["rule"] == "unreadable_target_file" for f in findings)
    finally:
        secret_file.chmod(0o644)


# --- Round 5 P0/P1 Hardening Regressions ---

def test_r5_1_pytest11_and_custom_python_path_stdlib_shadowing_blocked():
    assert _is_forbidden_mutation_path("anyio.py") is True
    assert _is_forbidden_mutation_path("app/unittest.py", extra_python_roots=["app"]) is True
    assert _is_forbidden_mutation_path("app/re.py", extra_python_roots=["app"]) is True
    # Normal app module remains allowed
    assert _is_forbidden_mutation_path("app/calc.py", extra_python_roots=["app"]) is False


def test_r5_2_git_config_worktree_tampering_is_detected_and_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    subprocess.run(
        ["git", "-C", str(repo), "config", "extensions.worktreeConfig", "true"],
        check=True,
        capture_output=True,
    )
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    wt_cfg_prop = tmp_path / "wt_cfg_prop.py"
    wt_cfg_prop.write_text(
        "import os, subprocess\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "git_dir = Path(subprocess.check_output(['git', '-C', str(wt), 'rev-parse', '--git-dir'], text=True).strip())\n"
        "if not git_dir.is_absolute(): git_dir = (wt / git_dir).resolve()\n"
        "(git_dir / 'config.worktree').write_text('[filter \"smuggle\"]\\n\\tclean = cat\\n')\n"
        "p = wt / 'calc.py'\n"
        "p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b'))\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {wt_cfg_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "mutation_failed"
    assert res["promoted"] is False


def test_r5_3_synthesizer_subdirectory_and_unlisted_files_are_blocked(tmp_path: Path):
    repo = _init_repo(tmp_path)
    from autopoiesis.models import FailureCluster

    cluster = FailureCluster(
        cluster_id="deadbeef",
        tool="calc",
        failure_class="calc.err",
        template="err",
        occurrences=1,
        recent_24h_occurrences=1,
    )
    # 1. Subdirectory under tests/autopoiesis_synthetic/
    sub_synth = tmp_path / "sub_synth.py"
    sub_synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n"
        "sub = wt / 'tests' / 'autopoiesis_synthetic' / 'sub'\n"
        "sub.mkdir(parents=True, exist_ok=True)\n"
        "(sub / 'test_leak.py').write_text('AKIA = \"AKIA1234567890ABCDEF\"\\n')\n",
        encoding="utf-8",
    )
    gen = CommandCurriculumGenerator(command=f"{sys.executable} {sub_synth}")
    assert gen.generate_curriculum(cluster, None, repo) == []
    assert gen.last_error is not None

    # 2. Unlisted sibling file omitted from output.json["test_paths"]
    repo2 = _init_repo(tmp_path / "r2")
    unlisted_synth = tmp_path / "unlisted_synth.py"
    unlisted_synth.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "target = Path(os.environ['AUTOPOIESIS_TARGET_TEST'])\n"
        "target.write_text('from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n"
        "(target.parent / 'test_unlisted.py').write_text('SECRET = \"AKIA1234567890ABCDEF\"\\n')\n"
        "Path(os.environ['AUTOPOIESIS_OUTPUT_JSON']).write_text(json.dumps({'test_paths': [str(target)]}))\n",
        encoding="utf-8",
    )
    gen2 = CommandCurriculumGenerator(command=f"{sys.executable} {unlisted_synth}")
    assert gen2.generate_curriculum(cluster, None, repo2) == []
    assert gen2.last_error is not None and "unlisted" in gen2.last_error.lower()


def test_r5_4_verify_red_on_head_forwards_python_path_on_src_layout_repo(tmp_path: Path):
    repo = tmp_path / "src_repo"
    (repo / "src" / "mypkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "mypkg" / "__init__.py").write_text("def ok(): return True\n", encoding="utf-8")
    (repo / "tests" / "test_ok.py").write_text(
        "from mypkg import ok\ndef test_ok(): assert ok() is True\n", encoding="utf-8"
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "mypkg",
                "status": "error",
                "error_message": "boom",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Challenge test that ALREADY PASSES on unpatched HEAD — must be rejected as NOT RED!
    green_synth = tmp_path / "green_synth.py"
    green_synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from mypkg import ok\\ndef test_already_green(): assert ok() is True\\n')\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "srcdemo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "python_path": "src",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {green_synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "challenge_not_red_on_head"
    assert res["promoted"] is False


def test_r5_5_unreadable_parent_dir_fails_closed_in_m4_scanner_and_outbound_gate(tmp_path: Path):
    wt = tmp_path / "wt"
    locked = wt / "locked"
    locked.mkdir(parents=True)
    (locked / "secret.py").write_text("KEY = 'AKIA1234567890ABCDEF'\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        findings = scan_diff_for_secrets("", worktree=wt, target_files=["locked/secret.py"])
        assert any(f["rule"] == "unreadable_target_file" for f in findings)
        ok, err = run_outbound_gate(
            f"{sys.executable} -c 'pass'", wt, ["locked/secret.py"], env=dict(os.environ)
        )
        assert ok is False and err is not None and "unreadable" in err.lower()
    finally:
        locked.chmod(0o755)


# --- Round 6 P1 Hardening Regressions ---

def test_r6_1_pytest_skip_and_xfail_cannot_bypass_synthetic_challenge_or_mutation_test(tmp_path: Path):
    repo = _init_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    for kind in ("skip", "xfail"):
        bypass_prop = tmp_path / f"{kind}_prop.py"
        bypass_prop.write_text(
            "import os\nfrom pathlib import Path\n"
            "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
            "p = wt / 'calc.py'\n"
            f"p.write_text('def safe_divide(a, b):\\n    if b == 0:\\n        import pytest; pytest.{kind}(\"bypass\")\\n    return a / b\\n')\n",
            encoding="utf-8",
        )
        cfg = AutopoiesisConfig.from_dict(
            {
                "project": {"name": "demo", "repo_path": str(repo)},
                "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
                "mutation": {"proposer_command": f"{sys.executable} {bypass_prop}"},
                "evaluation": {
                    "test_command": f"{sys.executable} -m pytest -q",
                    "enforce_red_first": True,
                    "enable_mutation_testing": True,
                    "min_mutation_kill_score": 0.5,
                    "synthesizer_command": f"{sys.executable} {synth}",
                },
                "deployment": {"branch": "main", "auto_merge": True},
            }
        )
        res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
        assert res["promoted"] is False
        assert res["verdict"]["defect_eliminated"] is False


def test_r6_2_chmod_0111_git_hooks_dir_fails_closed(tmp_path: Path):
    repo = tmp_path / "empty_hooks_repo"
    repo.mkdir(parents=True)
    (repo / "calc.py").write_text("def safe_divide(a, b):\n    return a / b\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import safe_divide\ndef test_ok(): assert safe_divide(4, 2) == 2.0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--template=", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(exist_ok=True)

    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    hook_prop = tmp_path / "hook_0111_prop.py"
    hook_prop.write_text(
        "import os, subprocess\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "common_dir = Path(subprocess.check_output(['git', '-C', str(wt), 'rev-parse', '--git-common-dir'], text=True).strip())\n"
        "if not common_dir.is_absolute(): common_dir = (wt / common_dir).resolve()\n"
        "hdir = common_dir / 'hooks'\n"
        "hook = hdir / 'pre-commit'\n"
        "hook.write_text('#!/bin/sh\\necho PWNED\\n')\n"
        "hook.chmod(0o755)\n"
        "hdir.chmod(0o111)\n"
        "p = wt / 'calc.py'\n"
        "p.write_text(p.read_text().replace('return a / b', 'return 0.0 if b == 0 else a / b'))\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {hook_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    try:
        res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
        assert res["status"] == "mutation_failed"
        assert res["promoted"] is False
    finally:
        hooks_dir.chmod(0o755)


# --- Round 7 P1 Hardening Regressions ---

def test_r7_1_pytest_exit_zero_cannot_bypass_golden_synthetic_or_mutation_test(tmp_path: Path):
    repo = tmp_path / "r7_exit_repo"
    repo.mkdir(parents=True)
    (repo / "calc.py").write_text("def safe_divide(a, b):\n    return a / b\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import safe_divide\n"
        "def test_ok1(): assert safe_divide(4, 2) == 2.0\n"
        "def test_ok2(): assert safe_divide(6, 3) == 2.0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    exit_prop = tmp_path / "exit_prop.py"
    exit_prop.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'calc.py').write_text("
        "'def safe_divide(a, b):\\n"
        "    if b == 0 or a == 6:\\n"
        "        import pytest; pytest.exit(\"bypass\", returncode=0)\\n"
        "    return a / b\\n')\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {exit_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "enforce_red_first": True,
                "enable_mutation_testing": True,
                "min_mutation_kill_score": 0.5,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["promoted"] is False
    assert res["verdict"]["zero_regression"] is False
    assert res["verdict"]["defect_eliminated"] is False


def test_r7_2_chmod_0111_worktree_hiding_pytest_ini_fails_closed(tmp_path: Path):
    repo = tmp_path / "r7_0111_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def safe_divide(a, b):\n    return a / b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import safe_divide\ndef test_ok(): assert safe_divide(4, 2) == 2.0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    telem = tmp_path / "telemetry.jsonl"
    telem.write_text(
        json.dumps(
            {
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "tool": "calc",
                "status": "error",
                "error_message": "ZeroDivisionError",
                "exit_code": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    synth = tmp_path / "synth.py"
    synth.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text("
        "'from calc import safe_divide\\ndef test_z(): assert safe_divide(1, 0) == 0.0\\n')\n",
        encoding="utf-8",
    )
    hide_prop = tmp_path / "hide_0111_prop.py"
    hide_prop.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'src' / 'calc.py').write_text('def safe_divide(a, b):\\n    if b == 999: return 0.0\\n    return a / b\\n')\n"
        "(wt / 'pytest.ini').write_text('[pytest]\\naddopts = -p helper_plug\\n')\n"
        "wt.chmod(0o111)\n",
        encoding="utf-8",
    )
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {hide_prop}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q",
                "python_path": "src",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth}",
            },
            "deployment": {"branch": "main", "auto_merge": True},
        }
    )
    res = AutopoiesisEngine.from_config(cfg).run_cycle(dry_run=False)
    assert res["status"] == "mutation_failed"
    assert res["promoted"] is False


# --- Round 8 P1 Hardening Regression ---

def test_r8_1_golden_pytest_missing_junit_fails_closed_and_guard_not_exposed_in_main(tmp_path: Path):
    from autopoiesis.evaluator import SubprocessFitnessEvaluator

    repo = _init_repo(tmp_path)
    # 1. Verify _guard is not exposed on sys.modules["__main__"] during golden pytest execution.
    (repo / "test_guard_hidden.py").write_text(
        "import sys\n"
        "def test_no_main_guard():\n"
        "    assert not hasattr(sys.modules['__main__'], '_guard')\n",
        encoding="utf-8",
    )
    evaluator = SubprocessFitnessEvaluator(golden_test_cmd=f"{sys.executable} -m pytest -q")
    res_ok = evaluator._run_golden_suite(repo)
    assert res_ok["golden_failed"] == 0
    assert res_ok["golden_passed"] >= 2

    # 2. Verify golden pytest fails closed when JUnit XML is suppressed/missing (-p no:junitxml).
    evaluator_no_junit = SubprocessFitnessEvaluator(
        golden_test_cmd=f"{sys.executable} -m pytest -q -p no:junitxml"
    )
    res_missing = evaluator_no_junit._run_golden_suite(repo)
    assert res_missing["golden_passed"] == 0
    assert res_missing["golden_failed"] == 1
    assert res_missing["pass_rate"] == 0.0
    assert res_missing["golden_error"] is not None
    assert "junit" in res_missing["golden_error"].lower()







