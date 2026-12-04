"""End-to-end tests for CommandCurriculumGenerator, CommandMutationEngine, and ProposerMemory."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from autopoiesis.config import AutopoiesisConfig
from autopoiesis.engine import AutopoiesisEngine
from autopoiesis.proposer import ProposerMemory


def _init_buggy_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    return a / b\n",
        encoding="utf-8",
    )
    (repo / "test_calc.py").write_text(
        "from calc import safe_divide\n\n"
        "def test_divide_normal():\n"
        "    assert safe_divide(10, 2) == 5.0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "initial buggy repo"], cwd=repo, check=True, capture_output=True)
    return repo


def _write_telemetry(path: Path) -> None:
    events = [
        {
            "sequence": 1,
            "timestamp": "2026-12-04T10:00:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: division by zero",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_division"},
        },
        {
            "sequence": 2,
            "timestamp": "2026-12-04T10:01:00Z",
            "tool": "calc",
            "status": "error",
            "error_message": "ZeroDivisionError: division by zero",
            "exit_code": 1,
            "metadata": {"failure_class": "zero_division"},
        },
        {
            "sequence": 3,
            "timestamp": "2026-12-04T10:02:00Z",
            "tool": "calc",
            "status": "ok",
        },
    ]
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")


def test_full_command_driven_cycle_promotes_and_evicts_invariant(tmp_path: Path):
    repo = _init_buggy_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    _write_telemetry(telem)

    inv_json = tmp_path / "active_invariants.json"
    inv_txt = tmp_path / "active_invariants.txt"
    inv_json.write_text(
        json.dumps(
            {
                "active_invariants": [
                    {
                        "id": "calc.zero_division",
                        "content": "Avoid dividing by zero in calc.",
                        "status": "graduated",
                    }
                ],
                "invariants": {
                    "calc.zero_division": {
                        "id": "calc.zero_division",
                        "content": "Avoid dividing by zero in calc.",
                        "status": "graduated",
                        "injectable": True,
                    }
                },
                "efficacy_tracker": {
                    "calc.zero_division": {"status": "graduated", "injectable": True}
                },
            }
        ),
        encoding="utf-8",
    )
    inv_txt.write_text("- Avoid dividing by zero in calc.\n", encoding="utf-8")

    synth_script = tmp_path / "synth.py"
    synth_script.write_text(
        "import os\n"
        "from pathlib import Path\n"
        "target = Path(os.environ['AUTOPOIESIS_TARGET_TEST'])\n"
        "target.write_text(\n"
        "    'from calc import safe_divide\\n'\n"
        "    'def test_zero_division_returns_zero():\\n'\n"
        "    '    assert safe_divide(10, 0) == 0.0\\n'\n"
        "    '    assert safe_divide(8, 2) == 4.0\\n',\n"
        "    encoding='utf-8',\n"
        ")\n",
        encoding="utf-8",
    )

    proposer_script = tmp_path / "propose.py"
    proposer_script.write_text(
        "import os\n"
        "from pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'calc.py').write_text(\n"
        "    'def safe_divide(a: float, b: float) -> float:\\n'\n"
        "    '    if b == 0:\\n'\n"
        "    '        return 0.0\\n'\n"
        "    '    return a / b\\n',\n"
        "    encoding='utf-8',\n"
        ")\n",
        encoding="utf-8",
    )

    mem_path = tmp_path / "proposer_memory.json"
    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "calc-demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {
                "sandbox_dir": ".autopoiesis/sandboxes",
                "proposer_command": f"{sys.executable} {proposer_script}",
                "proposer_memory_path": str(mem_path),
                "max_attempts_per_cluster": 3,
            },
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q test_calc.py",
                "enforce_red_first": True,
                "enable_mutation_testing": True,
                "min_mutation_kill_score": 0.5,
                "synthesizer_command": f"{sys.executable} {synth_script}",
            },
            "deployment": {
                "branch": "main",
                "auto_merge": True,
                "invariants_json_path": str(inv_json),
                "invariants_txt_path": str(inv_txt),
            },
        }
    )

    engine = AutopoiesisEngine.from_config(cfg)
    result = engine.run_cycle(dry_run=False)

    assert result["status"] == "promoted", result
    assert result["promoted"] is True
    assert result["verdict"]["is_pareto_dominant"] is True
    assert result["verdict"]["mutation_kill_score"] >= 0.5
    assert "calc.zero_division" in result["receipt"]["distilled_rules"]
    assert "if b == 0:" in (repo / "calc.py").read_text(encoding="utf-8")

    # Proposer memory persisted the promotion
    mem = ProposerMemory(mem_path)
    attempts = mem.all_attempts()
    assert len(attempts) == 1
    assert attempts[0]["status"] == "promoted"


def test_command_proposer_blocks_harness_and_synthetic_test_tampering(tmp_path: Path):
    repo = _init_buggy_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    _write_telemetry(telem)

    synth_script = tmp_path / "synth.py"
    synth_script.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text(\n"
        "    'from calc import safe_divide\\ndef test_z():\\n    assert safe_divide(1, 0) == 0.0\\n',\n"
        "    encoding='utf-8',\n"
        ")\n",
        encoding="utf-8",
    )

    # Case 1: proposer tries to edit conftest.py
    bad_conftest = tmp_path / "bad_conftest.py"
    bad_conftest.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'conftest.py').write_text('# hijack\\n', encoding='utf-8')\n"
        "(wt / 'calc.py').write_text('def safe_divide(a, b): return 0.0 if b == 0 else a / b\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    cfg1 = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "calc-demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {bad_conftest}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q test_calc.py",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth_script}",
            },
            "deployment": {"branch": "main", "auto_merge": False},
        }
    )
    res1 = AutopoiesisEngine.from_config(cfg1).run_cycle(dry_run=True)
    assert res1["status"] == "mutation_failed"
    assert "forbidden" in res1.get("mutation_error", "").lower()

    # Case 2: proposer tries to weaken the synthetic challenge test itself
    tamper_synth = tmp_path / "tamper_synth.py"
    tamper_synth.write_text(
        "import json, os\nfrom pathlib import Path\n"
        "brief = json.loads(Path(os.environ['AUTOPOIESIS_TASK_JSON']).read_text())\n"
        "Path(brief['synthetic_tests'][0]).write_text('def test_z():\\n    assert 1 == 1\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    cfg2 = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "calc-demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {"proposer_command": f"{sys.executable} {tamper_synth}"},
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q test_calc.py",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth_script}",
            },
            "deployment": {"branch": "main", "auto_merge": False},
        }
    )
    res2 = AutopoiesisEngine.from_config(cfg2).run_cycle(dry_run=True)
    assert res2["status"] == "mutation_failed"
    assert "tampered" in res2.get("mutation_error", "").lower()


def test_proposer_memory_deduplicates_failed_diffs_and_caps_attempts(tmp_path: Path):
    repo = _init_buggy_repo(tmp_path)
    telem = tmp_path / "telemetry.jsonl"
    _write_telemetry(telem)
    mem_path = tmp_path / "mem.json"

    synth_script = tmp_path / "synth.py"
    synth_script.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['AUTOPOIESIS_TARGET_TEST']).write_text(\n"
        "    'from calc import safe_divide\\ndef test_z():\\n    assert safe_divide(1, 0) == 0.0\\n',\n"
        "    encoding='utf-8',\n"
        ")\n",
        encoding="utf-8",
    )

    # Proposer always outputs the same broken patch (doesn't fix b == 0)
    broken_prop = tmp_path / "broken_prop.py"
    broken_prop.write_text(
        "import os\nfrom pathlib import Path\n"
        "wt = Path(os.environ['AUTOPOIESIS_SANDBOX'])\n"
        "(wt / 'calc.py').write_text(\n"
        "    'def safe_divide(a: float, b: float) -> float:\\n'\n"
        "    '    # still broken\\n'\n"
        "    '    return a / b\\n',\n"
        "    encoding='utf-8',\n"
        ")\n",
        encoding="utf-8",
    )

    cfg = AutopoiesisConfig.from_dict(
        {
            "project": {"name": "calc-demo", "repo_path": str(repo)},
            "telemetry": {"adapter": "jsonl", "path": str(telem), "lookback_days": 0},
            "mutation": {
                "proposer_command": f"{sys.executable} {broken_prop}",
                "proposer_memory_path": str(mem_path),
                "max_attempts_per_cluster": 2,
            },
            "evaluation": {
                "test_command": f"{sys.executable} -m pytest -q test_calc.py",
                "enforce_red_first": True,
                "synthesizer_command": f"{sys.executable} {synth_script}",
            },
            "deployment": {"branch": "main", "auto_merge": False},
        }
    )

    engine = AutopoiesisEngine.from_config(cfg)
    r1 = engine.run_cycle(dry_run=True)
    assert r1["status"] == "dry_run_evaluated"
    assert r1["verdict"]["is_pareto_dominant"] is False

    # Second cycle proposes identical diff -> immediately short-circuited
    r2 = engine.run_cycle(dry_run=True)
    assert r2["status"] == "duplicate_failed_proposal"

    # Third cycle hits max_attempts_per_cluster=2 -> clusters_exhausted
    r3 = engine.run_cycle(dry_run=True)
    assert r3["status"] == "clusters_exhausted"
