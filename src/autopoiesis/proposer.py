"""Pluggable command-driven proposer, curriculum synthesizer, and proposer memory."""

from __future__ import annotations

import datetime
import difflib
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from autopoiesis.curriculum import RedFirstCurriculumGenerator
from autopoiesis.evaluator import DEFAULT_ENV_STRIP
from autopoiesis.models import FailureCluster, MutationProposal
from autopoiesis.mutation import MutationEngine

# Files an untrusted mutation proposer is never permitted to edit (prevents harness gaming).
_FORBIDDEN_BASENAMES = frozenset({"conftest.py", "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"})
_FORBIDDEN_PREFIXES = (".github/", ".git/", "tests/autopoiesis_synthetic/")


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _diff_digest(diff_text: str) -> str:
    return hashlib.sha256((diff_text or "").strip().encode("utf-8")).hexdigest()


def _is_forbidden_mutation_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    name = Path(norm).name
    if name in _FORBIDDEN_BASENAMES:
        return True
    return any(norm.startswith(prefix) for prefix in _FORBIDDEN_PREFIXES)


def _build_command_env(
    env_strip: Optional[Sequence[str]] = None,
    env_passthrough: Optional[Sequence[str]] = None,
    extra: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    strip = set(DEFAULT_ENV_STRIP if env_strip is None else env_strip)
    strip.difference_update(env_passthrough or ())
    sub_env = {k: v for k, v in os.environ.items() if k not in strip}
    sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        sub_env.update(extra)
    return sub_env


def _split_command(command: Union[str, Sequence[str]]) -> List[str]:
    if isinstance(command, str):
        return shlex.split(command)
    return [str(tok) for tok in command]


class ProposerMemory:
    """Persistent attempt ledger preventing cyclical duplicate mutation proposals."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def _load(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "attempts": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {"version": 1, "attempts": []}
        if not isinstance(data, dict) or not isinstance(data.get("attempts"), list):
            return {"version": 1, "attempts": []}
        return data

    def all_attempts(self, cluster_id: Optional[str] = None) -> List[Dict[str, Any]]:
        attempts = list(self._load().get("attempts", []))
        if cluster_id is None:
            return attempts
        return [a for a in attempts if isinstance(a, dict) and a.get("cluster_id") == cluster_id]

    def attempt_count(self, cluster_id: str) -> int:
        return len(self.all_attempts(cluster_id))

    def recent_rejections(self, cluster_id: str, limit: int = 5) -> List[Dict[str, Any]]:
        rejected = [
            a
            for a in self.all_attempts(cluster_id)
            if a.get("status") not in ("promoted", "dominant_not_merged", "dry_run_dominant")
        ]
        return rejected[-limit:] if limit > 0 else rejected

    def has_failed_diff(self, cluster_id: str, diff_text: str) -> bool:
        if not (diff_text or "").strip():
            return False
        digest = _diff_digest(diff_text)
        for item in self.all_attempts(cluster_id):
            if item.get("diff_sha256") == digest and item.get("status") not in (
                "promoted",
                "dominant_not_merged",
                "dry_run_dominant",
            ):
                return True
        return False

    def record_attempt(
        self,
        cluster_id: str,
        proposal_id: str,
        diff_text: str,
        status: str,
        rejection_reasons: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        data = self._load()
        entry = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "cluster_id": cluster_id,
            "proposal_id": proposal_id,
            "diff_sha256": _diff_digest(diff_text) if (diff_text or "").strip() else "",
            "status": status,
            "rejection_reasons": list(rejection_reasons or []),
        }
        data["attempts"].append(entry)
        _atomic_write_json(self.path, data)
        return entry


def _cluster_brief(cluster: FailureCluster) -> Dict[str, Any]:
    return {
        "cluster_id": cluster.cluster_id,
        "tool": cluster.tool,
        "failure_class": cluster.failure_class,
        "template": cluster.template,
        "occurrences": cluster.occurrences,
        "recent_24h_occurrences": cluster.recent_24h_occurrences,
        "baseline_rate": cluster.baseline_rate,
        "wilson_ci": [cluster.wilson_lower, cluster.wilson_upper],
        "is_transient": cluster.is_transient,
        "sample_events": list(cluster.sample_events),
    }


class CommandCurriculumGenerator(RedFirstCurriculumGenerator):
    """Synthesizes RED-first challenge tests by invoking a configured external command/agent."""

    def __init__(
        self,
        command: Union[str, Sequence[str]],
        timeout_seconds: int = 180,
        env_strip: Optional[Sequence[str]] = None,
        env_passthrough: Optional[Sequence[str]] = None,
    ):
        super().__init__(test_synthesizer=None)
        self.command = command
        self.timeout_seconds = timeout_seconds
        self.env_strip = env_strip
        self.env_passthrough = list(env_passthrough or [])

    def generate_curriculum(
        self,
        cluster: FailureCluster,
        mutation_diff: Optional[str],
        sandbox_path: Path,
    ) -> List[Path]:
        wt = Path(sandbox_path).resolve()
        synth_dir = wt / "tests" / "autopoiesis_synthetic"
        synth_dir.mkdir(parents=True, exist_ok=True)
        default_test_path = synth_dir / f"test_cluster_{cluster.cluster_id}.py"

        with tempfile.TemporaryDirectory(prefix="autopoiesis_synth_") as tmp_dir:
            tmp = Path(tmp_dir)
            brief_path = tmp / "task.json"
            prompt_path = tmp / "prompt.txt"
            output_path = tmp / "output.json"

            prompt_text = (
                f"Write a minimal, non-trivial pytest regression test at {default_test_path} "
                f"reproducing failure cluster {cluster.cluster_id} "
                f"({cluster.failure_class}: {cluster.template}).\n"
                f"The test MUST fail on the current unpatched code (RED-first) and pass once fixed. "
                f"Do not edit production code or pytest configuration."
            )
            brief = {
                "role": "curriculum_synthesizer",
                "cluster": _cluster_brief(cluster),
                "sandbox_path": str(wt),
                "target_test_path": str(default_test_path),
                "output_json_path": str(output_path),
            }
            brief_path.write_text(json.dumps(brief, indent=2), encoding="utf-8")
            prompt_path.write_text(prompt_text, encoding="utf-8")

            env = _build_command_env(
                env_strip=self.env_strip,
                env_passthrough=self.env_passthrough,
                extra={
                    "AUTOPOIESIS_TASK_JSON": str(brief_path),
                    "AUTOPOIESIS_PROMPT_FILE": str(prompt_path),
                    "AUTOPOIESIS_OUTPUT_JSON": str(output_path),
                    "AUTOPOIESIS_SANDBOX": str(wt),
                    "AUTOPOIESIS_CLUSTER_ID": cluster.cluster_id,
                    "AUTOPOIESIS_TARGET_TEST": str(default_test_path),
                },
            )
            res = subprocess.run(
                _split_command(self.command),
                cwd=str(wt),
                env=env,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
            )
            if res.returncode != 0:
                return []

            candidates: List[Path] = []
            if output_path.is_file():
                try:
                    out_data = json.loads(output_path.read_text(encoding="utf-8"))
                    raw_paths = out_data.get("test_paths", []) if isinstance(out_data, dict) else []
                    for rp in raw_paths:
                        p = Path(rp)
                        cand = (p if p.is_absolute() else (wt / p)).resolve()
                        if cand.is_relative_to(wt) and cand.is_file():
                            candidates.append(cand)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass

            if not candidates:
                for p in sorted(synth_dir.glob("test_*.py")):
                    resolved = p.resolve()
                    if resolved.is_relative_to(wt) and resolved.is_file():
                        candidates.append(resolved)

            return candidates


class CommandMutationEngine(MutationEngine):
    """Synthesizes code patches inside the sandbox by invoking an external command/agent."""

    def __init__(
        self,
        repo_name: str,
        command: Union[str, Sequence[str]],
        timeout_seconds: int = 300,
        env_strip: Optional[Sequence[str]] = None,
        env_passthrough: Optional[Sequence[str]] = None,
    ):
        self.repo_name = repo_name
        self.command = command
        self.timeout_seconds = timeout_seconds
        self.env_strip = env_strip
        self.env_passthrough = list(env_passthrough or [])
        self.last_error: Optional[str] = None

    @staticmethod
    def _collect_worktree_changes(
        sandbox_path: Path,
        protected_synthetic_tests: Sequence[Path],
    ) -> Tuple[List[str], List[str], str]:
        """Inspect git status & diff inside sandbox; separate allowed vs forbidden paths."""
        wt = Path(sandbox_path).resolve()
        synthetic_rel = set()
        for sp in protected_synthetic_tests:
            try:
                synthetic_rel.add(Path(sp).resolve().relative_to(wt).as_posix())
            except ValueError:
                pass

        st = subprocess.run(
            ["git", "-C", str(wt), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            check=True,
        )
        allowed: List[str] = []
        untracked_allowed: List[str] = []
        forbidden: List[str] = []

        for line in st.stdout.splitlines():
            if len(line) < 4:
                continue
            xy = line[:2]
            path_part = line[3:].strip()
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip()
            rel = path_part.strip('"').replace("\\", "/")

            # Synthetic tests generated BEFORE the proposer ran appear as untracked (`??`);
            # ignore unchanged synthetic test files, but reject if a tracked/synthetic test was tampered.
            if rel in synthetic_rel:
                if xy != "??":
                    forbidden.append(rel)
                continue

            if _is_forbidden_mutation_path(rel):
                forbidden.append(rel)
                continue

            allowed.append(rel)
            if xy == "??":
                untracked_allowed.append(rel)

        if forbidden or not allowed:
            return (allowed, forbidden, "")

        tracked_allowed = [p for p in allowed if p not in untracked_allowed]
        diff_parts: List[str] = []
        if tracked_allowed:
            diff_res = subprocess.run(
                ["git", "-C", str(wt), "diff", "HEAD", "--", *tracked_allowed],
                capture_output=True,
                text=True,
                check=True,
            )
            if diff_res.stdout:
                diff_parts.append(diff_res.stdout)

        for rel in untracked_allowed:
            full = wt / rel
            if full.is_file():
                try:
                    lines = full.read_text(encoding="utf-8").splitlines(keepends=True)
                    udiff = "".join(
                        difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{rel}")
                    )
                    if udiff:
                        diff_parts.append(udiff)
                except (OSError, UnicodeDecodeError):
                    pass

        return (allowed, forbidden, "\n".join(diff_parts))

    def propose_mutation(
        self,
        cluster: FailureCluster,
        sandbox_path: Path,
        synthetic_tests: Optional[Sequence[Path]] = None,
        prior_rejections: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Optional[MutationProposal]:
        self.last_error = None
        wt = Path(sandbox_path).resolve()
        synth_list = [Path(p).resolve() for p in (synthetic_tests or [])]

        # Snapshot synthetic test hashes before invoking the untrusted proposer so tampering is caught.
        synth_hashes_before: Dict[Path, bytes] = {}
        for sp in synth_list:
            if sp.is_file():
                synth_hashes_before[sp] = hashlib.sha256(sp.read_bytes()).digest()

        with tempfile.TemporaryDirectory(prefix="autopoiesis_prop_") as tmp_dir:
            tmp = Path(tmp_dir)
            brief_path = tmp / "task.json"
            prompt_path = tmp / "prompt.txt"

            prior_list = list(prior_rejections or [])
            prompt_lines = [
                f"Fix the root cause of failure cluster {cluster.cluster_id} "
                f"({cluster.failure_class}: {cluster.template}) in repository {self.repo_name}.",
                f"Worktree: {wt}",
            ]
            if synth_list:
                prompt_lines.append(
                    "Verified RED-first challenge tests that must pass after your fix: "
                    + ", ".join(str(p) for p in synth_list)
                )
            if prior_list:
                prompt_lines.append(
                    f"Prior rejected attempts ({len(prior_list)}): "
                    + json.dumps(prior_list[-3:])
                )
            prompt_lines.append(
                "Edit only production code (and normal unit tests if needed). "
                "Do NOT modify synthetic challenge tests, conftest.py, pyproject.toml, or pytest config."
            )

            brief = {
                "role": "mutation_proposer",
                "repo_name": self.repo_name,
                "cluster": _cluster_brief(cluster),
                "sandbox_path": str(wt),
                "synthetic_tests": [str(p) for p in synth_list],
                "prior_rejections": prior_list,
            }
            brief_path.write_text(json.dumps(brief, indent=2), encoding="utf-8")
            prompt_path.write_text("\n".join(prompt_lines) + "\n", encoding="utf-8")

            env = _build_command_env(
                env_strip=self.env_strip,
                env_passthrough=self.env_passthrough,
                extra={
                    "AUTOPOIESIS_TASK_JSON": str(brief_path),
                    "AUTOPOIESIS_PROMPT_FILE": str(prompt_path),
                    "AUTOPOIESIS_SANDBOX": str(wt),
                    "AUTOPOIESIS_CLUSTER_ID": cluster.cluster_id,
                },
            )
            try:
                res = subprocess.run(
                    _split_command(self.command),
                    cwd=str(wt),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                self.last_error = f"proposer timed out after {self.timeout_seconds}s"
                return None
            except OSError as exc:
                self.last_error = f"proposer execution error: {exc}"
                return None

            if res.returncode != 0:
                self.last_error = f"proposer exited {res.returncode}"
                return None

        # Verify the untrusted proposer did not alter or delete the synthetic challenge tests.
        for sp, digest_before in synth_hashes_before.items():
            if not sp.is_file() or hashlib.sha256(sp.read_bytes()).digest() != digest_before:
                self.last_error = f"proposer tampered with synthetic challenge test: {sp.name}"
                return None

        allowed, forbidden, diff_text = self._collect_worktree_changes(wt, synth_list)
        if forbidden:
            self.last_error = f"proposer modified forbidden harness/config files: {', '.join(sorted(forbidden))}"
            return None
        if not allowed or not diff_text.strip():
            self.last_error = "proposer produced no code changes"
            return None

        proposal_id = f"mut_{uuid.uuid4().hex[:8]}"
        branch_name = f"autopoiesis/{cluster.cluster_id}_{proposal_id}"
        return MutationProposal(
            proposal_id=proposal_id,
            cluster_id=cluster.cluster_id,
            target_repo=self.repo_name,
            target_files=sorted(allowed),
            diff=diff_text,
            branch_name=branch_name,
            worktree_path=str(wt),
            rationale=f"Command-proposed remediation for {cluster.cluster_id} ({cluster.failure_class})",
        )
