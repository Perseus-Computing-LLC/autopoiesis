"""Pluggable command-driven proposer, curriculum synthesizer, and proposer memory."""

from __future__ import annotations

import datetime
import difflib
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from autopoiesis.curriculum import RedFirstCurriculumGenerator
from autopoiesis.evaluator import DEFAULT_ENV_STRIP
from autopoiesis.models import FailureCluster, MutationProposal
from autopoiesis.mutation import MutationEngine

# Files an untrusted mutation proposer is never permitted to edit (prevents harness gaming,
# git cloaking, pytest runner shadowing, and Python startup hijacking inside the worktree).
_FORBIDDEN_BASENAMES = frozenset(
    {
        "conftest.py",
        "pytest.py",
        "_pytest.py",
        "pluggy.py",
        "iniconfig.py",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
        "sitecustomize.py",
        "usercustomize.py",
        ".gitignore",
        ".gitattributes",
        ".gitmodules",
    }
)
_FORBIDDEN_BASENAME_PREFIXES = (
    "sitecustomize.",
    "usercustomize.",
    "pytest.",
    "_pytest.",
    "pluggy.",
    "iniconfig.",
    "conftest.",
)
_FORBIDDEN_SUFFIXES = (".pth",)
_FORBIDDEN_SEGMENTS = frozenset(
    {
        ".github",
        ".git",
        "sitecustomize",
        "usercustomize",
        "pytest",
        "_pytest",
        "pluggy",
        "iniconfig",
        "conftest",
    }
)
_FORBIDDEN_PREFIXES = (".github/", ".git/", "tests/autopoiesis_synthetic/")
def _discover_pytest11_toplevels() -> frozenset[str]:
    names: set[str] = set()
    try:
        from importlib import metadata as importlib_metadata

        eps = importlib_metadata.entry_points()
        group = eps.select(group="pytest11") if hasattr(eps, "select") else eps.get("pytest11", [])
        for ep in group:
            mod = str(getattr(ep, "value", "")).split(":", 1)[0].split(".", 1)[0].strip()
            if mod:
                names.add(mod)
    except Exception:
        pass
    return frozenset(names)


# Top-level module/package names that would shadow stdlib or pytest runtime dependencies
# when placed at the worktree root or under configured python_path roots.
_FORBIDDEN_TOPLEVEL_MODULES = (
    frozenset(getattr(sys, "stdlib_module_names", frozenset()))
    | _discover_pytest11_toplevels()
    | frozenset(
        {
            "pytest",
            "_pytest",
            "pluggy",
            "iniconfig",
            "pygments",
            "packaging",
            "colorama",
            "tomli",
            "exceptiongroup",
            "py",
            "sitecustomize",
            "usercustomize",
            "conftest",
            "anyio",
            "typing_extensions",
        }
    )
)
_GIT_SAFE_CONFIG: Tuple[str, ...] = (
    "-c",
    "diff.external=",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=",
)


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


def _normalize_rel_path(rel_path: str) -> str:
    """Normalize a relative POSIX path without stripping leading dots from dotfiles."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_forbidden_harness_or_startup_path(
    rel_path: str,
    extra_python_roots: Optional[Sequence[str]] = None,
) -> bool:
    """Return True if path touches pytest/git config, startup hooks, stdlib shadows, or .git/.github trees."""
    norm = _normalize_rel_path(rel_path)
    if not norm:
        return True
    p = Path(norm)
    name = p.name
    if name in _FORBIDDEN_BASENAMES:
        return True
    if any(name.startswith(pfx) for pfx in _FORBIDDEN_BASENAME_PREFIXES):
        return True
    if any(name.endswith(sfx) for sfx in _FORBIDDEN_SUFFIXES):
        return True
    if any(part in _FORBIDDEN_SEGMENTS for part in p.parts):
        return True
    # Block top-level (or src/lib/configured python_path top-level) modules/packages
    # shadowing Python stdlib, pytest, or pytest11 plugin dependencies.
    parts = p.parts
    if parts:
        candidate_slices: List[Tuple[str, ...]] = [parts]
        if len(parts) >= 2 and parts[0] in ("src", "lib"):
            candidate_slices.append(parts[1:])
        for raw_root in (extra_python_roots or ()):
            rn = _normalize_rel_path(str(raw_root)).rstrip("/")
            if not rn:
                continue
            rparts = Path(rn).parts
            if rparts and len(parts) > len(rparts) and parts[: len(rparts)] == rparts:
                candidate_slices.append(parts[len(rparts) :])
        for check_parts in candidate_slices:
            if not check_parts:
                continue
            first = check_parts[0]
            if len(check_parts) == 1:
                stem = first.split(".", 1)[0]
                if stem in _FORBIDDEN_TOPLEVEL_MODULES and (
                    first.endswith((".py", ".pyc", ".pyo", ".so", ".pyd")) or "." not in first
                ):
                    return True
            elif first in _FORBIDDEN_TOPLEVEL_MODULES:
                return True
    return False


def _is_forbidden_mutation_path(
    rel_path: str,
    extra_python_roots: Optional[Sequence[str]] = None,
) -> bool:
    norm = _normalize_rel_path(rel_path)
    if _is_forbidden_harness_or_startup_path(norm, extra_python_roots=extra_python_roots):
        return True
    return any(norm.startswith(prefix) for prefix in _FORBIDDEN_PREFIXES)


def _verify_worktree_readable(wt: Path) -> Optional[str]:
    """Fail closed if the worktree root or any non-.git directory is unreadable/non-listable (e.g. chmod 0111)."""
    try:
        wt_st = os.lstat(wt)
    except OSError as exc:
        return f"sandbox worktree root is unreadable: {exc}"
    if stat.S_ISLNK(wt_st.st_mode) or not stat.S_ISDIR(wt_st.st_mode):
        return "sandbox worktree root is not a real directory"
    if (wt_st.st_mode & 0o500) != 0o500:
        return f"sandbox worktree root permissions restrict listing ({oct(stat.S_IMODE(wt_st.st_mode))})"

    def _raise_walk_error(exc: OSError) -> None:
        raise exc

    try:
        for dirpath, dirnames, _filenames in os.walk(
            wt, followlinks=False, onerror=_raise_walk_error
        ):
            dp = Path(dirpath)
            if dp == wt and ".git" in dirnames:
                dirnames.remove(".git")
            dst = os.lstat(dp)
            if not stat.S_ISLNK(dst.st_mode) and stat.S_ISDIR(dst.st_mode):
                if (dst.st_mode & 0o500) != 0o500:
                    return f"sandbox directory permissions restrict listing: {dp}"
            for dname in dirnames:
                child = dp / dname
                cst = os.lstat(child)
                if not stat.S_ISLNK(cst.st_mode) and stat.S_ISDIR(cst.st_mode):
                    if (cst.st_mode & 0o500) != 0o500:
                        return f"sandbox directory permissions restrict listing: {child}"
    except OSError as exc:
        return f"sandbox worktree directory walk failed: {exc}"
    return None


def _git_ignored_files(wt: Path) -> Optional[set[str]]:
    """Return all currently ignored paths (`!!`) in the worktree, or None on git failure."""
    if _verify_worktree_readable(wt) is not None:
        return None
    try:
        res = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "status", "--porcelain", "-z", "-uall", "--ignored"],
            capture_output=True,
            check=True,
        )
    except (subprocess.CalledProcessError, OSError):
        return None
    if res.stderr.strip():
        return None
    return {dest for xy, dest, _orig in _parse_porcelain_z(res.stdout) if xy == "!!"}


def _git_hidden_index_entries(wt: Path) -> Optional[set[str]]:
    """Return tracked files carrying --skip-worktree ('S') or --assume-unchanged (lowercase) flags."""
    try:
        raw = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "ls-files", "-v", "-z"],
            capture_output=True,
            check=True,
        ).stdout
    except (subprocess.CalledProcessError, OSError):
        return None
    flagged: set[str] = set()
    for tok in raw.split(b"\x00"):
        if len(tok) < 3:
            continue
        rec = tok.decode("utf-8", errors="surrogateescape")
        tag = rec[0]
        if tag == "S" or tag.islower():
            flagged.add(_normalize_rel_path(rec[2:]))
    return flagged


def _git_control_snapshot(wt: Path) -> Optional[Dict[str, bytes]]:
    """Snapshot sensitive git control files (shared config, info/*, hooks/*, worktree gitdir).

    Fails closed (returns None) if any inspected git control file or directory is a symlink
    or unreadable, preventing symlinked hook injection (e.g. .git/hooks/pre-commit).
    """
    try:
        common_raw = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        git_raw = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        return None
    if not common_raw or not git_raw:
        return None

    common_dir = Path(common_raw)
    if not common_dir.is_absolute():
        common_dir = (wt / common_dir).resolve()
    git_dir = Path(git_raw)
    if not git_dir.is_absolute():
        git_dir = (wt / git_dir).resolve()

    snap: Dict[str, bytes] = {}
    for base_dir in (common_dir, git_dir):
        try:
            bst = os.lstat(base_dir)
        except OSError:
            return None
        if stat.S_ISLNK(bst.st_mode) or not stat.S_ISDIR(bst.st_mode):
            return None
    roots = [
        common_dir / "config",
        common_dir / "config.worktree",
        common_dir / "info",
        common_dir / "info" / "exclude",
        common_dir / "info" / "attributes",
        git_dir / "config",
        git_dir / "config.worktree",
        git_dir / "info",
        git_dir / "info" / "exclude",
        git_dir / "info" / "attributes",
        git_dir / "HEAD",
        wt / ".git",
    ]
    for p in roots:
        try:
            pst = os.lstat(p)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if stat.S_ISLNK(pst.st_mode):
            return None
        if stat.S_ISREG(pst.st_mode):
            try:
                h = hashlib.sha256()
                h.update(f"{stat.S_IMODE(pst.st_mode):o}:".encode("ascii"))
                h.update(p.read_bytes())
                snap[str(p)] = h.digest()
            except OSError:
                return None
        elif not stat.S_ISDIR(pst.st_mode):
            return None

    def _raise_walk_error(exc: OSError) -> None:
        raise exc

    for subdir in (
        common_dir / "hooks",
        common_dir / "info",
        git_dir / "hooks",
        git_dir / "info",
    ):
        try:
            sst = os.lstat(subdir)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if stat.S_ISLNK(sst.st_mode):
            return None
        if not stat.S_ISDIR(sst.st_mode):
            return None
        try:
            for dirpath, dirnames, filenames in os.walk(
                subdir, followlinks=False, onerror=_raise_walk_error
            ):
                dp = Path(dirpath)
                dst = os.lstat(dp)
                if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                    return None
                for dname in dirnames:
                    cdst = os.lstat(dp / dname)
                    if stat.S_ISLNK(cdst.st_mode) or not stat.S_ISDIR(cdst.st_mode):
                        return None
                for fname in filenames:
                    hp = dp / fname
                    hst = os.lstat(hp)
                    if stat.S_ISLNK(hst.st_mode) or not stat.S_ISREG(hst.st_mode):
                        return None
                    h = hashlib.sha256()
                    h.update(f"{stat.S_IMODE(hst.st_mode):o}:".encode("ascii"))
                    h.update(hp.read_bytes())
                    snap[str(hp)] = h.digest()
        except OSError:
            return None
    return snap


def _hash_sandbox_files(
    wt: Path,
    rel_paths: Sequence[str],
    synthetic_tests: Sequence[Path],
) -> Optional[Dict[str, Optional[bytes]]]:
    """Hash every tracked/untracked candidate file and synthetic test file in the sandbox."""
    wt_resolved = wt.resolve()
    paths: set[str] = {_normalize_rel_path(p) for p in rel_paths if p}
    for sp in synthetic_tests:
        sp_path = Path(sp)
        if sp_path.is_symlink():
            return None
        try:
            paths.add(_normalize_rel_path(sp_path.resolve().relative_to(wt_resolved).as_posix()))
        except ValueError:
            return None

    hashes: Dict[str, Optional[bytes]] = {}
    for rel in sorted(paths):
        if rel.endswith("/"):
            return None
        full = wt_resolved / rel
        if full.is_symlink() or full.is_dir():
            return None
        if not full.exists():
            hashes[rel] = None
            continue
        try:
            resolved = full.resolve()
            if not resolved.is_relative_to(wt_resolved) or not resolved.is_file():
                return None
            hashes[rel] = hashlib.sha256(resolved.read_bytes()).digest()
        except OSError:
            return None
    return hashes


def snapshot_sandbox_for_evaluation(
    sandbox_path: Path,
    target_files: Sequence[str],
    synthetic_tests: Sequence[Path],
) -> Optional[Dict[str, Any]]:
    """Capture complete worktree + git control state immediately before untrusted evaluation."""
    wt = Path(sandbox_path).resolve()
    if _verify_worktree_readable(wt) is not None:
        return None
    head = _git_head_state(wt)
    ignored = _git_ignored_files(wt)
    hidden_idx = _git_hidden_index_entries(wt)
    git_control = _git_control_snapshot(wt)
    if head is None or ignored is None or hidden_idx is None or git_control is None:
        return None
    try:
        st_res = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "status", "--porcelain", "-z", "-uall"],
            capture_output=True,
            check=True,
        )
    except (subprocess.CalledProcessError, OSError):
        return None
    if st_res.stderr.strip():
        return None
    status_z = st_res.stdout

    status_paths: List[str] = []
    for _xy, dest, orig in _parse_porcelain_z(status_z):
        if dest:
            status_paths.append(dest)
        if orig:
            status_paths.append(orig)
    all_rels = sorted(set(target_files) | set(status_paths))
    file_hashes = _hash_sandbox_files(wt, all_rels, synthetic_tests)
    if file_hashes is None:
        return None
    return {
        "head": head,
        "ignored": ignored,
        "hidden_idx": hidden_idx,
        "git_control": git_control,
        "status_z": status_z,
        "file_hashes": file_hashes,
        "all_rels": all_rels,
        "synthetic_tests": [Path(p) for p in synthetic_tests],
    }


def verify_sandbox_after_evaluation(
    sandbox_path: Path,
    before: Optional[Dict[str, Any]],
) -> Optional[str]:
    """Verify untrusted test execution did not tamper with sandbox files or git metadata (TOCTOU guard)."""
    if before is None:
        return "sandbox pre-evaluation integrity snapshot unavailable"
    wt = Path(sandbox_path).resolve()
    wt_err = _verify_worktree_readable(wt)
    if wt_err is not None:
        return wt_err
    if _git_head_state(wt) != before["head"]:
        return "evaluation mutated git HEAD or branch inside sandbox"
    if _git_control_snapshot(wt) != before["git_control"]:
        return "evaluation tampered with git config/hooks metadata"
    if _git_ignored_files(wt) != before["ignored"]:
        return "evaluation created or modified gitignored files inside sandbox"
    if _git_hidden_index_entries(wt) != before["hidden_idx"]:
        return "evaluation set hidden git index flags inside sandbox"
    try:
        st_after_res = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "status", "--porcelain", "-z", "-uall"],
            capture_output=True,
            check=True,
        )
    except (subprocess.CalledProcessError, OSError) as exc:
        return f"evaluation corrupted sandbox git status: {exc}"
    if st_after_res.stderr.strip():
        return "evaluation caused git status stderr warning inside sandbox"
    status_z_after = st_after_res.stdout
    if status_z_after != before["status_z"]:
        return "evaluation modified worktree file set during test execution (TOCTOU)"
    file_hashes_after = _hash_sandbox_files(wt, before["all_rels"], before["synthetic_tests"])
    if file_hashes_after != before["file_hashes"]:
        return "evaluation altered candidate or synthetic test contents during test execution (TOCTOU)"
    return None


def _is_valid_synthetic_test_name(rel_path: str) -> bool:
    norm = _normalize_rel_path(rel_path)
    if norm.endswith("/"):
        return False
    p = Path(norm)
    if len(p.parts) != 3 or p.parts[0] != "tests" or p.parts[1] != "autopoiesis_synthetic":
        return False
    name = p.name
    return name.startswith("test_") and name.endswith(".py")


def _git_head_state(wt: Path) -> Optional[Tuple[str, str]]:
    """Return (HEAD commit SHA, symbolic branch name) or None if git state is unreadable."""
    try:
        head = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        branch = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if not head:
            return None
        return (head, branch)
    except (subprocess.CalledProcessError, OSError):
        return None


def _parse_porcelain_z(raw_bytes: bytes) -> List[Tuple[str, str, Optional[str]]]:
    """Parse `git status --porcelain -z -uall` into [(xy, path, orig_path_or_none)]."""
    if not raw_bytes:
        return []
    tokens = raw_bytes.split(b"\x00")
    entries: List[Tuple[str, str, Optional[str]]] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        rec = tok.decode("utf-8", errors="surrogateescape")
        if len(rec) < 4:
            continue
        xy = rec[:2]
        dest_path = _normalize_rel_path(rec[3:])
        orig_path: Optional[str] = None
        if "R" in xy or "C" in xy:
            if idx < len(tokens):
                orig_raw = tokens[idx].decode("utf-8", errors="surrogateescape")
                idx += 1
                orig_path = _normalize_rel_path(orig_raw)
        entries.append((xy, dest_path, orig_path))
    return entries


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

    def is_promoted(self, cluster_id: str) -> bool:
        return any(a.get("status") == "promoted" for a in self.all_attempts(cluster_id))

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


def _snapshot_synth_dir(synth_dir: Path) -> Dict[Path, bytes]:
    snap: Dict[Path, bytes] = {}
    if not synth_dir.is_dir():
        return snap
    for p in synth_dir.glob("test_*.py"):
        if not p.is_symlink() and p.is_file():
            try:
                snap[p.resolve()] = hashlib.sha256(p.read_bytes()).digest()
            except OSError:
                pass
    return snap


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
        self.last_error: Optional[str] = None

    def generate_curriculum(
        self,
        cluster: FailureCluster,
        mutation_diff: Optional[str],
        sandbox_path: Path,
    ) -> List[Path]:
        self.last_error = None
        wt = Path(sandbox_path).resolve()
        synth_dir = wt / "tests" / "autopoiesis_synthetic"
        synth_dir.mkdir(parents=True, exist_ok=True)
        default_test_path = synth_dir / f"test_cluster_{cluster.cluster_id}.py"

        head_before = _git_head_state(wt)
        ignored_before = _git_ignored_files(wt)
        hidden_idx_before = _git_hidden_index_entries(wt)
        git_control_before = _git_control_snapshot(wt)
        synth_before = _snapshot_synth_dir(synth_dir)

        try:
            cmd_tokens = _split_command(self.command)
        except ValueError as exc:
            self.last_error = f"invalid synthesizer_command: {exc}"
            return []
        if not cmd_tokens:
            self.last_error = "empty synthesizer_command"
            return []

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
            try:
                res = subprocess.run(
                    cmd_tokens,
                    cwd=str(wt),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                self.last_error = f"synthesizer timed out after {self.timeout_seconds}s"
                return []
            except OSError as exc:
                self.last_error = f"synthesizer execution error: {exc}"
                return []

            if res.returncode != 0:
                self.last_error = f"synthesizer exited {res.returncode}"
                return []

            # Fail closed if the untrusted synthesizer committed, cloaked files, or edited outside synth_dir.
            if head_before is not None:
                head_after = _git_head_state(wt)
                if head_after != head_before:
                    self.last_error = "synthesizer mutated git HEAD or branch inside sandbox"
                    return []
                git_control_after = _git_control_snapshot(wt)
                if git_control_before is None or git_control_after != git_control_before:
                    self.last_error = "synthesizer tampered with git config/hooks metadata"
                    return []
                ignored_after = _git_ignored_files(wt)
                if ignored_before is None or ignored_after is None or ignored_after != ignored_before:
                    self.last_error = "synthesizer created or modified gitignored files inside sandbox"
                    return []
                hidden_idx_after = _git_hidden_index_entries(wt)
                if (
                    hidden_idx_before is None
                    or hidden_idx_after is None
                    or hidden_idx_after != hidden_idx_before
                ):
                    self.last_error = "synthesizer set hidden git index flags inside sandbox"
                    return []
                wt_err = _verify_worktree_readable(wt)
                if wt_err is not None:
                    self.last_error = f"synthesizer left sandbox unreadable: {wt_err}"
                    return []
                try:
                    st_res = subprocess.run(
                        ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "status", "--porcelain", "-z", "-uall"],
                        capture_output=True,
                        check=True,
                    )
                except (subprocess.CalledProcessError, OSError) as exc:
                    self.last_error = f"synthesizer corrupted sandbox git status: {exc}"
                    return []
                if st_res.stderr.strip():
                    self.last_error = "synthesizer caused git status stderr warning inside sandbox"
                    return []
                st_raw = st_res.stdout
                synth_dir_resolved = synth_dir.resolve()
                touched_synth_resolved: set[Path] = set()
                for _xy, dest, orig in _parse_porcelain_z(st_raw):
                    for touched in (dest, orig):
                        if not touched:
                            continue
                        if (
                            touched.endswith("/")
                            or not touched.startswith("tests/autopoiesis_synthetic/")
                            or _is_forbidden_harness_or_startup_path(touched)
                            or not _is_valid_synthetic_test_name(touched)
                        ):
                            self.last_error = (
                                f"synthesizer modified disallowed path inside sandbox: {touched}"
                            )
                            return []
                        raw_t = wt / touched
                        if (
                            raw_t.is_symlink()
                            or raw_t.is_dir()
                            or not raw_t.is_file()
                            or not raw_t.resolve().is_relative_to(synth_dir_resolved)
                        ):
                            self.last_error = (
                                f"synthesizer created directory, symlink, or escaping path: {touched}"
                            )
                            return []
                        touched_synth_resolved.add(raw_t.resolve())
            else:
                touched_synth_resolved = set()

            candidates: List[Path] = []
            synth_dir_resolved = synth_dir.resolve()
            if output_path.is_file():
                try:
                    out_data = json.loads(output_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    out_data = None
                if isinstance(out_data, dict):
                    raw_paths = out_data.get("test_paths")
                    if isinstance(raw_paths, list):
                        for rp in raw_paths:
                            if not isinstance(rp, str) or not rp.strip():
                                continue
                            p = Path(rp)
                            raw_cand = p if p.is_absolute() else (wt / p)
                            if raw_cand.is_symlink():
                                continue
                            cand = raw_cand.resolve()
                            if not cand.is_relative_to(synth_dir_resolved) or not cand.is_file():
                                continue
                            rel_cand = _normalize_rel_path(cand.relative_to(wt).as_posix())
                            if (
                                _is_forbidden_harness_or_startup_path(rel_cand)
                                or not _is_valid_synthetic_test_name(rel_cand)
                            ):
                                continue
                            try:
                                digest_now = hashlib.sha256(cand.read_bytes()).digest()
                            except OSError:
                                continue
                            if synth_before.get(cand) != digest_now:
                                candidates.append(cand)

            if not candidates:
                # Only pick up tests newly created or modified during THIS synthesis run.
                for p in sorted(synth_dir.glob("test_*.py")):
                    if p.is_symlink() or not p.is_file():
                        continue
                    resolved = p.resolve()
                    if not resolved.is_relative_to(wt):
                        continue
                    try:
                        digest_now = hashlib.sha256(resolved.read_bytes()).digest()
                    except OSError:
                        continue
                    if synth_before.get(resolved) != digest_now:
                        candidates.append(resolved)

            if touched_synth_resolved:
                unlisted = touched_synth_resolved - set(candidates)
                if unlisted:
                    rels = sorted(p.relative_to(wt).as_posix() for p in unlisted)
                    self.last_error = (
                        f"synthesizer created unlisted synthetic file(s): {', '.join(rels)}"
                    )
                    return []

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
        python_path: Optional[str] = None,
    ):
        self.repo_name = repo_name
        self.command = command
        self.timeout_seconds = timeout_seconds
        self.env_strip = env_strip
        self.env_passthrough = list(env_passthrough or [])
        self.python_path = python_path
        self.last_error: Optional[str] = None

    @staticmethod
    def _collect_worktree_changes(
        sandbox_path: Path,
        protected_synthetic_tests: Sequence[Path],
        extra_python_roots: Optional[Sequence[str]] = None,
    ) -> Tuple[List[str], List[str], str]:
        """Inspect git status & diff inside sandbox; separate allowed vs forbidden paths."""
        wt = Path(sandbox_path).resolve()
        synthetic_rel = set()
        for sp in protected_synthetic_tests:
            try:
                synthetic_rel.add(
                    _normalize_rel_path(Path(sp).resolve().relative_to(wt).as_posix())
                )
            except ValueError:
                pass

        wt_err = _verify_worktree_readable(wt)
        if wt_err is not None:
            return [], [f"<worktree> ({wt_err})"], ""

        st = subprocess.run(
            ["git", *_GIT_SAFE_CONFIG, "-C", str(wt), "status", "--porcelain", "-z", "-uall"],
            capture_output=True,
            check=True,
        )
        if st.stderr.strip():
            return [], ["<worktree> (git status reported stderr warning)"], ""
        allowed: List[str] = []
        untracked_allowed: List[str] = []
        forbidden: List[str] = []

        for xy, rel, orig in _parse_porcelain_z(st.stdout):
            # Reject renames/copies whose source OR destination touches a forbidden or protected path.
            if orig is not None:
                if (
                    orig.endswith("/")
                    or orig in synthetic_rel
                    or _is_forbidden_mutation_path(orig, extra_python_roots=extra_python_roots)
                ):
                    forbidden.append(orig)
                    continue

            # Reject directory/nested-repo entries (`?? evil_pkg/` from git status -uall).
            if rel.endswith("/"):
                forbidden.append(f"{rel} (nested directory/repo)")
                continue

            # Always enforce forbidden harness/startup/symlink checks even on synthetic_rel entries.
            if _is_forbidden_harness_or_startup_path(rel):
                forbidden.append(rel)
                continue

            full = wt / rel
            if full.is_symlink():
                forbidden.append(f"{rel} (symlink)")
                continue
            if full.is_dir():
                forbidden.append(f"{rel} (directory/nested repo)")
                continue
            try:
                resolved_full = full.resolve()
            except OSError:
                forbidden.append(rel)
                continue
            if not resolved_full.is_relative_to(wt):
                forbidden.append(f"{rel} (escapes sandbox)")
                continue

            # Synthetic tests generated BEFORE the proposer ran appear as untracked (`??`);
            # ignore unchanged verified `test_*.py` synthetic files, reject if staged/modified/renamed.
            if rel in synthetic_rel:
                if xy != "??" or not _is_valid_synthetic_test_name(rel) or not full.is_file():
                    forbidden.append(rel)
                continue

            if _is_forbidden_mutation_path(rel, extra_python_roots=extra_python_roots):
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
                [
                    "git",
                    *_GIT_SAFE_CONFIG,
                    "-C",
                    str(wt),
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "HEAD",
                    "--",
                    *tracked_allowed,
                ],
                capture_output=True,
                text=True,
                errors="replace",
                check=True,
            )
            if diff_res.stdout:
                diff_parts.append(diff_res.stdout)

        for rel in untracked_allowed:
            full = wt / rel
            if full.is_symlink() or not full.is_file():
                forbidden.append(f"{rel} (non-regular untracked file)")
                continue
            try:
                raw_bytes = full.read_bytes()
                text = raw_bytes.decode("utf-8", errors="replace")
                lines = text.splitlines(keepends=True)
                udiff = "".join(
                    difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{rel}")
                )
                if udiff:
                    diff_parts.append(udiff)
            except OSError:
                forbidden.append(f"{rel} (unreadable)")

        if forbidden:
            return (allowed, forbidden, "")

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

        head_before = _git_head_state(wt)
        ignored_before = _git_ignored_files(wt)
        hidden_idx_before = _git_hidden_index_entries(wt)
        git_control_before = _git_control_snapshot(wt)
        if (
            head_before is None
            or ignored_before is None
            or hidden_idx_before is None
            or git_control_before is None
        ):
            self.last_error = "sandbox worktree has unreadable git state before mutation"
            return None

        try:
            cmd_tokens = _split_command(self.command)
        except ValueError as exc:
            self.last_error = f"invalid proposer_command: {exc}"
            return None
        if not cmd_tokens:
            self.last_error = "empty proposer_command"
            return None

        # Snapshot synthetic test hashes before invoking the untrusted proposer so tampering is caught.
        synth_hashes_before: Dict[Path, bytes] = {}
        for sp in synth_list:
            if not sp.is_symlink() and sp.is_file():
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
                "Do NOT run git commit, and do NOT modify synthetic challenge tests, "
                "conftest.py, pyproject.toml, sitecustomize.py, or pytest config."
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
                    cmd_tokens,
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

        # Verify the untrusted proposer did not commit, switch branches, cloak files, or corrupt .git.
        head_after = _git_head_state(wt)
        if head_after != head_before:
            self.last_error = (
                "proposer mutated git HEAD or branch inside sandbox (commits are prohibited)"
            )
            return None
        git_control_after = _git_control_snapshot(wt)
        if git_control_after != git_control_before:
            self.last_error = "proposer tampered with git config/hooks metadata"
            return None
        ignored_after = _git_ignored_files(wt)
        if ignored_after is None or ignored_after != ignored_before:
            self.last_error = "proposer created or modified gitignored files inside sandbox"
            return None
        hidden_idx_after = _git_hidden_index_entries(wt)
        if hidden_idx_after is None or hidden_idx_after != hidden_idx_before:
            self.last_error = (
                "proposer set hidden git index flags (--skip-worktree/--assume-unchanged) inside sandbox"
            )
            return None

        # Verify the untrusted proposer did not alter, symlink, or delete the synthetic challenge tests.
        for sp, digest_before in synth_hashes_before.items():
            if sp.is_symlink() or not sp.is_file():
                self.last_error = f"proposer tampered with synthetic challenge test: {sp.name}"
                return None
            try:
                digest_now = hashlib.sha256(sp.read_bytes()).digest()
            except OSError:
                self.last_error = f"proposer tampered with synthetic challenge test: {sp.name}"
                return None
            if digest_now != digest_before:
                self.last_error = f"proposer tampered with synthetic challenge test: {sp.name}"
                return None

        try:
            extra_roots = [self.python_path] if self.python_path else None
            allowed, forbidden, diff_text = self._collect_worktree_changes(
                wt, synth_list, extra_python_roots=extra_roots
            )
        except (subprocess.CalledProcessError, OSError) as exc:
            self.last_error = f"failed inspecting sandbox git state: {exc}"
            return None

        if forbidden:
            self.last_error = (
                f"proposer modified forbidden harness/config files: {', '.join(sorted(forbidden))}"
            )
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
