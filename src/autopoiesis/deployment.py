"""Self-hosting promotion, prompt distillation, and cryptographic attestation."""

from __future__ import annotations

import abc
import datetime
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from autopoiesis.models import FailureCluster, MutationProposal, ParetoVerdict, PromotionReceipt

logger = logging.getLogger(__name__)

# Optional integration with Argus append-only audit ledger. The package is used when it is installed, or when
# its source directory is named explicitly (GitPromotionManager(argus_src=...) or AUTOPOIESIS_ARGUS_SRC).
# No location is built in.
ARGUS_SRC_ENV = "AUTOPOIESIS_ARGUS_SRC"

# Statuses excluded from prompt assembly (active_invariants.txt).
# Note: in Telarch's live active_invariants.json, "graduated" denotes an active prompt-level
# rule that graduated from candidate -> active prompt injection; only "graduated_to_code"
# (distilled into code) and "retired" are evicted from prompt assembly.
_EVICTED_STATUSES = frozenset({"graduated_to_code", "retired"})


def _argus_importable(argus_src: Optional[Path] = None) -> bool:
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


ARGUS_AVAILABLE = _argus_importable()


class PromotionError(RuntimeError):
    """The candidate was not put on the release branch. Nothing was attested."""


_SAFE_GIT_CONFIG = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "diff.external=",
    "-c",
    "core.fsmonitor=false",
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *_SAFE_GIT_CONFIG, "-C", str(cwd), *args],
        capture_output=True,
        text=True,
    )


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text to `path` via a same-directory temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _has_bounded_token(haystack: str, needle: str) -> bool:
    """Return True if `needle` occurs in `haystack` bounded by non-identifier characters."""
    if not needle:
        return False
    pattern = rf"(?<![a-z0-9_.-]){re.escape(needle)}(?![a-z0-9_.-])"
    return re.search(pattern, haystack) is not None


def _exact_match(
    record: Dict[str, Any], mutation: MutationProposal, cluster: Optional[FailureCluster]
) -> bool:
    rec_id = str(record.get("id") or "").strip()
    if not rec_id:
        return False
    candidates = {mutation.cluster_id, f"invariant.{mutation.cluster_id}"}
    if cluster is not None:
        candidates.add(cluster.cluster_id)
        if cluster.failure_class:
            candidates.add(cluster.failure_class)
    return rec_id in candidates


def _signature_match(
    record: Dict[str, Any], mutation: MutationProposal, cluster: Optional[FailureCluster]
) -> bool:
    rec_id = str(record.get("id") or "").strip()
    if not rec_id:
        return False
    rec_id_lower = rec_id.lower()
    rationale_lower = (mutation.rationale or "").lower()

    # Only match explicit identifier mentions in rationale (bounded, dotted or >= 4 chars)
    if ("." in rec_id_lower or len(rec_id_lower) >= 4) and _has_bounded_token(
        rationale_lower, rec_id_lower
    ):
        return True

    if cluster is not None:
        tool = (cluster.tool or "").strip().lower()
        if not tool:
            return False
        if rec_id_lower == tool:
            return True
        if rec_id_lower.startswith(f"{tool}."):
            suffix = rec_id_lower[len(tool) + 1 :]
            phrase = suffix.replace("_", " ").replace("-", " ").strip()
            haystack = f"{cluster.template or ''} {cluster.failure_class or ''} {mutation.rationale or ''}".lower()
            if phrase and re.search(rf"\b{re.escape(phrase)}\b", haystack):
                return True
            # For multi-word suffixes, require every token (including negations like not/no)
            # to match as a whole word — never collapse a multi-word slug to a single word.
            tokens = [w for w in phrase.split() if w]
            if len(tokens) >= 2 and all(
                re.search(rf"\b{re.escape(w)}\b", haystack) for w in tokens
            ):
                return True
    return False


class DeploymentManager(abc.ABC):
    """Abstract interface for promoting Pareto-dominant mutations into production."""

    @abc.abstractmethod
    def promote_mutation(
        self,
        mutation: MutationProposal,
        verdict: ParetoVerdict,
        cluster: Optional[FailureCluster] = None,
    ) -> PromotionReceipt:
        pass


class GitPromotionManager(DeploymentManager):
    """Promotes mutations via git merge, releases, prompt distillation, and Argus attestation."""

    def __init__(
        self,
        repo_path: Path,
        release_branch: str = "main",
        ledger_path: Optional[Path] = None,
        argus_src: Optional[Path] = None,
        invariants_json_path: Optional[Path] = None,
        invariants_txt_path: Optional[Path] = None,
    ):
        self.repo_path = Path(repo_path).resolve()
        self.release_branch = release_branch
        self.ledger_path = Path(ledger_path).resolve() if ledger_path else None
        self.argus_src = Path(argus_src) if argus_src else None
        self.invariants_json_path = Path(invariants_json_path).resolve() if invariants_json_path else None
        self.invariants_txt_path = Path(invariants_txt_path).resolve() if invariants_txt_path else None

    def _validate_invariants_store(self) -> None:
        """Fail closed before mutating the release branch if a configured invariants file is corrupt."""
        if self.invariants_json_path is None or not self.invariants_json_path.is_file():
            return
        try:
            raw = json.loads(self.invariants_json_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PromotionError(
                f"invariants store {self.invariants_json_path} is unreadable or corrupt: {exc}"
            ) from exc
        if not isinstance(raw, (dict, list)):
            raise PromotionError(
                f"invariants store {self.invariants_json_path} must be a JSON object or list"
            )
        if isinstance(raw, dict) and "active_invariants" in raw and not isinstance(raw["active_invariants"], list):
            raise PromotionError(
                f"invariants store {self.invariants_json_path} has non-list active_invariants"
            )

    def _evict_invariants(
        self,
        release_id: str,
        commit_sha: str,
        mutation: MutationProposal,
        now_iso: str,
        cluster: Optional[FailureCluster] = None,
    ) -> Optional[Tuple[List[str], int]]:
        """Graduate matching prompt invariants to code and regenerate active_invariants.txt.

        Returns `(evicted_ids, reclaimed_tokens)` when `invariants_json_path` exists and is readable,
        or `None` when no invariant store is configured/present (caller falls back to synthetic dividend).
        """
        if self.invariants_json_path is None or not self.invariants_json_path.is_file():
            return None

        try:
            raw = json.loads(self.invariants_json_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("Failed reading invariants store %s: %s", self.invariants_json_path, exc)
            return ([], 0)

        if isinstance(raw, dict):
            records = raw.get("active_invariants")
            if not isinstance(records, list):
                return ([], 0)
        elif isinstance(raw, list):
            records = raw
        else:
            return ([], 0)

        dict_records = [r for r in records if isinstance(r, dict)]
        matches = [r for r in dict_records if _exact_match(r, mutation, cluster)]
        if not matches:
            matches = [r for r in dict_records if _signature_match(r, mutation, cluster)]

        evicted_ids: List[str] = []
        reclaimed_tokens = 0
        changed = False
        invariants_map = (
            raw.get("invariants")
            if isinstance(raw, dict) and isinstance(raw.get("invariants"), dict)
            else None
        )
        efficacy_map = (
            raw.get("efficacy_tracker")
            if isinstance(raw, dict) and isinstance(raw.get("efficacy_tracker"), dict)
            else None
        )

        for rec in matches:
            current_status = str(rec.get("status") or "")
            if current_status in _EVICTED_STATUSES:
                # Idempotent: already graduated to code or retired; do not overwrite or double-count
                continue
            distilled_meta = {
                "release_id": release_id,
                "commit_sha": commit_sha,
                "at": now_iso,
            }
            rec["status"] = "graduated_to_code"
            rec["distilled"] = distilled_meta
            rec_id = str(rec.get("id") or mutation.cluster_id)
            evicted_ids.append(rec_id)
            content_text = str(rec.get("content") or "")
            if content_text:
                reclaimed_tokens += math.ceil(len(content_text) / 4)

            # Sync Telarch v3 top-level invariants & efficacy_tracker maps when present
            if invariants_map is not None and isinstance(invariants_map.get(rec_id), dict):
                invariants_map[rec_id]["status"] = "graduated_to_code"
                invariants_map[rec_id]["injectable"] = False
                invariants_map[rec_id]["distilled"] = distilled_meta
            if efficacy_map is not None and isinstance(efficacy_map.get(rec_id), dict):
                efficacy_map[rec_id]["status"] = "graduated_to_code"
                efficacy_map[rec_id]["injectable"] = False
            changed = True

        active_records = [
            r for r in dict_records if str(r.get("status") or "") not in _EVICTED_STATUSES
        ]

        try:
            if changed:
                if isinstance(raw, dict):
                    if "included_count" in raw:
                        raw["included_count"] = len(active_records)
                    if "tokens_consumed" in raw and isinstance(raw["tokens_consumed"], int):
                        raw["tokens_consumed"] = max(0, raw["tokens_consumed"] - reclaimed_tokens)
                _atomic_write_text(self.invariants_json_path, json.dumps(raw, indent=2) + "\n")

            if self.invariants_txt_path is not None:
                lines = [
                    f"- {r['content']}"
                    for r in active_records
                    if isinstance(r.get("content"), str) and r["content"].strip()
                ]
                txt_content = ("\n".join(lines) + "\n") if lines else ""
                existing_txt: Optional[str] = None
                if self.invariants_txt_path.is_file():
                    try:
                        existing_txt = self.invariants_txt_path.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError):
                        existing_txt = None
                if changed or existing_txt != txt_content:
                    _atomic_write_text(self.invariants_txt_path, txt_content)
        except OSError as exc:
            logger.warning("Failed writing evicted invariants state: %s", exc)
            return ([], 0)

        return (evicted_ids, reclaimed_tokens)

    def _record_attestation(
        self,
        release_id: str,
        commit_sha: str,
        mutation: MutationProposal,
        verdict: ParetoVerdict,
        now_iso: str,
        reclaimed_tokens: int,
    ) -> Optional[int]:
        """Record SHA-256 tamper-evident attestation event in Argus ledger and write local card."""
        seq: Optional[int] = None
        event_hash: Optional[str] = None

        if self.ledger_path and self.ledger_path.parent.exists() and _argus_importable(self.argus_src):
            try:
                from argus_ledger.ledger import AppendOnlyLedger  # type: ignore

                ledger = AppendOnlyLedger(str(self.ledger_path))
                # Note: Argus ledger payloads accept ints/strings only (canonical hashing)
                payload: Dict[str, Any] = {
                    "release_id": str(release_id),
                    "commit_sha": str(commit_sha),
                    "cluster_id": str(mutation.cluster_id),
                    "proposal_id": str(mutation.proposal_id),
                    "reclaimed_tokens": int(reclaimed_tokens),
                    "zero_regression": "true" if verdict.zero_regression else "false",
                    "defect_eliminated": "true" if verdict.defect_eliminated else "false",
                }
                ev = ledger.append(
                    event_type="autopoiesis.mutation_promoted",
                    actor="autopoiesis",
                    payload=payload,
                )
                seq = getattr(ev, "sequence", None)
                event_hash = getattr(ev, "event_hash", None)
            except Exception:
                pass

        # Write Attested Computation Card
        attest_dir = self.repo_path / ".autopoiesis" / "attestations"
        try:
            attest_dir.mkdir(parents=True, exist_ok=True)
            card: Dict[str, Any] = {
                "type": "Attested Computation",
                "title": f"Autogenous Release {release_id}",
                "description": f"Pareto-dominant self-repair for cluster {mutation.cluster_id}",
                "release_id": release_id,
                "commit_sha": commit_sha,
                "cluster_id": mutation.cluster_id,
                "proposal_id": mutation.proposal_id,
                "created_at": now_iso,
                "reclaimed_tokens": reclaimed_tokens,
                "zero_regression": verdict.zero_regression,
                "defect_eliminated": verdict.defect_eliminated,
                "argus_receipt_seq": seq,
                "argus_event_hash": event_hash,
            }
            card_bytes = json.dumps(card, sort_keys=True, separators=(",", ":")).encode("utf-8")
            card["card_sha256"] = hashlib.sha256(card_bytes).hexdigest()

            card_path = attest_dir / f"{release_id}.json"
            card_path.write_text(json.dumps(card, indent=2), encoding="utf-8")
        except Exception:
            pass

        return seq

    def _release_ref(self) -> str:
        return f"refs/heads/{self.release_branch}"

    def _release_tip(self) -> Optional[str]:
        res = _git(self.repo_path, "rev-parse", "-q", "--verify", f"{self._release_ref()}^{{commit}}")
        return res.stdout.strip() if res.returncode == 0 else None

    def _worktree_on_release_branch(self) -> Optional[Path]:
        """The worktree that has the release branch checked out, if any."""
        res = _git(self.repo_path, "worktree", "list", "--porcelain")
        if res.returncode != 0:
            raise PromotionError(f"cannot list worktrees: {res.stderr.strip()[-300:]}")
        current: Optional[Path] = None
        for line in res.stdout.splitlines():
            if line.startswith("worktree "):
                current = Path(line[len("worktree "):])
            elif line == f"branch {self._release_ref()}":
                return current
        return None

    def _advance_release_branch(self, old_tip: str, commit_sha: str) -> None:
        """Fast-forward the configured release branch to `commit_sha`, or raise PromotionError.

        The branch that moves is `release_branch`, whatever is checked out in `repo_path`. Where the release
        branch is checked out, the fast-forward is done there so that its files follow; where it is not checked
        out anywhere, the ref is moved with a compare-and-swap against the tip seen before.
        """
        if _git(self.repo_path, "merge-base", "--is-ancestor", old_tip, commit_sha).returncode != 0:
            raise PromotionError(
                f"{self.release_branch} ({old_tip[:8]}) is not an ancestor of the candidate {commit_sha[:8]}: "
                f"not a fast-forward")
        holder = self._worktree_on_release_branch()
        if holder is not None:
            res = _git(holder, "merge", "--ff-only", commit_sha)
            how = f"git merge --ff-only in {holder}"
        else:
            res = _git(self.repo_path, "update-ref", "-m", f"autopoiesis: promote {commit_sha[:8]}",
                       self._release_ref(), commit_sha, old_tip)
            how = "git update-ref"
        if res.returncode != 0:
            raise PromotionError(f"{how} failed (exit {res.returncode}): {(res.stderr or res.stdout).strip()[-400:]}")
        if self._release_tip() != commit_sha:
            raise PromotionError(f"after {how}, {self.release_branch} does not point at {commit_sha[:8]}")

    def promote_mutation(
        self,
        mutation: MutationProposal,
        verdict: ParetoVerdict,
        cluster: Optional[FailureCluster] = None,
    ) -> PromotionReceipt:
        """Commit the candidate, fast-forward the release branch to it, distill invariants, then attest.

        Raises PromotionError when the commit is not on the release branch afterwards (or when a
        configured invariants store fails pre-validation); in that case no invariant eviction,
        no ledger event, no attestation card and no receipt exist.
        """
        if not verdict.is_pareto_dominant:
            raise ValueError(f"Cannot promote non-dominant candidate {mutation.proposal_id}")

        worktree = Path(mutation.worktree_path)
        old_tip = self._release_tip()
        if old_tip is None:
            raise PromotionError(f"release branch {self.release_branch!r} does not exist in {self.repo_path}")

        # Pre-validate configured invariants store before mutating the release branch
        self._validate_invariants_store()

        # 1. Commit in worktree
        commit_msg = (
            f"chore(autopoiesis): autogenous promotion of {mutation.proposal_id}\n\n"
            f"Remediates failure cluster {mutation.cluster_id}.\n"
            f"Pareto verdict: zero_regression={verdict.zero_regression}, "
            f"defect_eliminated={verdict.defect_eliminated}."
        )
        for step in (("add", "-A"), ("commit", "--no-verify", "-m", commit_msg), ("rev-parse", "HEAD")):
            res = _git(worktree, *step)
            if res.returncode != 0:
                raise PromotionError(
                    f"git {step[0]} failed in the candidate worktree (exit {res.returncode}): "
                    f"{(res.stderr or res.stdout).strip()[-400:]}")
        commit_sha = res.stdout.strip()

        # 2. Fast-forward the release branch; anything short of that is not a promotion
        self._advance_release_branch(old_tip, commit_sha)

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        release_id = f"rel_{commit_sha[:8]}"

        # 3. Prompt Distillation Dividend (Harpe / Kibisis invariant eviction)
        eviction = self._evict_invariants(
            release_id=release_id,
            commit_sha=commit_sha,
            mutation=mutation,
            now_iso=now_iso,
            cluster=cluster,
        )
        if eviction is None:
            distilled_ids = [f"invariant.{mutation.cluster_id}"]
            reclaimed_tokens = verdict.reclaimed_prompt_tokens
        else:
            distilled_ids, reclaimed_tokens = eviction

        # 4. Cryptographic attestation
        receipt_seq = self._record_attestation(
            release_id=release_id,
            commit_sha=commit_sha,
            mutation=mutation,
            verdict=verdict,
            now_iso=now_iso,
            reclaimed_tokens=reclaimed_tokens,
        )

        receipt = PromotionReceipt(
            release_id=release_id,
            commit_sha=commit_sha,
            merged_at=now_iso,
            pareto_verdict=verdict,
            promoted_artifacts=mutation.target_files,
            distilled_prompt_invariants=distilled_ids,
            audit_receipt_seq=receipt_seq,
            reclaimed_prompt_tokens=reclaimed_tokens,
        )
        return receipt
