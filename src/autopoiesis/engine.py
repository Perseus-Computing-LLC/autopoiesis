"""Autopoiesis Closed-Loop Engine."""

from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import Any, Dict, Optional

from autopoiesis.config import AutopoiesisConfig
from autopoiesis.curriculum import CurriculumGenerator, RedFirstCurriculumGenerator
from autopoiesis.deployment import DeploymentManager, GitPromotionManager, PromotionError
from autopoiesis.evaluator import FitnessEvaluator, SubprocessFitnessEvaluator
from autopoiesis.gate import ParetoGate
from autopoiesis.models import FailureCluster, MutationProposal, ParetoVerdict, PromotionReceipt
from autopoiesis.mutation import MutationEngine, PatchApplicatorMutationEngine, WorktreeManager
from autopoiesis.proposer import (
    CommandCurriculumGenerator,
    CommandMutationEngine,
    ProposerMemory,
    _git_control_snapshot,
    _git_head_state,
    snapshot_sandbox_for_evaluation,
    verify_sandbox_after_evaluation,
)
from autopoiesis.telemetry import ArgusTelemetrySource, ClusterEngine, JsonlTelemetrySource, TelemetrySource

logger = logging.getLogger("autopoiesis")


class AutopoiesisEngine:
    """Orchestrates the 5-stage closed-loop recursive self-evolution cycle."""

    def __init__(
        self,
        telemetry_source: TelemetrySource,
        cluster_engine: ClusterEngine,
        worktree_manager: WorktreeManager,
        mutation_engine: MutationEngine,
        curriculum_generator: CurriculumGenerator,
        fitness_evaluator: FitnessEvaluator,
        pareto_gate: ParetoGate,
        deployment_manager: DeploymentManager,
        enforce_red_first: bool = False,
        auto_merge: bool = True,
        proposer_memory: Optional[ProposerMemory] = None,
        max_attempts_per_cluster: int = 0,
        python_path: Optional[str] = None,
    ):
        self.telemetry_source = telemetry_source
        self.cluster_engine = cluster_engine
        self.worktree_manager = worktree_manager
        self.mutation_engine = mutation_engine
        self.curriculum_generator = curriculum_generator
        self.fitness_evaluator = fitness_evaluator
        self.pareto_gate = pareto_gate
        self.deployment_manager = deployment_manager
        self.enforce_red_first = enforce_red_first
        # False: evaluate and report, never call the deployment manager (config: deployment.auto_merge)
        self.auto_merge = auto_merge
        self.proposer_memory = proposer_memory
        self.max_attempts_per_cluster = max_attempts_per_cluster
        self.python_path = python_path

    @classmethod
    def from_config(
        cls,
        config: AutopoiesisConfig,
        mutation_engine: Optional[MutationEngine] = None,
        curriculum_generator: Optional[CurriculumGenerator] = None,
    ) -> AutopoiesisEngine:
        """Construct a configured engine from an AutopoiesisConfig object."""
        repo_path = Path(config.project.repo_path).resolve()
        sandbox_base = repo_path / config.mutation.sandbox_dir

        def _resolve_repo_rel(raw: Optional[str]) -> Optional[Path]:
            if not raw:
                return None
            p = Path(raw)
            return p if p.is_absolute() else (repo_path / p)

        telem_path = _resolve_repo_rel(config.telemetry.path) or (repo_path / config.telemetry.path)
        if config.telemetry.adapter == "argus":
            telemetry_source: TelemetrySource = ArgusTelemetrySource(
                telem_path, lookback_days=config.telemetry.lookback_days
            )
        else:
            telemetry_source = JsonlTelemetrySource(
                telem_path, lookback_days=config.telemetry.lookback_days
            )

        cluster_engine = ClusterEngine()
        worktree_manager = WorktreeManager(
            repo_path, sandbox_base, release_branch=config.deployment.branch
        )

        if mutation_engine is None:
            if config.mutation.proposer_command:
                mutation_engine = CommandMutationEngine(
                    repo_name=config.project.name,
                    command=config.mutation.proposer_command,
                    timeout_seconds=config.mutation.proposer_timeout_seconds,
                    env_strip=config.evaluation.env_strip,
                    env_passthrough=config.mutation.proposer_env_passthrough,
                    python_path=config.evaluation.python_path,
                )
            else:
                mutation_engine = PatchApplicatorMutationEngine(repo_name=config.project.name)

        if curriculum_generator is None:
            if config.evaluation.synthesizer_command:
                curriculum_generator = CommandCurriculumGenerator(
                    command=config.evaluation.synthesizer_command,
                    timeout_seconds=config.evaluation.synthesizer_timeout_seconds,
                    env_strip=config.evaluation.env_strip,
                    env_passthrough=config.evaluation.synthesizer_env_passthrough,
                )
            else:
                curriculum_generator = RedFirstCurriculumGenerator()

        proposer_memory: Optional[ProposerMemory] = None
        mem_p = _resolve_repo_rel(config.mutation.proposer_memory_path)
        if mem_p is not None:
            proposer_memory = ProposerMemory(mem_p)

        fitness_evaluator = SubprocessFitnessEvaluator(
            golden_test_cmd=config.evaluation.test_command,
            benchmark_cmd=config.evaluation.benchmark_command,
            env_strip=config.evaluation.env_strip,
            python_path=config.evaluation.python_path,
            enable_mutation_testing=config.evaluation.enable_mutation_testing,
            min_mutation_kill_score=config.evaluation.min_mutation_kill_score,
            outbound_gate_cmd=config.evaluation.outbound_gate_cmd,
            audit_ledger_path=_resolve_repo_rel(config.evaluation.audit_ledger_path),
            argus_src=_resolve_repo_rel(config.evaluation.argus_src),
            audit_legacy_timestamps_before=config.evaluation.audit_legacy_timestamps_before,
        )
        pareto_gate = ParetoGate(
            max_allowed_latency_degradation_pct=config.evaluation.max_latency_degradation_pct,
            prompt_token_dividend_per_rule=config.evaluation.prompt_token_dividend,
            min_mutation_kill_score=config.evaluation.min_mutation_kill_score,
        )
        deployment_manager = GitPromotionManager(
            repo_path=repo_path,
            release_branch=config.deployment.branch,
            invariants_json_path=_resolve_repo_rel(config.deployment.invariants_json_path),
            invariants_txt_path=_resolve_repo_rel(config.deployment.invariants_txt_path),
        )

        return cls(
            telemetry_source=telemetry_source,
            cluster_engine=cluster_engine,
            worktree_manager=worktree_manager,
            mutation_engine=mutation_engine,
            curriculum_generator=curriculum_generator,
            fitness_evaluator=fitness_evaluator,
            pareto_gate=pareto_gate,
            deployment_manager=deployment_manager,
            enforce_red_first=config.evaluation.enforce_red_first,
            auto_merge=config.deployment.auto_merge,
            proposer_memory=proposer_memory,
            max_attempts_per_cluster=config.mutation.max_attempts_per_cluster,
            python_path=config.evaluation.python_path,
        )

    def _promote(
        self,
        proposal: MutationProposal,
        verdict: ParetoVerdict,
        cluster: FailureCluster,
    ) -> PromotionReceipt:
        sig = inspect.signature(self.deployment_manager.promote_mutation)
        if "cluster" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            return self.deployment_manager.promote_mutation(proposal, verdict, cluster=cluster)
        return self.deployment_manager.promote_mutation(proposal, verdict)

    def run_cycle(self, dry_run: bool = False) -> Dict[str, Any]:
        """Execute a single end-to-end evolutionary cycle."""
        report: Dict[str, Any] = {
            "status": "idle",
            "clusters_discovered": 0,
            "selected_cluster": None,
            "baseline": None,
            "mutation_proposed": None,
            "verdict": None,
            "promoted": False,
            "reclaimed_tokens": 0,
            "reclaimed_prompt_tokens": 0,
        }

        # 1. SENSE: Read telemetry & cluster failures
        events = list(self.telemetry_source.iter_events())
        clusters = self.cluster_engine.cluster_events(events)
        report["clusters_discovered"] = len(clusters)

        if not clusters:
            report["status"] = "no_clusters"
            return report

        target_cluster: Optional[FailureCluster] = None
        if self.proposer_memory is not None:
            for cand in clusters:
                if self.proposer_memory.is_promoted(cand.cluster_id):
                    continue
                if (
                    self.max_attempts_per_cluster > 0
                    and self.proposer_memory.attempt_count(cand.cluster_id)
                    >= self.max_attempts_per_cluster
                ):
                    continue
                target_cluster = cand
                break
            if target_cluster is None:
                report["status"] = "clusters_exhausted"
                return report
        else:
            target_cluster = clusters[0]
        report["selected_cluster"] = {
            "cluster_id": target_cluster.cluster_id,
            "tool": target_cluster.tool,
            "failure_class": target_cluster.failure_class,
            "occurrences": target_cluster.occurrences,
            "recent_24h_occurrences": target_cluster.recent_24h_occurrences,
            "baseline_rate": round(target_cluster.baseline_rate, 6),
            "wilson_ci": [round(target_cluster.wilson_lower, 6), round(target_cluster.wilson_upper, 6)],
            "template": target_cluster.template,
            "is_transient": target_cluster.is_transient,
        }

        # 2. CREATE SANDBOX
        sandbox_path: Optional[Path] = None
        branch_name = f"autopoiesis-eval-{target_cluster.cluster_id}"
        try:
            sandbox_path = self.worktree_manager.create_sandbox(branch_name)
            is_git_sandbox = (Path(sandbox_path) / ".git").exists()
            initial_head = _git_head_state(Path(sandbox_path)) if is_git_sandbox else None
            initial_git_control = _git_control_snapshot(Path(sandbox_path)) if is_git_sandbox else None

            # 2b. BASELINE: Measure unpatched HEAD before curriculum and mutation
            baseline_report = self.fitness_evaluator.evaluate_baseline(sandbox_path)
            if baseline_report is not None:
                report["baseline"] = {
                    "latency_ms": baseline_report.p95_latency_ms,
                    "tests_passed": baseline_report.golden_tests_passed,
                    "tests_failed": baseline_report.golden_tests_failed,
                    "healthy": bool(
                        baseline_report.details.get(
                            "baseline_healthy",
                            baseline_report.golden_tests_failed == 0 and baseline_report.test_pass_rate == 1.0,
                        )
                    ),
                }

            # 3. CURRICULUM: Synthesize challenge tests
            synthetic_tests = self.curriculum_generator.generate_curriculum(
                target_cluster, None, sandbox_path
            )

            # 3b. RED-FIRST VERIFICATION: Ensure challenge test fails on unpatched HEAD
            if self.enforce_red_first:
                red_snap = (
                    snapshot_sandbox_for_evaluation(sandbox_path, [], synthetic_tests)
                    if is_git_sandbox
                    else None
                )
                red_pp: Optional[str] = self.python_path
                if red_pp is None:
                    red_pp = getattr(self.fitness_evaluator, "python_path", None)
                red_sig = inspect.signature(self.curriculum_generator.verify_red_on_head)
                if red_pp and "pythonpath" in red_sig.parameters:
                    pp_obj = Path(red_pp)
                    resolved_red_pp = str(
                        pp_obj if pp_obj.is_absolute() else (Path(sandbox_path) / pp_obj)
                    )
                    is_red = self.curriculum_generator.verify_red_on_head(
                        synthetic_tests, sandbox_path, pythonpath=resolved_red_pp
                    )
                else:
                    is_red = self.curriculum_generator.verify_red_on_head(
                        synthetic_tests, sandbox_path
                    )
                red_tamper: Optional[str] = None
                if is_git_sandbox:
                    red_tamper = verify_sandbox_after_evaluation(sandbox_path, red_snap)
                    if red_tamper is None and (
                        initial_head is None or _git_head_state(Path(sandbox_path)) != initial_head
                    ):
                        red_tamper = "RED-first verification mutated sandbox git HEAD"
                    if red_tamper is None and (
                        initial_git_control is None
                        or _git_control_snapshot(Path(sandbox_path)) != initial_git_control
                    ):
                        red_tamper = "RED-first verification tampered with git config/hooks metadata"
                if red_tamper is not None or not is_red:
                    synth_err = getattr(self.curriculum_generator, "last_error", None)
                    if red_tamper is not None:
                        reason = f"M4 Sandbox Integrity Breach during RED-first verification: {red_tamper}"
                    elif not synthetic_tests and synth_err:
                        reason = f"Curriculum synthesis failed ({synth_err})."
                    else:
                        reason = "Challenge test passed on unpatched HEAD (violates RED-first invariant)."
                    report["status"] = "challenge_not_red_on_head"
                    report["verdict"] = {
                        "is_pareto_dominant": False,
                        "zero_regression": True,
                        "defect_eliminated": False,
                        "security_verified": False if red_tamper is not None else True,
                        "rejection_reasons": [reason],
                        "reclaimed_tokens": 0,
                    }
                    if self.proposer_memory is not None:
                        self.proposer_memory.record_attempt(
                            target_cluster.cluster_id,
                            "none",
                            "",
                            "challenge_not_red_on_head",
                            [reason],
                        )
                    return report

            # 4. MUTATE: Apply proposed mutation
            prior_rejections = (
                self.proposer_memory.recent_rejections(target_cluster.cluster_id)
                if self.proposer_memory is not None
                else []
            )
            prop_sig = inspect.signature(self.mutation_engine.propose_mutation)
            prop_kwargs: Dict[str, Any] = {}
            if "synthetic_tests" in prop_sig.parameters:
                prop_kwargs["synthetic_tests"] = synthetic_tests
            if "prior_rejections" in prop_sig.parameters:
                prop_kwargs["prior_rejections"] = prior_rejections

            proposal = self.mutation_engine.propose_mutation(
                target_cluster, sandbox_path, **prop_kwargs
            )
            if not proposal:
                report["status"] = "mutation_failed"
                mut_err = getattr(self.mutation_engine, "last_error", None)
                if mut_err:
                    report["mutation_error"] = mut_err
                if self.proposer_memory is not None:
                    self.proposer_memory.record_attempt(
                        target_cluster.cluster_id,
                        "none",
                        "",
                        "mutation_failed",
                        [mut_err or "proposer returned no mutation"],
                    )
                return report

            report["mutation_proposed"] = proposal.proposal_id

            if (
                self.proposer_memory is not None
                and self.proposer_memory.has_failed_diff(target_cluster.cluster_id, proposal.diff)
            ):
                report["status"] = "duplicate_failed_proposal"
                report["verdict"] = {
                    "is_pareto_dominant": False,
                    "zero_regression": False,
                    "defect_eliminated": False,
                    "performance_acceptable": False,
                    "rejection_reasons": [
                        "Duplicate mutation diff previously rejected for this cluster."
                    ],
                    "reclaimed_tokens": 0,
                }
                self.proposer_memory.record_attempt(
                    target_cluster.cluster_id,
                    proposal.proposal_id,
                    proposal.diff,
                    "duplicate_failed_proposal",
                    report["verdict"]["rejection_reasons"],
                )
                return report

            # 5. EVALUATE: Multi-objective Pareto evaluation against unpatched baseline
            # Snapshot worktree state before running untrusted candidate code to block TOCTOU tampering.
            eval_snap = (
                snapshot_sandbox_for_evaluation(
                    sandbox_path, proposal.target_files, synthetic_tests
                )
                if is_git_sandbox
                else None
            )
            fitness = self.fitness_evaluator.evaluate(proposal, synthetic_tests)
            toctou_err = (
                verify_sandbox_after_evaluation(sandbox_path, eval_snap)
                if is_git_sandbox
                else None
            )
            if is_git_sandbox and toctou_err is None:
                if initial_head is None or _git_head_state(Path(sandbox_path)) != initial_head:
                    toctou_err = "sandbox git HEAD drifted from worktree creation baseline"
                elif (
                    initial_git_control is None
                    or _git_control_snapshot(Path(sandbox_path)) != initial_git_control
                ):
                    toctou_err = "git config/hooks metadata drifted from worktree creation baseline"
            verdict = self.pareto_gate.evaluate_candidate(fitness, baseline_report=baseline_report)
            if toctou_err is not None:
                verdict.is_pareto_dominant = False
                verdict.security_verified = False
                verdict.rejection_reasons.append(f"M4 Sandbox Integrity Breach: {toctou_err}")
            report["verdict"] = {
                "is_pareto_dominant": verdict.is_pareto_dominant,
                "zero_regression": verdict.zero_regression,
                "defect_eliminated": verdict.defect_eliminated,
                "performance_acceptable": verdict.performance_acceptable,
                "security_verified": verdict.security_verified,
                "mutation_kill_score": fitness.mutation_kill_score,
                "rejection_reasons": verdict.rejection_reasons,
                "reclaimed_tokens": verdict.reclaimed_prompt_tokens,
            }
            if fitness.details.get("audit_chain") is not None:
                report["audit_chain"] = fitness.details["audit_chain"]

            # 6. PROMOTE & DISTILL: If Pareto-dominant, merge and distill prompt rules
            if verdict.is_pareto_dominant and not dry_run and not self.auto_merge:
                # the operator's configuration says: do not merge. The candidate is reported, not promoted.
                report["status"] = "dominant_not_merged"
                report["promotion_skipped"] = "deployment.auto_merge is false"
            elif verdict.is_pareto_dominant and not dry_run:
                try:
                    receipt = self._promote(proposal, verdict, target_cluster)
                except PromotionError as exc:
                    report["status"] = "promotion_failed"
                    report["promotion_error"] = str(exc)
                    if self.proposer_memory is not None:
                        self.proposer_memory.record_attempt(
                            target_cluster.cluster_id,
                            proposal.proposal_id,
                            proposal.diff,
                            "promotion_failed",
                            [str(exc)],
                        )
                    return report
                reclaimed = receipt.reclaimed_prompt_tokens
                report["status"] = "promoted"
                report["promoted"] = True
                report["receipt"] = {
                    "release_id": receipt.release_id,
                    "commit_sha": receipt.commit_sha,
                    "distilled_rules": receipt.distilled_prompt_invariants,
                    "reclaimed_prompt_tokens": reclaimed,
                }
                report["reclaimed_tokens"] = reclaimed
                report["reclaimed_prompt_tokens"] = reclaimed
            else:
                report["status"] = "evaluated_not_promoted" if not dry_run else "dry_run_evaluated"

            if self.proposer_memory is not None:
                mem_status = (
                    "dry_run_dominant"
                    if (dry_run and verdict.is_pareto_dominant)
                    else report["status"]
                )
                self.proposer_memory.record_attempt(
                    target_cluster.cluster_id,
                    proposal.proposal_id,
                    proposal.diff,
                    mem_status,
                    verdict.rejection_reasons,
                )

            return report

        finally:
            if sandbox_path and sandbox_path.exists():
                self.worktree_manager.remove_sandbox(sandbox_path, branch_name=branch_name)
