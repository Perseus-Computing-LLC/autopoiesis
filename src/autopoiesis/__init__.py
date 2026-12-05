"""Autopoiesis: Recursive Self-Evolution Engine for Software Suites."""

__version__ = "0.2.0"

from autopoiesis.curriculum import CurriculumGenerator, FileBasedCurriculumGenerator
from autopoiesis.deployment import DeploymentManager, GitPromotionManager
from autopoiesis.engine import AutopoiesisEngine
from autopoiesis.evaluator import FitnessEvaluator, SubprocessFitnessEvaluator
from autopoiesis.gate import ParetoGate
from autopoiesis.models import (
    FailureCluster,
    FitnessReport,
    MutationProposal,
    ParetoVerdict,
    PromotionReceipt,
    TelemetryEvent,
)
from autopoiesis.mutation import MutationEngine, PatchApplicatorMutationEngine, WorktreeManager
from autopoiesis.proposer import (
    CommandCurriculumGenerator,
    CommandMutationEngine,
    ProposerMemory,
)
from autopoiesis.security import (
    run_outbound_gate,
    scan_diff_for_secrets,
    verify_audit_chain,
)
from autopoiesis.telemetry import (
    ArgusTelemetrySource,
    ClusterEngine,
    JsonlTelemetrySource,
    TelemetrySource,
)

__all__ = [
    "__version__",
    "AutopoiesisEngine",
    "TelemetryEvent",
    "FailureCluster",
    "MutationProposal",
    "FitnessReport",
    "ParetoVerdict",
    "PromotionReceipt",
    "TelemetrySource",
    "JsonlTelemetrySource",
    "ArgusTelemetrySource",
    "ClusterEngine",
    "WorktreeManager",
    "MutationEngine",
    "PatchApplicatorMutationEngine",
    "CommandCurriculumGenerator",
    "CommandMutationEngine",
    "ProposerMemory",
    "scan_diff_for_secrets",
    "run_outbound_gate",
    "verify_audit_chain",
    "CurriculumGenerator",
    "FileBasedCurriculumGenerator",
    "FitnessEvaluator",
    "SubprocessFitnessEvaluator",
    "ParetoGate",
    "DeploymentManager",
    "GitPromotionManager",
]
