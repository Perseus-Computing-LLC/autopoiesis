"""Configuration models and loader for Autopoiesis."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


@dataclasses.dataclass
class ProjectConfig:
    name: str = "software-suite"
    repo_path: str = "."


@dataclasses.dataclass
class TelemetryConfig:
    adapter: str = "jsonl"  # "jsonl" or "argus"
    path: str = "telemetry.jsonl"
    lookback_days: int = 7


@dataclasses.dataclass
class MutationConfig:
    sandbox_dir: str = ".autopoiesis/sandboxes"
    proposer_command: Optional[str] = None
    proposer_timeout_seconds: int = 300
    proposer_env_passthrough: List[str] = dataclasses.field(default_factory=list)
    proposer_memory_path: Optional[str] = None
    max_attempts_per_cluster: int = 0


@dataclasses.dataclass
class EvaluationConfig:
    test_command: str = "pytest -q"
    benchmark_command: Optional[str] = None
    max_latency_degradation_pct: float = 2.0
    enforce_red_first: bool = True
    prompt_token_dividend: int = 35
    enable_mutation_testing: bool = False
    min_mutation_kill_score: float = 0.0
    env_strip: Optional[List[str]] = None
    python_path: Optional[str] = None
    outbound_gate_cmd: Optional[str] = None
    audit_ledger_path: Optional[str] = None
    argus_src: Optional[str] = None
    audit_legacy_timestamps_before: Optional[int] = None
    synthesizer_command: Optional[str] = None
    synthesizer_timeout_seconds: int = 180
    synthesizer_env_passthrough: List[str] = dataclasses.field(default_factory=list)


def _opt_pos_int(value: Any, key: str) -> Optional[int]:
    """Validate an optional positive integer setting (>= 1, rejecting bools/strings/0/negatives)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{key} must be a positive integer (>= 1) or null, got {value!r}")
    return value


def _flag(value: Any, key: str) -> bool:
    """A boolean setting. `bool("false")` is True, so strings are read by meaning and anything else is refused."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "yes", "on", "1"):
        return True
    if isinstance(value, str) and value.strip().lower() in ("false", "no", "off", "0"):
        return False
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ValueError(f"{key} must be true or false, got {value!r}")


@dataclasses.dataclass
class DeploymentConfig:
    branch: str = "main"
    auto_merge: bool = True
    invariants_json_path: Optional[str] = None
    invariants_txt_path: Optional[str] = None


@dataclasses.dataclass
class AutopoiesisConfig:
    """Root configuration for an Autopoiesis self-evolution loop."""
    version: int = 1
    project: ProjectConfig = dataclasses.field(default_factory=ProjectConfig)
    telemetry: TelemetryConfig = dataclasses.field(default_factory=TelemetryConfig)
    mutation: MutationConfig = dataclasses.field(default_factory=MutationConfig)
    evaluation: EvaluationConfig = dataclasses.field(default_factory=EvaluationConfig)
    deployment: DeploymentConfig = dataclasses.field(default_factory=DeploymentConfig)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AutopoiesisConfig:
        proj_data = data.get("project", {})
        telem_data = data.get("telemetry", {})
        mut_data = data.get("mutation", {})
        eval_data = data.get("evaluation", {})
        deploy_data = data.get("deployment", {})

        return cls(
            version=int(data.get("version", 1)),
            project=ProjectConfig(
                name=proj_data.get("name", "software-suite"),
                repo_path=proj_data.get("repo_path", "."),
            ),
            telemetry=TelemetryConfig(
                adapter=telem_data.get("adapter", "jsonl"),
                path=telem_data.get("path", "telemetry.jsonl"),
                lookback_days=int(telem_data.get("lookback_days", 7)),
            ),
            mutation=MutationConfig(
                sandbox_dir=mut_data.get("sandbox_dir", ".autopoiesis/sandboxes"),
                proposer_command=mut_data.get("proposer_command"),
                proposer_timeout_seconds=int(mut_data.get("proposer_timeout_seconds", 300)),
                proposer_env_passthrough=list(mut_data.get("proposer_env_passthrough") or []),
                proposer_memory_path=mut_data.get("proposer_memory_path"),
                max_attempts_per_cluster=int(mut_data.get("max_attempts_per_cluster", 0)),
            ),
            evaluation=EvaluationConfig(
                test_command=eval_data.get("test_command", "pytest -q"),
                benchmark_command=eval_data.get("benchmark_command"),
                max_latency_degradation_pct=float(eval_data.get("max_latency_degradation_pct", 2.0)),
                prompt_token_dividend=int(eval_data.get("prompt_token_dividend", 35)),
                enforce_red_first=_flag(eval_data.get("enforce_red_first", True), "evaluation.enforce_red_first"),
                enable_mutation_testing=_flag(
                    eval_data.get("enable_mutation_testing", False),
                    "evaluation.enable_mutation_testing",
                ),
                min_mutation_kill_score=float(eval_data.get("min_mutation_kill_score", 0.0)),
                env_strip=list(eval_data["env_strip"]) if eval_data.get("env_strip") is not None else None,
                python_path=eval_data.get("python_path"),
                outbound_gate_cmd=eval_data.get("outbound_gate_cmd"),
                audit_ledger_path=eval_data.get("audit_ledger_path"),
                argus_src=eval_data.get("argus_src"),
                audit_legacy_timestamps_before=_opt_pos_int(
                    eval_data.get("audit_legacy_timestamps_before"),
                    "evaluation.audit_legacy_timestamps_before",
                ),
                synthesizer_command=eval_data.get("synthesizer_command"),
                synthesizer_timeout_seconds=int(eval_data.get("synthesizer_timeout_seconds", 180)),
                synthesizer_env_passthrough=list(eval_data.get("synthesizer_env_passthrough") or []),
            ),
            deployment=DeploymentConfig(
                branch=deploy_data.get("branch", "main"),
                auto_merge=_flag(deploy_data.get("auto_merge", True), "deployment.auto_merge"),
                invariants_json_path=deploy_data.get("invariants_json_path"),
                invariants_txt_path=deploy_data.get("invariants_txt_path"),
            ),
        )


def load_config(config_path: Union[str, Path] = "autopoiesis.yaml") -> AutopoiesisConfig:
    """Load configuration from a YAML or JSON file."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    content = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        if not HAS_YAML:
            raise ImportError("PyYAML is required to parse YAML config files.")
        data = yaml.safe_load(content) or {}
    elif path.suffix == ".json":
        data = json.loads(content) or {}
    else:
        # Try YAML first, then JSON
        if HAS_YAML:
            data = yaml.safe_load(content) or {}
        else:
            data = json.loads(content) or {}

    return AutopoiesisConfig.from_dict(data)
