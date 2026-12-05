# Autopoiesis 🧬

**Early research on software that repairs its own recurring failures**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

> *Autopoiesis* (noun): The property of a system that can continuously reproduce, maintain, and evolve itself.

> [!NOTE]
> **Status: alpha research release (0.2.0).** Built and verified today: JSON Lines and live Argus v3.14 telemetry readers with `lookback_days` filtering, error clustering with transient retry deconvolution and 95% Wilson CIs, isolated Git worktree sandboxes, pluggable CLI/agent curriculum synthesizers and mutation proposers with tamper/harness guards and persistent `ProposerMemory`, isolated JUnit XML test evaluation, unpatched HEAD baseline latency comparison, AST differential mutation testing (`DifferentialMutationTester`), M4 diff secret scanning / external outbound gate / Argus hash-chain verification, strict 4-objective Pareto gating, atomic fast-forward promotion with live prompt-invariant eviction (`active_invariants.json` / `active_invariants.txt`), the CLI (`init`, `status`, `cycle`, `redteam`), and the hardened adversarial review loop (`autopoiesis redteam`, see [below](#red-first-review-loop)). Still planned / unbuilt: OpenTelemetry ingestion, built-in metamorphic fuzzing, resident memory profiling (`memory_peak_mb` is currently a placeholder constant), and automated wheel rebuilds / daemon hot-swaps. `autopoiesis cycle` runs the engine from `autopoiesis.yaml`; **without `--dry-run` and with `deployment.auto_merge: true` it commits to and fast-forwards your release branch.**

Traditional AI coding agents act as external, interactive ticket solvers: a human files an issue, the agent produces a pull request, and a human reviews it. Meanwhile, earlier "self-improving" agent architectures merely inject prompt warnings to work around their own bugs—inflating system prompts, wasting context tokens, and leaving underlying defects untouched.

**Autopoiesis** brings the foundational machine learning paradigm of **AI models creating AI models** (AlphaZero self-play, STaR self-distillation, evolutionary architecture search) directly to **software systems**:

1. **The Codebase is the Genome**: The system continuously monitors production execution telemetry, isolates recurring failure clusters with 95% Wilson CIs, and proposes code mutations in sandboxed worktrees via pluggable Python callbacks or external CLI/agent proposers (`mutation.proposer_command`), backed by `ProposerMemory` deduplication.
2. **Synthetic Curriculum Generation**: Generates RED-first pytest challenge tests per failure cluster via caller-supplied synthesizers or external CLI/agent commands (`evaluation.synthesizer_command`), verified to fail on unpatched HEAD (`enforce_red_first`) and screened by an AST anti-triviality gate. Built-in metamorphic fuzzing is still planned.
3. **Multi-Objective Pareto Selection**: Evaluates candidates across all four objectives against an unpatched HEAD baseline: ($M_1$) JUnit-parsed golden test pass rate in an isolated, credential-stripped environment; ($M_2$) non-trivial defect elimination plus optional AST differential mutation kill score; ($M_3$) latency envelope comparison (memory profiling still placeholder); and ($M_4$) diff secret scanning, optional external outbound gate, and Argus hash-chain integrity verification.
4. **Self-Hosting Bootstrap**: Winning candidates are committed and the configured release branch is fast-forwarded to that commit (only when `deployment.auto_merge` is true and the run is not a dry run); if the fast-forward is not possible or a configured invariants store is corrupt, promotion fails closed before mutating git refs. Building and deploying wheels stays with your existing pipeline.
5. **The Prompt Distillation Dividend**: When `invariants_json_path` / `invariants_txt_path` are configured, promotion marks matching active invariants as `graduated_to_code` (syncing Telarch v3 `invariants` and `efficacy_tracker` maps), atomically regenerates `active_invariants.txt`, and reports reclaimed prompt tokens.

---

## Architecture Overview

```
                      +-----------------------------+
                      |   Production Execution      |
                      |   & Telemetry Stream        |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |  1. Failure & Bottleneck    |
                      |     Clustering (Telemetry)  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |  2. Hypothesis & Mutation   |
                      |     Synthesizer (Worktree)  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |  3. Synthetic Curriculum    |
                      |     & Fuzz Generator        |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |  4. Multi-Objective Pareto  |
                      |     Evaluation Gate         |
                      +--------------+--------------+
                                     |
                      [Passes Pareto Domination?]
                                     |
                         +-----------+-----------+
                         | Yes                   | No
                         v                       v
          +-----------------------------+  +---------------+
          |  5. Self-Hosting Promotion  |  | Discard / Log |
          |     - Merge & Build Wheel   |  | Hypothesis    |
          |     - Evict Prompt Rules    |  +---------------+
          |     - Argus Release Audit   |
          +-----------------------------+
```

---

## Core Principles (Avoiding RSI Failure Modes)

Drawing from recent empirical literature on self-improving agents (arXiv:2609.24972, arXiv:2610.14224):

* **No Unanchored Model Judges**: Evaluation does not rely on subjective LLM scoring (which suffers from ~14% verdict flips and preference leakage). All fitness criteria are grounded in deterministic test passes, latency profiling, and statistical error-rate bounds.
* **Pareto Domination Gate**: A candidate mutation $C$ replaces parent baseline $P$ if and only if $C$ is strictly non-inferior to $P$ across all metrics and strictly superior in at least one ($C \succ P$).
* **Prompt Distillation Dividend**: Instead of accumulating permanent prompt bloat, prompt rules serve only as transient containment while code mutations are synthesized and verified. Once verified, prompt rules are retired.
* **Cryptographic Tamper-Evidence**: Every promotion records an attestation card under `.autopoiesis/attestations/` and appends to a hash-chained Argus ledger when configured; `M4` verifies Argus chain continuity before promoting.

---

## Quickstart

### Installation

The name `autopoiesis` on PyPI belongs to an unrelated project, so install from GitHub (Python 3.11 or later):

```bash
pip install "git+https://github.com/Perseus-Computing-LLC/autopoiesis"
```

### Run one cycle from Python

This runs one dry-run cycle in a Git repository that has a pytest suite and a `telemetry.jsonl` file:

```python
from pathlib import Path
from autopoiesis import (AutopoiesisEngine, JsonlTelemetrySource, ClusterEngine, WorktreeManager,
                         PatchApplicatorMutationEngine, FileBasedCurriculumGenerator,
                         SubprocessFitnessEvaluator, ParetoGate, GitPromotionManager)

repo = Path(".").resolve()
engine = AutopoiesisEngine(
    telemetry_source=JsonlTelemetrySource(repo / "telemetry.jsonl"),
    cluster_engine=ClusterEngine(),
    worktree_manager=WorktreeManager(repo, repo / ".autopoiesis" / "sandboxes"),
    mutation_engine=PatchApplicatorMutationEngine("my-service"),  # 0.1.0: proposes no code change
    curriculum_generator=FileBasedCurriculumGenerator(),
    fitness_evaluator=SubprocessFitnessEvaluator(golden_test_cmd="python -m pytest -q"),
    pareto_gate=ParetoGate(),
    deployment_manager=GitPromotionManager(repo, release_branch="main"),
)
print(engine.run_cycle(dry_run=True))
```

With two telemetry lines such as

```json
{"sequence": 1, "tool": "search", "status": "error", "error_message": "timeout after 30 seconds for request 1041"}
{"sequence": 2, "tool": "search", "status": "error", "error_message": "timeout after 31 seconds for request 2210"}
```

it prints (the mutation ID is random):

```text
{'status': 'dry_run_evaluated', 'clusters_discovered': 1, 'selected_cluster': {'cluster_id': '2c182cdb7a95', 'tool': 'search', 'occurrences': 2, 'template': 'timeout after <N> seconds for request <N>', 'is_transient': False}, 'mutation_proposed': 'mut_565036ce', 'verdict': {'is_pareto_dominant': False, 'zero_regression': True, 'defect_eliminated': False, 'rejection_reasons': ['No-op mutation: candidate diff and target_files are empty.', 'Trivial curriculum: synthetic challenge test contains only constant assert True.'], 'reclaimed_tokens': 0}, 'promoted': False, 'reclaimed_tokens': 0}
```

The two errors form one cluster because numbers are replaced with `<N>` (long hex IDs and quoted strings are replaced too). The candidate is evaluated in a temporary worktree on the branch `autopoiesis-eval-<cluster id>`; both the worktree and the branch are removed when the cycle ends, whatever the outcome. The verdict above is a rejection, and that is the expected result of this example: the patch step proposed no change and the placeholder challenge is `assert True`, and the gate refuses both. A candidate is accepted only when the existing tests pass, the mutation is not empty and a non-trivial challenge test passes; to see that, pass a `mutator_fn` to `PatchApplicatorMutationEngine` and a `test_synthesizer` to `RedFirstCurriculumGenerator`. With `dry_run=True` nothing is merged. With `dry_run=False` an accepted candidate (including its generated challenge test) is committed and your release branch is fast-forwarded to it, unless the engine was built with `auto_merge=False`.

### Command line

`autopoiesis init` writes an example `autopoiesis.yaml` (with `deployment.auto_merge: false` by default). The other commands read that file (`--config PATH` to use another):

- `autopoiesis status [--json]` reads the telemetry and prints the failure clusters. It changes nothing.
- `autopoiesis cycle [--dry-run] [--json]` runs one engine cycle. Without `--dry-run`, an accepted candidate is committed and the release branch (`deployment.branch`) is fast-forwarded to it. Set `deployment.auto_merge: false` to evaluate without ever promoting (status `dominant_not_merged`); a fast-forward that cannot be done ends in status `promotion_failed` and exit code 1.
- `autopoiesis redteam --target NAME <open|gate-findings|open-fix|gate-fix|continue|close|status>` drives the review loop described next.

### Red-first review loop

`autopoiesis redteam` (module `autopoiesis.redteam`) is the mechanical part of an adversarial review loop run by two agents that are not trusted: a reviewer that writes failing tests and a fixer that makes them pass. The harness only admits or refuses what they produce; it is configured under `redteam:` in `autopoiesis.yaml` and needs a pytest-compatible test command.

- `open` creates a job: an integration branch `redteam/<job>` and a review worktree, both at the head of the base branch, or nothing at all if any step fails.
- `gate-findings` copies each `tests/review<N>_*.py` the reviewer wrote, alone, into a fresh checkout of the head and runs it there. A file is kept only if it fails by assertion, imports the code under review and is not made of constant assertions; kept files are committed as evidence. Rounds are gated once each, in order, up to `max_rounds`.
- `open-fix` gives the fixer a branch from the evidence commit.
- `gate-fix` judges the commit at the tip of that branch from a fresh checkout (not the fixer's working directory): the evidence of every round must be byte-identical and green, the whole suite green, no previously running test dropped or skipped, at least one file changed outside the test and notes directories, and no change to `conftest.py` or pytest configuration. Only then is that commit merged into the integration branch.
- `close` pushes the integration branch and opens a pull request for a human to merge. The GitHub token is passed to git through the environment only.

Limits: the tests are agent-written code run without a sandbox; an existing test whose body the fixer rewrote keeps its name and is only listed in the pull request, not refused; severity is the reviewer's own declaration. With a ledger configured each gate appends a receipt through `argus_ledger`, which must be installed or located with `redteam.argus_src` / `AUTOPOIESIS_ARGUS_SRC`.

---

## Roadmap

- [x] Architectural specification and Pareto selection math
- [x] Telemetry ingestion: JSON Lines and live Argus v3.14 ledgers with `lookback_days` filtering
- [x] Error clustering with normalized templates, retry deconvolution, and 95% Wilson CIs
- [x] Git worktree sandboxes with release-branch protection
- [x] Granular JUnit XML test evaluation, isolated env stripping, and AST differential mutation testing
- [x] Latency comparison against an unpatched HEAD baseline (`evaluate_baseline`)
- [x] Live prompt-invariant eviction (`active_invariants.json` / `active_invariants.txt`) and token accounting
- [x] Pluggable command/agent proposer & RED-first test synthesizer (`proposer_command` / `synthesizer_command`) with tamper guards and persistent `ProposerMemory`
- [x] OpSec diff secret scanning, external outbound gate support, and Argus audit-chain verification
- [x] CLI `init`, `cycle`, `status`, and hardened adversarial review loop (`autopoiesis redteam`)
- [ ] Resident memory profiling (`memory_peak_mb` is currently a placeholder constant)
- [ ] Automated metamorphic fuzzing and property-based challenge generation
- [ ] OpenTelemetry ingestion
- [ ] Integration with Rust `cargo test` and Go test harnesses
- [ ] Distributed tournament evaluation across multiple GPU/CPU workers

---

## License

MIT License © 2026 Perseus Computing LLC. Contributions welcome!
