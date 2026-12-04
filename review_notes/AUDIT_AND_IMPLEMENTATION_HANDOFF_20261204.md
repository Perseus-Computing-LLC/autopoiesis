# Autopoiesis: Research Project Audit & Implementation Handoff

**Date**: 2026-12-04  
**Target Repository**: `https://github.com/Perseus-Computing-LLC/autopoiesis`  
**Local Worktree Path**: `/opt/data/work/autopoiesis`  
**Audited Baseline Commit**: `f0494cab624a9a084172e020ca49417bae5ea2bd` (tags: none, branch: `main`)  
**Parent PR Baseline**: `d0ea15cb9a07657143926276321d924c00ea03cc` (PR #1: `fix/review-20261110`)  
**Test Suite Baseline**: 97 passed in 4.98s (`pytest /opt/data/work/autopoiesis/tests`)  

---

## 1. Executive Summary & Purpose

This document provides a comprehensive review of the `autopoiesis` research codebase (v0.1.0) and serves as the operational handoff for an incoming session to **review, concur, and implement** the four core architectural enhancements identified in the December 2026 audit.

### 1.1 The Thesis
`autopoiesis` addresses the core failure mode of autonomous agent architectures: **Prompt-Level Recursive Self-Improvement (RSI) Bloat**. Instead of endlessly injecting prompt rules that congest Harpe context knapsacks and degrade reasoning, `autopoiesis` adopts the stance: **"The Codebase is the Genome."** Failures are observed via telemetry, isolated in ephemeral Git worktrees, subjected to red-first synthetic curricula, evaluated against strict Pareto dominance criteria, and promoted atomically to the release branch with cryptographic audit attestations.

### 1.2 Current State vs. Specifications (v0.1.0 Baseline)
The codebase has two distinct operational loops:
1. **Engine A: `AutopoiesisEngine` (Autonomous APR Loop)**:
   - *Status*: Complete framework skeleton (Telemetry Ingestion → Worktree Sandboxing → Evaluator → Pareto Gate → Fast-Forward Promotion).
   - *Active Gaps*: Synthetic curriculum uses placeholder assertions (`assert True` or synthetic `remediated` flags); latency comparison envelope in `ParetoGate` is bypassed because no baseline is captured on HEAD before mutation; mutation testing is written in `mutation_test.py` but decoupled from `SubprocessFitnessEvaluator`.
2. **Engine B: `autopoiesis redteam` (`redteam.py`, 1,137 LOC)**:
   - *Status*: Production-grade, battle-tested adversarial review loop gating two untrusted agents (Reviewer vs. Fixer).
   - *Hardened Against*: 17 evasion vectors (F1–F17, documented in `review_notes/AUTOPOIESIS.md`), including test deletion/skipping, conftest hijacking, environment credential leaks, dirty worktrees, and non-linear round manipulation.

---

## 2. The Four Actionable Recommendations

An incoming engineering session should review and implement the following four concrete work items. Each item is specified below with exact modules, behavioral changes, error handling, and test requirements.

---

### Work Item 1: Cross-Pollination (Granular JUnit XML Test Evaluation & Isolation Hygiene)

#### Motivation & Context
In `src/autopoiesis/evaluator.py`, `SubprocessFitnessEvaluator` runs test commands (e.g. `pytest`) as black-box shell subprocesses and checks only `res.returncode == 0`. Consequently:
- If a suite of 300 tests has 1 regression, `golden_tests_failed` is recorded as `1` and `golden_tests_passed` as `0`, dropping `test_pass_rate` to `0.0`.
- Inability to report which specific tests failed.
- The evaluation environment inherits ambient variables from the host without stripping credentials or preventing bytecode cache pollution (`.pyc`).
In contrast, `src/autopoiesis/redteam.py` already implements clean environment stripping (`_test_env`), bytecode suppression (`PYTHONDONTWRITEBYTECODE="1"`), and robust JUnit XML parsing (`_junit_outcomes`).

#### Implementation Blueprint
1. **Files to Modify**:
   - `src/autopoiesis/evaluator.py`
   - `src/autopoiesis/models.py`
2. **Subprocess Environment Isolation**:
   - In `SubprocessFitnessEvaluator.__init__`, accept optional `env_strip: Optional[List[str]] = None` and `python_path: Optional[str] = None`.
   - Strip sensitive keys from `os.environ` (default list: `["KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_SRC", "CI"]`).
   - Force `sub_env["PYTHONDONTWRITEBYTECODE"] = "1"` to prevent worktrees from polluting `__pycache__`.
3. **JUnit XML Parsing**:
   - When the test command is a pytest invocation, pass `--junitxml=<scratch_xml_path>` or inspect generated JUnit XML.
   - Parse XML using standard library `xml.etree.ElementTree` (mirroring `redteam._junit_outcomes`):
     - Count exact tests: `passed`, `failed`, `error`, `skipped`.
     - Calculate fractional pass rate: `pass_rate = passed / (passed + failed + error)` (if total > 0, else 1.0).
     - Record failing test case names/IDs into `candidate_report.details["failed_test_ids"]`.
   - Fall back gracefully to `res.returncode == 0` (1 passed / 0 failed) if JUnit XML is absent or unparseable.

---

### Work Item 2: Wire Differential Mutation Testing & Strengthen Anti-Trivial Gate

#### Motivation & Context
`src/autopoiesis/mutation_test.py` contains a complete AST-based `DifferentialMutationTester` designed to mutate only the lines touched by the patch. This enforces **causal minimality**: if an agent writes 50 lines of code to fix a bug, but mutating or negating 40 of those lines causes no tests to fail, those 40 lines are unverified bloat or hallucination.
Currently, `DifferentialMutationTester` is tested in isolation (`tests/test_promotion_and_scores.py`) but is not called inside `SubprocessFitnessEvaluator`, and `ParetoGate`'s mutation kill score check remains dormant.
Additionally, `_is_trivial_test_file` in `evaluator.py` catches `assert True` and `pass`, but misses constant expressions like `assert 1`, `assert not False`, or `assert 1 == 1`.

#### Implementation Blueprint
1. **Files to Modify**:
   - `src/autopoiesis/evaluator.py`
   - `src/autopoiesis/gate.py`
   - `src/autopoiesis/mutation_test.py`
2. **Wire `DifferentialMutationTester` into Evaluator**:
   - In `SubprocessFitnessEvaluator.__init__`, accept `enable_mutation_testing: bool = False` and `min_mutation_kill_score: float = 0.0`.
   - In `SubprocessFitnessEvaluator.evaluate()`:
     - If `enable_mutation_testing` or `min_mutation_kill_score > 0`, and the mutation proposal has non-empty `diff` and `target_files`:
       - Instantiate `DifferentialMutationTester(worktree, test_command=golden_cmd, timeout_seconds=self.timeout_seconds)`.
       - Run `kill_result = tester.evaluate(mutation.target_files)`.
       - Set `candidate_report.mutation_kill_score = kill_result.mutation_kill_score if kill_result.measured else None`.
       - Record mutant counts (`total_mutants`, `killed_mutants`, `survived_mutants`, `measured`, `reason`) in `candidate_report.details["mutation_testing"]`.
3. **Pareto Gate Enforcement (`gate.py`)**:
   - In `ParetoGate.evaluate_candidate`:
     - If `self.min_mutation_kill_score > 0`:
       - If `candidate_report.mutation_kill_score is None`: Reject candidate if mutation testing was required but unmeasured (unless explicitly exempted, e.g. zero mutants generated on comments/docstrings).
       - If `candidate_report.mutation_kill_score < self.min_mutation_kill_score`: Reject candidate with clear causal minimality failure message.
4. **Close Trivial Assertion Bypass (`evaluator.py:_is_trivial_test_file`)**:
   - In `_is_trivial_test_file`:
     - In addition to checking `isinstance(node.test, ast.Constant) and bool(node.test.value) is True`, check for statically evaluable truthy constants (e.g. `ast.UnaryOp` of `ast.Constant`, or `ast.Compare` between identical literals).
     - Any test file where every assertion is statically trivially true must be flagged as trivial.

---

### Work Item 3: Close the Latency Baseline Loop in Engine & Gate

#### Motivation & Context
`ParetoGate` defines criterion $M_3$:
$$\Delta L = \frac{L_{\text{candidate}} - L_{\text{baseline}}}{L_{\text{baseline}}} \le \text{max\_allowed\_latency\_degradation\_pct} \quad (2\%)$$
However, `AutopoiesisEngine.run_cycle()` never measures a baseline. It simply passes `baseline_report=None` to `pareto_gate.evaluate_candidate()`, completely bypassing performance regression gating.

#### Implementation Blueprint
1. **Files to Modify**:
   - `src/autopoiesis/evaluator.py`
   - `src/autopoiesis/engine.py`
2. **Add `evaluate_baseline` to `FitnessEvaluator`**:
   - In `FitnessEvaluator` interface and `SubprocessFitnessEvaluator`:
     - Method: `evaluate_baseline(self, worktree_path: Path) -> FitnessReport`
     - Runs the golden test command in the clean, unpatched worktree *before* mutations are written.
     - Measures p95 latency (`p95_latency_ms`) and records golden test pass counts.
     - Verifies whether the baseline itself is healthy (golden tests passing).
3. **Wire Baseline into `AutopoiesisEngine.run_cycle`**:
   - Inside the `worktree_mgr.create_sandbox` context block, immediately after worktree creation:
     ```python
     # 1b. Measure unpatched baseline
     baseline_report = self.fitness_evaluator.evaluate_baseline(sandbox_path)
     report["baseline"] = {
         "latency_ms": baseline_report.p95_latency_ms,
         "tests_passed": baseline_report.golden_tests_passed,
         "tests_failed": baseline_report.golden_tests_failed,
     }
     ```
   - When evaluating the candidate:
     ```python
     verdict = self.pareto_gate.evaluate_candidate(fitness, baseline_report=baseline_report)
     ```
   - If candidate latency exceeds `baseline_report.p95_latency_ms * (1 + max_allowed_latency_degradation_pct / 100)`, `ParetoGate` will reject the candidate with a clear latency degradation report.

---

### Work Item 4: Integrate Harpe / Kibisis Context Eviction (Prompt Distillation Dividend)

#### Motivation & Context
`SPECIFICATION.md` Stage 5 specifies:
> "The Distillation Dividend: The corresponding temporary invariant in Harpe/Kibisis is marked as `graduated_to_code` and permanently removed from prompt assembly. Context tokens are immediately reclaimed for reasoning and user domain context."

In v0.1.0, `GitPromotionManager.promote_mutation()` records a synthetic string `f"invariant.{mutation.cluster_id}"` and `engine.py` attributes a hardcoded `35` tokens reclaimed.
In the live Telarch / Hermes runtime, active prompt invariants reside in `/opt/data/runtime/kibisis/active_invariants.json` and are assembled into prompts via `active_invariants.txt`.
Graduating an invariant requires:
1. Updating its status to `"graduated_to_code"` (or `"graduated"`).
2. Removing it from `active_invariants.txt`.
3. Calculating real reclaimed prompt tokens based on the character/token footprint of the evicted prompt rule.

#### Implementation Blueprint
1. **Files to Modify**:
   - `src/autopoiesis/deployment.py`
   - `src/autopoiesis/config.py`
   - `src/autopoiesis/engine.py`
2. **Configurable Invariant Store Paths**:
   - In `autopoiesis.yaml` (and `Config` model):
     ```yaml
     deployment:
       invariants_json_path: "/opt/data/runtime/kibisis/active_invariants.json"
       invariants_txt_path: "/opt/data/runtime/kibisis/active_invariants.txt"
     ```
   - Pass paths to `GitPromotionManager(..., invariants_json_path=..., invariants_txt_path=...)`.
3. **Eviction / Distillation Logic**:
   - In `GitPromotionManager.promote_mutation`:
     - If `invariants_json_path` exists:
       - Load JSON. Locate matching invariant entry by `id` (e.g. matching `cluster.cluster_id` or `cluster.tool` or matching error signature).
       - Mark record:
         ```python
         record["status"] = "graduated_to_code"
         record["distilled"] = {
             "release_id": release_id,
             "commit_sha": commit_sha,
             "at": now_iso
         }
         ```
       - Write back `active_invariants.json` atomically via tmp file.
       - If `invariants_txt_path` is configured, regenerate the text file excluding any invariants where `status in ("graduated", "graduated_to_code")`.
       - Compute exact token count reclaimed: estimate as `ceil(len(evicted_content) / 4)`.
       - Populate `receipt.distilled_prompt_invariants` with the actual invariant ID(s).
   - In `AutopoiesisEngine`:
     - Update `report["reclaimed_prompt_tokens"]` using the actual reclaimed count from the promotion receipt.

---

## 3. Step-by-Step Execution Plan for Next Session

An incoming agent or engineer should execute in the following sequence:

```
Step 1: Environment & Branch Initialization
  ├── Verify pytest: `pytest tests/` (must see 97 passed)
  └── Create branch: `git checkout -b feat/engine-hardening-and-distillation`

Step 2: Implement Item 1 (Evaluator Isolation & JUnit XML)
  ├── Update `src/autopoiesis/evaluator.py`
  └── Add regression test in `tests/test_evaluator_junit.py`

Step 3: Implement Item 2 (Differential Mutation Testing in Evaluator & Gate)
  ├── Update `src/autopoiesis/evaluator.py` and `src/autopoiesis/gate.py`
  └── Add test in `tests/test_differential_mutation_gate.py`

Step 4: Implement Item 3 (Latency Baseline in Engine)
  ├── Update `src/autopoiesis/engine.py`
  └── Add test in `tests/test_engine_baseline_latency.py`

Step 5: Implement Item 4 (Harpe / Active Invariants Eviction)
  ├── Update `src/autopoiesis/deployment.py` and `src/autopoiesis/config.py`
  └── Add test in `tests/test_distillation_eviction.py`

Step 6: Comprehensive Verification & Outbound Gate
  ├── Run full suite: `pytest tests/` (all 97 original + new tests must pass)
  ├── Run outbound privacy gate:
  │   `/opt/data/work/telarch-suite/.venv/bin/python /opt/data/scripts/outbound_gate.py <modified_files>`
  └── Commit cleanly with descriptive conventional commit messages.
```

---

## 4. Verification Criteria & Success Gates

Before any PR or merge is opened from the implementation branch:
1. **Existing Regression Invariance**: All 17 `rv1110_*` test suites and core test files in `tests/` must remain 100% green without modification.
2. **Worktree Cleanliness**: Evaluators must never leave `.pyc`, `__pycache__`, or orphaned git worktree directories under `/tmp` or `.git/worktrees/`.
3. **No-Bypass Guarantee**:
   - `ParetoGate` must reject any candidate when latency degradation exceeds 2% relative to the unpatched baseline.
   - `ParetoGate` must reject any candidate with a mutation kill score below the configured threshold (when enabled).
4. **Idempotent Invariant Eviction**: Distilling an invariant must be idempotent: re-promoting or running cycles on an already graduated invariant must not corrupt `active_invariants.json`.

---

*Handoff document prepared and verified against repository state at commit `f0494ca`.*
