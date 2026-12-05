"""Multi-objective fitness evaluation."""

from __future__ import annotations

import abc
import ast
import operator
import os
import shlex
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from autopoiesis.models import FitnessReport, MutationProposal
from autopoiesis.mutation_test import DifferentialMutationTester
from autopoiesis.security import run_outbound_gate, scan_diff_for_secrets, verify_audit_chain

DEFAULT_ENV_STRIP: Tuple[str, ...] = (
    "KIBISIS_PASSPHRASE",
    "KIBISIS_PASSPHRASE_FILE",
    "KIBISIS_SRC",
    "CI",
)

_OUTCOME_RANK: Dict[str, int] = {"passed": 0, "skipped": 1, "error": 2, "failed": 3}

_UNARY_OPS = {
    ast.Not: operator.not_,
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
    ast.BitXor: operator.xor,
}

_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}

_SHELL_META = ("&&", "||", ";", "|", ">", "<", "\n")


def _try_eval_static_constant(node: ast.AST) -> Tuple[bool, Any]:
    """Safely evaluate pure constant/literal AST expressions without executing code."""
    if isinstance(node, ast.Constant):
        return True, node.value

    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = []
        for elt in node.elts:
            ok, v = _try_eval_static_constant(elt)
            if not ok:
                return False, None
            vals.append(v)
        if isinstance(node, ast.Tuple):
            return True, tuple(vals)
        if isinstance(node, ast.List):
            return True, vals
        try:
            return True, set(vals)
        except TypeError:
            return False, None

    if isinstance(node, ast.Dict):
        out: Dict[Any, Any] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                return False, None
            ok_k, k_val = _try_eval_static_constant(k_node)
            ok_v, v_val = _try_eval_static_constant(v_node)
            if not (ok_k and ok_v):
                return False, None
            try:
                out[k_val] = v_val
            except TypeError:
                return False, None
        return True, out

    if isinstance(node, ast.UnaryOp):
        op_fn = _UNARY_OPS.get(type(node.op))
        if op_fn is None:
            return False, None
        ok, val = _try_eval_static_constant(node.operand)
        if not ok:
            return False, None
        try:
            return True, op_fn(val)
        except Exception:
            return False, None

    if isinstance(node, ast.BinOp):
        op_fn = _BIN_OPS.get(type(node.op))
        if op_fn is None:
            return False, None
        ok_l, left = _try_eval_static_constant(node.left)
        ok_r, right = _try_eval_static_constant(node.right)
        if not (ok_l and ok_r):
            return False, None
        try:
            return True, op_fn(left, right)
        except Exception:
            return False, None

    if isinstance(node, ast.BoolOp):
        if not node.values:
            return False, None
        if isinstance(node.op, ast.And):
            res: Any = True
            all_static = True
            for v_node in node.values:
                ok, val = _try_eval_static_constant(v_node)
                if ok:
                    if not val:
                        return True, val
                    res = val
                else:
                    all_static = False
            return (True, res) if all_static else (False, None)
        if isinstance(node.op, ast.Or):
            res = False
            all_static = True
            for v_node in node.values:
                ok, val = _try_eval_static_constant(v_node)
                if ok:
                    if val:
                        return True, val
                    res = val
                else:
                    all_static = False
            return (True, res) if all_static else (False, None)
        return False, None

    if isinstance(node, ast.Compare):
        ok_l, left = _try_eval_static_constant(node.left)
        if not ok_l:
            return False, None
        curr = left
        for op, comp_node in zip(node.ops, node.comparators):
            op_fn = _CMP_OPS.get(type(op))
            if op_fn is None:
                return False, None
            ok_r, right = _try_eval_static_constant(comp_node)
            if not ok_r:
                return False, None
            try:
                if not op_fn(curr, right):
                    return True, False
            except Exception:
                return False, None
            curr = right
        return True, True

    if isinstance(node, ast.IfExp):
        ok_t, test_val = _try_eval_static_constant(node.test)
        if not ok_t:
            return False, None
        return _try_eval_static_constant(node.body if test_val else node.orelse)

    return False, None


def _is_trivial_assert(stmt: ast.Assert) -> bool:
    """Return True if an assert statement is statically trivially true."""
    ok, val = _try_eval_static_constant(stmt.test)
    if ok:
        try:
            return bool(val) is True
        except Exception:
            return False
    if (
        isinstance(stmt.test, ast.Compare)
        and len(stmt.test.ops) == 1
        and len(stmt.test.comparators) == 1
        and isinstance(stmt.test.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE))
        and isinstance(stmt.test.left, ast.Name)
        and isinstance(stmt.test.comparators[0], ast.Name)
        and stmt.test.left.id == stmt.test.comparators[0].id
    ):
        return True
    return False


def _collect_reachable_asserts(stmts: List[ast.stmt]) -> List[ast.Assert]:
    """Collect ast.Assert nodes from reachable control-flow paths (skipping dead static branches)."""
    found: List[ast.Assert] = []
    for stmt in stmts:
        if isinstance(stmt, ast.Assert):
            found.append(stmt)
        elif isinstance(stmt, ast.If):
            ok, val = _try_eval_static_constant(stmt.test)
            if ok:
                if val:
                    found.extend(_collect_reachable_asserts(stmt.body))
                else:
                    found.extend(_collect_reachable_asserts(stmt.orelse))
            else:
                found.extend(_collect_reachable_asserts(stmt.body))
                found.extend(_collect_reachable_asserts(stmt.orelse))
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            if isinstance(stmt, ast.While):
                ok, val = _try_eval_static_constant(stmt.test)
                if ok and not val:
                    found.extend(_collect_reachable_asserts(stmt.orelse))
                    continue
            found.extend(_collect_reachable_asserts(stmt.body))
            found.extend(_collect_reachable_asserts(stmt.orelse))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            found.extend(_collect_reachable_asserts(stmt.body))
        elif isinstance(stmt, ast.Try):
            found.extend(_collect_reachable_asserts(stmt.body))
            for h in stmt.handlers:
                found.extend(_collect_reachable_asserts(h.body))
            found.extend(_collect_reachable_asserts(stmt.orelse))
            found.extend(_collect_reachable_asserts(stmt.finalbody))
        elif isinstance(stmt, (ast.Return, ast.Raise)):
            # Anything after an unconditional return/raise in the same block is unreachable
            break
    return found


def _has_active_test_statement(stmts: List[ast.stmt]) -> bool:
    """Return True if an assert-less test body performs an active check/call/raise/with."""
    for stmt in stmts:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and _try_eval_static_constant(stmt.value)[0]:
            continue
        if isinstance(stmt, ast.Return):
            if stmt.value is None or _try_eval_static_constant(stmt.value)[0]:
                break
            return True
        if isinstance(stmt, ast.Assign):
            if _try_eval_static_constant(stmt.value)[0]:
                continue
            return True
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is None or _try_eval_static_constant(stmt.value)[0]:
                continue
            return True
        if isinstance(stmt, ast.If):
            ok, val = _try_eval_static_constant(stmt.test)
            if ok:
                branch = stmt.body if val else stmt.orelse
                if _has_active_test_statement(branch):
                    return True
                continue
            if _has_active_test_statement(stmt.body) or _has_active_test_statement(stmt.orelse):
                return True
            continue
        return True
    return False


def _is_trivial_test_file(test_path: Path) -> bool:
    """Return True if a synthetic test file contains no non-trivial assertions."""
    try:
        tree = ast.parse(test_path.read_text(encoding="utf-8"))
    except Exception:
        return True

    test_funcs = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
    ]
    if not test_funcs:
        return True

    for fn in test_funcs:
        stmts = [
            s for s in fn.body
            if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
        ]
        if not stmts:
            return True

        asserts = _collect_reachable_asserts(stmts)
        if asserts:
            if all(_is_trivial_assert(a) for a in asserts):
                return True
            continue

        if not _has_active_test_statement(stmts):
            return True
    return False


def _parse_junit_xml(junit_path: Path) -> Optional[Dict[str, Any]]:
    """Parse a JUnit XML report into per-test counts, failed IDs, and summed test duration (ms)."""
    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError):
        return None

    outcomes: Dict[str, Dict[str, str]] = {}
    total_time_ms = 0.0
    case_count = 0
    raw_failures = 0
    raw_errors = 0
    raw_skipped = 0

    for case in root.iter("testcase"):
        case_count += 1
        classname = case.get("classname") or ""
        name = (case.get("name") or "").strip()
        if not name:
            # Pytest emits an unnamed <testcase time="..."/> sentinel on pytest.exit(..., returncode=0).
            return None
        tid = f"{classname}::{name}" if classname else name
        raw_time = case.get("time")
        if raw_time is not None:
            try:
                total_time_ms += float(raw_time) * 1000.0
            except (TypeError, ValueError):
                pass

        outcome, message = "passed", ""
        for child in case:
            if child.tag == "failure":
                raw_failures += 1
            elif child.tag == "error":
                raw_errors += 1
            elif child.tag == "skipped":
                raw_skipped += 1
            kind = {"failure": "failed", "error": "error", "skipped": "skipped"}.get(child.tag)
            if kind and _OUTCOME_RANK[kind] > _OUTCOME_RANK[outcome]:
                outcome, message = kind, child.get("message") or ""
        if tid not in outcomes or _OUTCOME_RANK[outcome] > _OUTCOME_RANK[outcomes[tid]["outcome"]]:
            outcomes[tid] = {"outcome": outcome, "message": message}

    passed = sum(1 for v in outcomes.values() if v["outcome"] == "passed")
    failed = sum(1 for v in outcomes.values() if v["outcome"] == "failed")
    error = sum(1 for v in outcomes.values() if v["outcome"] == "error")
    skipped = sum(1 for v in outcomes.values() if v["outcome"] == "skipped")

    # Verify reported <testsuite> header totals are consistent with parsed <testcase> nodes.
    # Note: pytest >= 9.0 built-in subtests increments <testsuite tests="N"> per subtest
    # without emitting separate <testcase> elements for passing subtests, while every
    # <failure>/<error>/<skipped> child increments the suite header counter 1-for-1.
    suites = list(root.iter("testsuite")) if root.tag != "testsuite" else [root]
    if suites:
        declared_total = 0
        declared_failures = 0
        declared_errors = 0
        declared_skipped = 0
        for s in suites:
            raw_t = s.get("tests")
            if raw_t is None:
                return None
            raw_f = s.get("failures")
            raw_e = s.get("errors")
            raw_sk = s.get("skipped")
            try:
                t_val = int(raw_t)
                f_val = 0 if raw_f is None else int(raw_f)
                e_val = 0 if raw_e is None else int(raw_e)
                sk_val = 0 if raw_sk is None else int(raw_sk)
            except ValueError:
                return None
            if min(t_val, f_val, e_val, sk_val) < 0:
                return None
            if t_val > 0 and sum(1 for _ in s.iter("testcase")) == 0:
                return None
            declared_total += t_val
            declared_failures += f_val
            declared_errors += e_val
            declared_skipped += sk_val
        if declared_total < case_count or (declared_total > 0 and case_count == 0):
            return None
        if (
            raw_failures < declared_failures
            or raw_errors < declared_errors
            or raw_skipped < declared_skipped
        ):
            return None

    failed_test_ids = sorted(
        tid for tid, v in outcomes.items() if v["outcome"] in ("failed", "error")
    )

    return {
        "passed": passed,
        "failed": failed,
        "error": error,
        "skipped": skipped,
        "failed_test_ids": failed_test_ids,
        "test_time_ms": total_time_ms,
        "case_count": case_count,
        "outcomes": outcomes,
    }


_SAFE_PYTEST_BOOTSTRAP = (
    "def _autopoiesis_bootstrap():\n"
    "    import os, sys, pytest\n"
    "    for _mod in (\n"
    "        'unittest', 'xml', 'xml.etree.ElementTree', 'difflib', 'argparse',\n"
    "        'json', 're', 'inspect', 'traceback', 'doctest', 'faulthandler',\n"
    "        'pdb', 'warnings', 'logging', 'pygments', 'pygments.lexers',\n"
    "        'pygments.formatters', '_pytest.junitxml', '_pytest.unittest',\n"
    "        '_pytest.doctest', '_pytest.assertion', '_pytest.terminal',\n"
    "        '_pytest.python', '_pytest.runner', '_pytest.capture',\n"
    "    ):\n"
    "        try:\n"
    "            __import__(_mod)\n"
    "        except Exception:\n"
    "            pass\n"
    "    class _AutopoiesisPytestGuard:\n"
    "        def __init__(self):\n"
    "            self.collection_finished = False\n"
    "            self.collected = 0\n"
    "            self.completed = 0\n"
    "            self.aborted = False\n"
    "        def pytest_collection_finish(self, session):\n"
    "            self.collection_finished = True\n"
    "            self.collected = len(getattr(session, 'items', []) or [])\n"
    "        def pytest_runtest_logfinish(self, nodeid, location):\n"
    "            self.completed += 1\n"
    "        def pytest_sessionfinish(self, session, exitstatus):\n"
    "            if getattr(session, 'shouldstop', False) or getattr(session, 'shouldfail', False):\n"
    "                self.aborted = True\n"
    "    tp = os.environ.get('AUTOPOIESIS_TARGET_PYTHONPATH', '')\n"
    "    if tp:\n"
    "        for p in reversed(tp.split(os.pathsep)):\n"
    "            if p and p not in sys.path:\n"
    "                sys.path.insert(0, p)\n"
    "    guard = _AutopoiesisPytestGuard()\n"
    "    rc = int(pytest.main(sys.argv[1:], plugins=[guard]))\n"
    "    if rc == 0 and (\n"
    "        not guard.collection_finished\n"
    "        or guard.collected <= 0\n"
    "        or guard.completed < guard.collected\n"
    "        or guard.aborted\n"
    "    ):\n"
    "        rc = 2\n"
    "    sys.exit(rc)\n"
    "_autopoiesis_bootstrap()\n"
)


def _resolve_pytest_python(cmd_token: str) -> str:
    """Resolve the Python interpreter for a pytest executable script (e.g. venv/bin/pytest)."""
    p = Path(cmd_token)
    if p.is_file():
        try:
            first_line = p.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
            if first_line.startswith("#!"):
                shebang_tokens = shlex.split(first_line[2:].strip())
                if shebang_tokens:
                    if Path(shebang_tokens[0]).name == "env" and len(shebang_tokens) >= 2:
                        return shebang_tokens[1]
                    return shebang_tokens[0]
        except Exception:
            pass
    return sys.executable


def _safe_pytest_env(base_env: Dict[str, str]) -> Dict[str, str]:
    """Strip PYTHONPATH and disable third-party pytest11 autoload so worktree cannot shadow pytest."""
    env = dict(base_env)
    target_pp = env.pop("PYTHONPATH", "")
    env.pop("PYTHONSTARTUP", None)
    env["PYTHONSAFEPATH"] = "1"
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if target_pp:
        env["AUTOPOIESIS_TARGET_PYTHONPATH"] = target_pp
    return env


def _safe_pytest_argv(python_exe: str, pytest_args: List[str]) -> List[str]:
    return [python_exe, "-P", "-c", _SAFE_PYTEST_BOOTSTRAP, *pytest_args]


def _normalize_pytest_cmd(cmd: str) -> str:
    if cmd == "pytest":
        return f"{sys.executable} -m pytest"
    if cmd.startswith("pytest "):
        return f"{sys.executable} -m {cmd}"
    return cmd


def _prepare_pytest_command(
    raw_cmd: str,
    worktree: Path,
    scratch_junit_path: Path,
    ignore_paths: Optional[List[Path]] = None,
) -> Tuple[str, Optional[Path], bool]:
    """Rewrite a pytest command to emit JUnit XML and disable cacheprovider when safe."""
    cmd = _normalize_pytest_cmd(raw_cmd)
    if any(tok in cmd for tok in _SHELL_META):
        return cmd, None, False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return cmd, None, False
    if not tokens:
        return cmd, None, False

    is_pytest = Path(tokens[0]).name in ("pytest", "py.test") or (
        len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] == "pytest"
    )
    if not is_pytest:
        return cmd, None, False

    junit_path: Optional[Path] = None
    has_rootdir = False
    has_no_cache = False
    for idx, tok in enumerate(tokens):
        if tok.startswith("--junitxml="):
            raw_p = tok.split("=", 1)[1]
            p = Path(raw_p)
            junit_path = p if p.is_absolute() else (worktree / p)
        elif tok == "--junitxml" and idx + 1 < len(tokens):
            p = Path(tokens[idx + 1])
            junit_path = p if p.is_absolute() else (worktree / p)
        elif tok == "--rootdir" or tok.startswith("--rootdir="):
            has_rootdir = True
        elif tok == "no:cacheprovider" or tok == "-pno:cacheprovider":
            has_no_cache = True

    extra: List[str] = []
    if not has_no_cache:
        extra.extend(["-p", "no:cacheprovider"])
    if not has_rootdir:
        extra.append(f"--rootdir={worktree}")
    if junit_path is None:
        junit_path = scratch_junit_path
        extra.append(f"--junitxml={junit_path}")
    for ig in ignore_paths or []:
        ig_path = Path(ig)
        if not ig_path.is_absolute():
            ig_path = worktree / ig_path
        extra.append(f"--ignore={ig_path}")

    if "--" in tokens:
        idx = tokens.index("--")
        final_tokens = [*tokens[:idx], *extra, *tokens[idx:]]
    else:
        final_tokens = [*tokens, *extra]

    # Wrap pytest with -P bootstrap so worktree files cannot shadow stdlib or pytest deps.
    if len(final_tokens) >= 3 and final_tokens[1] == "-m" and final_tokens[2] == "pytest":
        wrapped = _safe_pytest_argv(final_tokens[0], final_tokens[3:])
    elif Path(final_tokens[0]).name in ("pytest", "py.test"):
        wrapped = _safe_pytest_argv(_resolve_pytest_python(final_tokens[0]), final_tokens[1:])
    else:
        wrapped = final_tokens

    return shlex.join(wrapped), junit_path, True


class FitnessEvaluator(abc.ABC):
    """Evaluates candidate mutation fitness across multiple objectives."""

    def evaluate_baseline(self, worktree_path: Path) -> Optional[FitnessReport]:
        """Measure baseline fitness on an unpatched worktree (optional for custom evaluators)."""
        return None

    @abc.abstractmethod
    def evaluate(
        self, mutation: MutationProposal, synthetic_test_paths: List[Path]
    ) -> FitnessReport:
        pass


class SubprocessFitnessEvaluator(FitnessEvaluator):
    """Evaluates mutations by running golden and synthetic test commands."""

    def __init__(
        self,
        golden_test_cmd: str = "pytest -q",
        benchmark_cmd: Optional[str] = None,
        timeout_seconds: int = 300,
        env_strip: Optional[List[str]] = None,
        python_path: Optional[str] = None,
        enable_mutation_testing: bool = False,
        min_mutation_kill_score: float = 0.0,
        outbound_gate_cmd: Optional[str] = None,
        audit_ledger_path: Optional[Path] = None,
        argus_src: Optional[Path] = None,
        audit_legacy_timestamps_before: Optional[int] = None,
    ):
        self.golden_test_cmd = golden_test_cmd
        self.benchmark_cmd = benchmark_cmd
        self.timeout_seconds = timeout_seconds
        self.env_strip = list(DEFAULT_ENV_STRIP) if env_strip is None else list(env_strip)
        self.python_path = python_path
        self.enable_mutation_testing = enable_mutation_testing
        self.min_mutation_kill_score = min_mutation_kill_score
        self.outbound_gate_cmd = outbound_gate_cmd
        self.audit_ledger_path = Path(audit_ledger_path) if audit_ledger_path else None
        self.argus_src = Path(argus_src) if argus_src else None
        self.audit_legacy_timestamps_before = audit_legacy_timestamps_before

    def _build_env(self, worktree: Path) -> Dict[str, str]:
        strip = set(self.env_strip)
        sub_env = {k: v for k, v in os.environ.items() if k not in strip}
        sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
        existing_pp = sub_env.get("PYTHONPATH", "")
        if self.python_path:
            pp_path = Path(self.python_path)
            entry = str(pp_path if pp_path.is_absolute() else (worktree / pp_path))
        else:
            entry = str(worktree)
        sub_env["PYTHONPATH"] = f"{entry}:{existing_pp}" if existing_pp else entry
        return sub_env

    def _run_golden_suite(
        self, worktree: Path, ignore_paths: Optional[List[Path]] = None
    ) -> Dict[str, Any]:
        sub_env = self._build_env(worktree)
        golden_stdout = ""
        golden_error: Optional[str] = None
        failed_test_ids: List[str] = []
        junit_counts: Optional[Dict[str, int]] = None
        junit_test_time_ms: Optional[float] = None
        returncode: Optional[int] = None

        with tempfile.TemporaryDirectory(prefix="autopoiesis_junit_") as tmp_dir:
            scratch_junit = Path(tmp_dir) / "golden.xml"
            prepared_cmd, junit_path, is_pytest = _prepare_pytest_command(
                self.golden_test_cmd, worktree, scratch_junit, ignore_paths=ignore_paths
            )
            run_env = _safe_pytest_env(sub_env) if is_pytest else sub_env
            if junit_path is not None and junit_path.exists():
                try:
                    junit_path.unlink()
                except OSError:
                    pass

            t0 = time.perf_counter()
            try:
                res_golden = subprocess.run(
                    prepared_cmd,
                    shell=True,
                    cwd=str(worktree),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
                returncode = res_golden.returncode
                golden_stdout = res_golden.stdout or ""
            except subprocess.TimeoutExpired as exc:
                partial = exc.stdout or ""
                golden_stdout = partial.decode("utf-8", "replace") if isinstance(partial, bytes) else partial
                golden_error = f"timeout after {self.timeout_seconds}s"
            except Exception as exc:
                golden_error = f"{type(exc).__name__}: {exc}"
            wall_latency_ms = (time.perf_counter() - t0) * 1000.0

            parsed = _parse_junit_xml(junit_path) if (junit_path is not None and golden_error is None) else None

        if golden_error is not None:
            golden_passed = 0
            golden_failed = 1
            pass_rate = 0.0
            latency_ms = wall_latency_ms
        elif parsed is not None:
            passed = int(parsed["passed"])
            failed = int(parsed["failed"])
            error = int(parsed["error"])
            skipped = int(parsed["skipped"])
            failed_test_ids = list(parsed["failed_test_ids"])
            junit_counts = {
                "passed": passed,
                "failed": failed,
                "error": error,
                "skipped": skipped,
            }
            junit_test_time_ms = float(parsed["test_time_ms"])
            total_exec = passed + failed + error
            if total_exec > 0:
                golden_passed = passed
                golden_failed = failed + error
                if returncode != 0 and golden_failed == 0:
                    golden_failed = 1
                pass_rate = golden_passed / float(golden_passed + golden_failed)
                # 5ms floor absorbs pytest's 1ms JUnit rounding and shared-runner tick jitter
                # while catching real regressions (>= 10ms on fast suites, >2% on slower suites).
                latency_ms = max(junit_test_time_ms, 5.0)
            else:
                if skipped > 0:
                    # All tests skipped is a fail-closed regression, never a 100% pass.
                    golden_passed = 0
                    golden_failed = skipped
                    pass_rate = 0.0
                elif returncode == 0:
                    golden_passed = 0
                    golden_failed = 0
                    pass_rate = 1.0
                else:
                    golden_passed = 0
                    golden_failed = 1
                    pass_rate = 0.0
                latency_ms = wall_latency_ms
        elif is_pytest:
            # Fail closed if pytest produced no readable/valid JUnit XML (e.g., sentinel/aborted run).
            golden_passed = 0
            golden_failed = 1
            pass_rate = 0.0
            if golden_error is None:
                golden_error = "missing or invalid JUnit XML report from pytest"
            latency_ms = wall_latency_ms
        else:
            golden_passed = 1 if returncode == 0 else 0
            golden_failed = 0 if returncode == 0 else 1
            total_golden = golden_passed + golden_failed
            pass_rate = golden_passed / float(total_golden) if total_golden > 0 else 0.0
            latency_ms = wall_latency_ms

        benchmark_error: Optional[str] = None
        if self.benchmark_cmd and golden_error is None:
            bt0 = time.perf_counter()
            try:
                res_bench = subprocess.run(
                    self.benchmark_cmd,
                    shell=True,
                    cwd=str(worktree),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
                latency_ms = (time.perf_counter() - bt0) * 1000.0
                if res_bench.returncode != 0:
                    benchmark_error = f"benchmark exited {res_bench.returncode}"
            except Exception as exc:
                benchmark_error = f"{type(exc).__name__}: {exc}"

        return {
            "golden_passed": golden_passed,
            "golden_failed": golden_failed,
            "pass_rate": pass_rate,
            "latency_ms": latency_ms,
            "wall_latency_ms": wall_latency_ms,
            "junit_test_time_ms": junit_test_time_ms,
            "golden_stdout": golden_stdout,
            "golden_error": golden_error,
            "benchmark_error": benchmark_error,
            "failed_test_ids": failed_test_ids,
            "junit_counts": junit_counts,
            "sub_env": sub_env,
        }

    def evaluate_baseline(self, worktree_path: Path) -> FitnessReport:
        """Run the golden test suite on an unpatched worktree to capture baseline metrics."""
        worktree = Path(worktree_path)
        golden = self._run_golden_suite(worktree)
        healthy = golden["golden_failed"] == 0 and golden["pass_rate"] == 1.0

        return FitnessReport(
            candidate_id="baseline",
            test_pass_rate=golden["pass_rate"],
            golden_tests_passed=golden["golden_passed"],
            golden_tests_failed=golden["golden_failed"],
            synthetic_tests_passed=0,
            synthetic_tests_failed=0,
            target_defect_rate=1.0,
            p95_latency_ms=golden["latency_ms"],
            memory_peak_mb=128.0,
            opsec_passed=True,
            audit_chain_valid=True,
            details={
                "golden_stdout": golden["golden_stdout"],
                "golden_error": golden["golden_error"],
                "benchmark_error": golden["benchmark_error"],
                "failed_test_ids": golden["failed_test_ids"],
                "junit_counts": golden["junit_counts"],
                "wall_latency_ms": golden["wall_latency_ms"],
                "junit_test_time_ms": golden["junit_test_time_ms"],
                "baseline_healthy": healthy,
            },
        )

    def evaluate(
        self, mutation: MutationProposal, synthetic_test_paths: List[Path]
    ) -> FitnessReport:
        worktree = Path(mutation.worktree_path)
        noop_mutation = not bool(mutation.diff.strip() or mutation.target_files)
        trivial_challenge = (
            not synthetic_test_paths
            or any(_is_trivial_test_file(Path(p)) for p in synthetic_test_paths)
        )

        from autopoiesis.proposer import (
            snapshot_sandbox_for_evaluation,
            verify_sandbox_after_evaluation,
        )

        is_git_worktree = (worktree / ".git").exists()
        step_snap = (
            snapshot_sandbox_for_evaluation(worktree, mutation.target_files, synthetic_test_paths)
            if is_git_worktree
            else None
        )
        toctou_breach: Optional[str] = None
        if is_git_worktree and step_snap is None:
            toctou_breach = "sandbox pre-evaluation integrity snapshot unavailable"

        # 1. Run Golden Test Suite (with JUnit XML parsing & isolated env).
        # Exclude ONLY this cycle's newly generated synthetic_test_paths so previously
        # promoted synthetic tests remain part of the golden regression suite (matching baseline).
        golden_ignores: List[Path] = [Path(p) for p in synthetic_test_paths]
        golden = self._run_golden_suite(worktree, ignore_paths=golden_ignores)
        sub_env = golden["sub_env"]

        if is_git_worktree and toctou_breach is None:
            toctou_breach = verify_sandbox_after_evaluation(worktree, step_snap)

        # 2. Run Synthetic Tests (isolated -P pytest env + JUnit XML; re-verify sandbox after every test)
        synthetic_passed = 0
        synthetic_failed = 0
        synth_env = _safe_pytest_env(sub_env)
        if toctou_breach is not None:
            synthetic_failed = max(len(synthetic_test_paths), 1)
        else:
            with tempfile.TemporaryDirectory(prefix="autopoiesis_synth_junit_") as synth_tmp_dir:
                for idx, test_path in enumerate(synthetic_test_paths):
                    junit_file = Path(synth_tmp_dir) / f"synth_{idx}.xml"
                    try:
                        if junit_file.exists():
                            junit_file.unlink()
                        res_synth = subprocess.run(
                            _safe_pytest_argv(
                                sys.executable,
                                [
                                    "-q",
                                    "-p",
                                    "no:cacheprovider",
                                    f"--rootdir={worktree}",
                                    f"--junitxml={junit_file}",
                                    str(test_path),
                                ],
                            ),
                            cwd=str(worktree),
                            env=synth_env,
                            capture_output=True,
                            text=True,
                            timeout=self.timeout_seconds,
                        )
                        parsed = _parse_junit_xml(junit_file) if junit_file.is_file() else None
                        if (
                            res_synth.returncode == 0
                            and parsed is not None
                            and parsed["passed"] > 0
                            and parsed["failed"] == 0
                            and parsed["error"] == 0
                            and parsed["skipped"] == 0
                        ):
                            synthetic_passed += 1
                        else:
                            synthetic_failed += 1
                    except Exception:
                        synthetic_failed += 1
                    if is_git_worktree:
                        step_err = verify_sandbox_after_evaluation(worktree, step_snap)
                        if step_err is not None:
                            toctou_breach = step_err
                            synthetic_failed = max(synthetic_failed, 1)
                            break

        # 3. Differential Mutation Testing (when enabled or required)
        mutation_kill_score: Optional[float] = None
        mutation_details: Optional[Dict[str, Any]] = None
        if toctou_breach is None and (self.enable_mutation_testing or self.min_mutation_kill_score > 0):
            if mutation.diff.strip() and mutation.target_files:
                golden_cmd = _normalize_pytest_cmd(self.golden_test_cmd)
                extra_cmds = [
                    shlex.join([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tp)])
                    for tp in synthetic_test_paths
                ]
                tester = DifferentialMutationTester(
                    worktree,
                    test_command=golden_cmd,
                    timeout_seconds=self.timeout_seconds,
                    env_strip=self.env_strip,
                    python_path=self.python_path,
                    extra_test_commands=extra_cmds,
                )
                kill_result = tester.evaluate(mutation.target_files)
                mutation_kill_score = kill_result.mutation_kill_score if kill_result.measured else None
                mutation_details = {
                    "total_mutants": kill_result.total_mutants,
                    "killed_mutants": kill_result.killed_mutants,
                    "survived_mutants": kill_result.survived_mutants,
                    "measured": kill_result.measured,
                    "reason": kill_result.reason,
                }
                if is_git_worktree:
                    step_err = verify_sandbox_after_evaluation(worktree, step_snap)
                    if step_err is not None:
                        toctou_breach = step_err
            else:
                mutation_details = {
                    "total_mutants": 0,
                    "killed_mutants": 0,
                    "survived_mutants": 0,
                    "measured": False,
                    "reason": "mutation has empty diff or target_files",
                }

        # 4. OpSec Secret Scan & External Outbound Gate (M4)
        # Include synthetic_test_paths AND every dirty/untracked file in git status because
        # promotion commits the entire worktree via `git add -A`.
        opsec_targets: List[str] = list(mutation.target_files)
        wt_resolved = worktree.resolve()
        for sp in synthetic_test_paths:
            sp_path = Path(sp)
            if sp_path.is_symlink():
                rel_sp = str(sp_path)
            else:
                try:
                    rel_sp = sp_path.resolve().relative_to(wt_resolved).as_posix()
                except ValueError:
                    rel_sp = str(sp_path)
            if rel_sp not in opsec_targets:
                opsec_targets.append(rel_sp)

        if is_git_worktree:
            from autopoiesis.proposer import (
                _GIT_SAFE_CONFIG,
                _parse_porcelain_z,
                _verify_worktree_readable,
            )

            wt_err = _verify_worktree_readable(worktree)
            if wt_err is not None and toctou_breach is None:
                toctou_breach = wt_err
            try:
                st_res = subprocess.run(
                    ["git", *_GIT_SAFE_CONFIG, "-C", str(worktree), "status", "--porcelain", "-z", "-uall"],
                    capture_output=True,
                    check=True,
                )
                if st_res.stderr.strip() and toctou_breach is None:
                    toctou_breach = "git status reported stderr warning before OpSec scan"
                for _xy, dest, orig in _parse_porcelain_z(st_res.stdout):
                    for dirty in (dest, orig):
                        if dirty and dirty not in opsec_targets:
                            opsec_targets.append(dirty)
            except (subprocess.CalledProcessError, OSError) as exc:
                if toctou_breach is None:
                    toctou_breach = f"failed inspecting worktree status before OpSec scan: {exc}"

        secret_findings = scan_diff_for_secrets(
            mutation.diff, worktree=worktree, target_files=opsec_targets
        )
        opsec_passed = len(secret_findings) == 0 and toctou_breach is None
        outbound_gate_error: Optional[str] = (
            f"Sandbox integrity breach during evaluation: {toctou_breach}"
            if toctou_breach is not None
            else None
        )
        if self.outbound_gate_cmd and opsec_passed:
            gate_ok, outbound_gate_error = run_outbound_gate(
                self.outbound_gate_cmd,
                worktree=worktree,
                target_files=opsec_targets,
                env=sub_env,
                timeout_seconds=min(self.timeout_seconds, 60),
            )
            if not gate_ok:
                opsec_passed = False

        # 5. Argus Audit Chain Continuity Check (M4)
        audit_chain_valid = True
        audit_chain_details: Optional[Dict[str, Any]] = None
        if self.audit_ledger_path is not None:
            audit_chain_details = verify_audit_chain(
                self.audit_ledger_path,
                argus_src=self.argus_src,
                legacy_timestamps_before=self.audit_legacy_timestamps_before,
            )
            audit_chain_valid = bool(audit_chain_details["valid"])

        details: Dict[str, Any] = {
            "golden_stdout": golden["golden_stdout"],
            "golden_error": golden["golden_error"],
            "benchmark_error": golden["benchmark_error"],
            "failed_test_ids": golden["failed_test_ids"],
            "junit_counts": golden["junit_counts"],
            "wall_latency_ms": golden["wall_latency_ms"],
            "junit_test_time_ms": golden["junit_test_time_ms"],
            "noop_mutation": noop_mutation,
            "trivial_challenge": trivial_challenge,
            "opsec": {
                "passed": opsec_passed,
                "findings": secret_findings,
                "outbound_gate_error": outbound_gate_error,
            },
        }
        if audit_chain_details is not None:
            details["audit_chain"] = audit_chain_details
        if mutation_details is not None:
            details["mutation_testing"] = mutation_details

        return FitnessReport(
            candidate_id=mutation.proposal_id,
            test_pass_rate=golden["pass_rate"],
            golden_tests_passed=golden["golden_passed"],
            golden_tests_failed=golden["golden_failed"],
            synthetic_tests_passed=synthetic_passed,
            synthetic_tests_failed=synthetic_failed,
            target_defect_rate=0.0 if (synthetic_failed == 0 and not noop_mutation and not trivial_challenge) else 1.0,
            p95_latency_ms=golden["latency_ms"],
            memory_peak_mb=128.0,
            opsec_passed=opsec_passed,
            audit_chain_valid=audit_chain_valid,
            mutation_kill_score=mutation_kill_score,
            details=details,
        )
