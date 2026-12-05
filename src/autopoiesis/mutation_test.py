"""Differential Mutation Testing for verified causal minimality of candidate patches."""

from __future__ import annotations

import ast
import copy
import dataclasses
import os
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


@dataclasses.dataclass
class Mutant:
    mutant_id: str
    file_path: Path
    lineno: int
    description: str
    original_code: str
    mutated_code: str
    killed: bool = False
    killer_test_output: str = ""


@dataclasses.dataclass
class MutationKillResult:
    """Outcome of differential mutation testing.

    `measured` is False when no score could be established: the tests did not pass on the unmutated code, or no
    mutant could be generated for the changed lines. `reason` then says which, and `mutation_kill_score` is 0.0
    (never 1.0): an unmeasured patch must not read as a fully covered one, and a gate with a minimum kill score
    refuses it. With `measured` True the score is killed / total over real, non-identical mutants.
    """

    total_mutants: int
    killed_mutants: int
    survived_mutants: int
    mutation_kill_score: float
    mutants: List[Mutant]
    measured: bool = True
    reason: str = ""


def _not_measured(reason: str) -> MutationKillResult:
    return MutationKillResult(total_mutants=0, killed_mutants=0, survived_mutants=0, mutation_kill_score=0.0,
                              mutants=[], measured=False, reason=reason)


def _position(node: ast.AST) -> Tuple:
    return (type(node), getattr(node, "lineno", None), getattr(node, "col_offset", None),
            getattr(node, "end_lineno", None), getattr(node, "end_col_offset", None))


class ASTMutator(ast.NodeTransformer):
    """Generates first-order mutants restricted strictly to target line numbers."""

    def __init__(self, target_lines: Set[int]):
        self.target_lines = target_lines
        self.generated_mutants: List[Tuple[ast.AST, int, str]] = []

    def visit_BinOp(self, node: ast.BinOp):
        if node.lineno in self.target_lines:
            op_swaps = {
                ast.Add: ast.Sub,
                ast.Sub: ast.Add,
                ast.Mult: ast.FloorDiv,
                ast.FloorDiv: ast.Mult,
            }
            op_type = type(node.op)
            if op_type in op_swaps:
                new_op = op_swaps[op_type]()
                mutated_node = copy.deepcopy(node)
                mutated_node.op = new_op
                self.generated_mutants.append(
                    (mutated_node, node.lineno, f"Swap {op_type.__name__} with {type(new_op).__name__}")
                )
        return self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        if node.lineno in self.target_lines and len(node.ops) == 1:
            cmp_swaps = {
                ast.Eq: ast.NotEq,
                ast.NotEq: ast.Eq,
                ast.Lt: ast.GtE,
                ast.LtE: ast.Gt,
                ast.Gt: ast.LtE,
                ast.GtE: ast.Lt,
            }
            op_type = type(node.ops[0])
            if op_type in cmp_swaps:
                new_op = cmp_swaps[op_type]()
                mutated_node = copy.deepcopy(node)
                mutated_node.ops = [new_op]
                self.generated_mutants.append(
                    (mutated_node, node.lineno, f"Invert comparison {op_type.__name__} to {type(new_op).__name__}")
                )
        return self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        if node.lineno in self.target_lines:
            if isinstance(node.value, bool):
                mutated_node = copy.deepcopy(node)
                mutated_node.value = not node.value
                self.generated_mutants.append(
                    (mutated_node, node.lineno, f"Invert boolean to {mutated_node.value}")
                )
            elif isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                mutated_node = copy.deepcopy(node)
                mutated_node.value = node.value + 1
                self.generated_mutants.append(
                    (mutated_node, node.lineno, f"Shift constant value {node.value} -> {mutated_node.value}")
                )
        return self.generic_visit(node)


class SingleNodeReplacer(ast.NodeTransformer):
    """Replaces exactly the node the mutant was derived from, identified by type and source span.

    Several nodes of one type can share a line (`x * 2 + 1` has two BinOps and two constants); the line number
    alone picks the first of them, which may not be the one that was mutated.
    """

    def __init__(self, target_lineno: int, replacement_node: ast.AST):
        self.target_lineno = target_lineno
        self.replacement_node = replacement_node
        self.target = _position(replacement_node)       # the mutant is a copy: it carries the original's span
        self.replaced = False

    def visit(self, node: ast.AST):
        if not self.replaced and _position(node) == self.target:
            self.replaced = True
            return self.replacement_node
        return self.generic_visit(node)


DEFAULT_MUTATION_ENV_STRIP: Tuple[str, ...] = (
    "KIBISIS_PASSPHRASE",
    "KIBISIS_PASSPHRASE_FILE",
    "KIBISIS_SRC",
    "CI",
)


_SAFE_MUTATION_PYTEST_BOOTSTRAP = (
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


def _resolve_mutation_pytest_python(cmd_token: str) -> str:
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


def _parse_mutation_junit_counts(junit_path: Path) -> Optional[Tuple[int, int, int, int]]:
    """Return (passed, failed, error, skipped) counts from a pytest JUnit XML file."""
    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError):
        return None
    rank = {"passed": 0, "skipped": 1, "failed": 2, "error": 3}
    outcomes: Dict[str, str] = {}
    case_count = 0
    raw_failures = 0
    raw_errors = 0
    raw_skipped = 0
    for case in root.iter("testcase"):
        case_count += 1
        classname = case.get("classname") or ""
        name = (case.get("name") or "").strip()
        if not name:
            return None
        tid = f"{classname}::{name}" if classname else name
        outcome = "passed"
        for child in case:
            if child.tag == "failure":
                raw_failures += 1
            elif child.tag == "error":
                raw_errors += 1
            elif child.tag == "skipped":
                raw_skipped += 1
            kind = {"failure": "failed", "error": "error", "skipped": "skipped"}.get(child.tag)
            if kind and rank[kind] > rank[outcome]:
                outcome = kind
        if tid not in outcomes or rank[outcome] > rank[outcomes[tid]]:
            outcomes[tid] = outcome
    passed = sum(1 for v in outcomes.values() if v == "passed")
    failed = sum(1 for v in outcomes.values() if v == "failed")
    error = sum(1 for v in outcomes.values() if v == "error")
    skipped = sum(1 for v in outcomes.values() if v == "skipped")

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
    return passed, failed, error, skipped


class DifferentialMutationTester:
    """Applies mutation testing specifically to candidate diff delta lines."""

    def __init__(
        self,
        sandbox_path: Path,
        test_command: str = "pytest -q",
        timeout_seconds: int = 45,
        env_strip: Optional[List[str]] = None,
        python_path: Optional[str] = None,
        extra_test_commands: Optional[List[str]] = None,
    ):
        self.sandbox_path = Path(sandbox_path)
        self.test_command = test_command
        self.timeout_seconds = timeout_seconds
        self.env_strip = list(DEFAULT_MUTATION_ENV_STRIP) if env_strip is None else list(env_strip)
        self.python_path = python_path
        self.extra_test_commands = list(extra_test_commands) if extra_test_commands else []

    def _build_env(self) -> Dict[str, str]:
        strip = set(self.env_strip) | {"PYTHONSTARTUP"}
        env = {k: v for k, v in os.environ.items() if k not in strip}
        # no bytecode cache: a mutant has the size of the original and may be written within the same second,
        # which is all a cached .pyc is checked against
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        existing_pp = env.get("PYTHONPATH", "")
        if self.python_path:
            pp_path = Path(self.python_path)
            entry = str(pp_path if pp_path.is_absolute() else (self.sandbox_path / pp_path))
        else:
            entry = str(self.sandbox_path)
        env["PYTHONPATH"] = f"{entry}:{existing_pp}" if existing_pp else entry
        return env

    def _normalize_command(
        self, cmd: str, junit_path: Optional[Path] = None
    ) -> Tuple[str, bool]:
        if cmd == "pytest":
            cmd = f"{sys.executable} -m pytest"
        elif cmd.startswith("pytest "):
            cmd = f"{sys.executable} -m {cmd}"
        if any(meta in cmd for meta in ("&&", "||", ";", "|", ">", "<", "\n")):
            return cmd, False
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            return cmd, False
        if not tokens:
            return cmd, False
        is_pytest = Path(tokens[0]).name in ("pytest", "py.test") or (
            len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] == "pytest"
        )
        if not is_pytest:
            return cmd, False
        has_no_cache = any(t in ("no:cacheprovider", "-pno:cacheprovider") for t in tokens)
        has_rootdir = any(t == "--rootdir" or t.startswith("--rootdir=") for t in tokens)
        extra: List[str] = []
        if not has_no_cache:
            extra.extend(["-p", "no:cacheprovider"])
        if not has_rootdir:
            extra.append(f"--rootdir={self.sandbox_path}")
        if junit_path is not None:
            extra.append(f"--junitxml={junit_path}")
        if "--" in tokens:
            idx = tokens.index("--")
            final_tokens = [*tokens[:idx], *extra, *tokens[idx:]]
        else:
            final_tokens = [*tokens, *extra]

        if len(final_tokens) >= 3 and final_tokens[1] == "-m" and final_tokens[2] == "pytest":
            py_exe = final_tokens[0]
            py_args = final_tokens[3:]
        else:
            py_exe = _resolve_mutation_pytest_python(final_tokens[0])
            py_args = final_tokens[1:]
        wrapped = [py_exe, "-P", "-c", _SAFE_MUTATION_PYTEST_BOOTSTRAP, *py_args]
        return shlex.join(wrapped), True

    def get_diff_lines(self, target_files: List[str]) -> Dict[Path, Set[int]]:
        """Parse git diff to extract modified line numbers per file."""
        diff_lines: Dict[Path, Set[int]] = {}
        for rel_file in target_files:
            file_path = self.sandbox_path / rel_file
            if not file_path.is_file():
                continue

            res = subprocess.run(
                ["git", "-C", str(self.sandbox_path), "diff", "-U0", "HEAD", "--", rel_file],
                capture_output=True,
                text=True,
            )
            lines: Set[int] = set()
            for line in res.stdout.splitlines():
                if line.startswith("@@"):
                    # Format: @@ -old,count +new,count @@
                    parts = line.split("+")
                    if len(parts) > 1:
                        chunk = parts[1].split("@@")[0].strip()
                        if "," in chunk:
                            start_str, count_str = chunk.split(",")
                            start = int(start_str)
                            count = int(count_str)
                            for i in range(start, start + count):
                                lines.add(i)
                        else:
                            lines.add(int(chunk))
            if not lines:
                # Fallback: if untracked or diff empty, include all non-empty lines
                content_lines = file_path.read_text(encoding="utf-8").splitlines()
                lines = {idx + 1 for idx, l in enumerate(content_lines) if l.strip()}
            diff_lines[file_path] = lines
        return diff_lines

    def run_tests(
        self,
        timeout_seconds: Optional[int] = None,
        *,
        baseline_counts: Optional[Dict[int, Tuple[int, int]]] = None,
        record_counts: Optional[Dict[int, Tuple[int, int]]] = None,
    ) -> bool:
        """Run test command(s) in sandbox. Returns True if all pass without skip-bypass."""
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        base_env = self._build_env()
        commands = [self.test_command, *self.extra_test_commands]
        with tempfile.TemporaryDirectory(prefix="autopoiesis_mut_junit_") as tmp_dir:
            for idx, raw_cmd in enumerate(commands):
                junit_file = Path(tmp_dir) / f"mut_{idx}.xml"
                cmd, is_pytest = self._normalize_command(raw_cmd, junit_path=junit_file)
                if is_pytest:
                    run_env = dict(base_env)
                    target_pp = run_env.pop("PYTHONPATH", "")
                    run_env["PYTHONSAFEPATH"] = "1"
                    run_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
                    if target_pp:
                        run_env["AUTOPOIESIS_TARGET_PYTHONPATH"] = target_pp
                else:
                    run_env = base_env
                res = subprocess.run(
                    cmd,
                    shell=True,
                    cwd=str(self.sandbox_path),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=run_env,
                )
                if res.returncode != 0:
                    return False
                if is_pytest:
                    counts = (
                        _parse_mutation_junit_counts(junit_file)
                        if junit_file.is_file()
                        else None
                    )
                    if counts is None:
                        return False
                    passed, failed, error, skipped = counts
                    if passed <= 0 or failed > 0 or error > 0:
                        return False
                    # Extra commands (synthetic challenge tests) must never skip any tests.
                    if idx > 0 and skipped > 0:
                        return False
                    if baseline_counts is not None and idx in baseline_counts:
                        base_passed, base_skipped = baseline_counts[idx]
                        if passed < base_passed or skipped > base_skipped:
                            return False
                    if record_counts is not None:
                        record_counts[idx] = (passed, skipped)
        return True

    def evaluate(self, target_files: List[str], max_mutants: int = 50) -> MutationKillResult:
        # A mutant is "killed" when the tests fail on it. That only means something if they pass without it.
        baseline_counts: Dict[int, Tuple[int, int]] = {}
        try:
            baseline_green = self.run_tests(record_counts=baseline_counts)
        except subprocess.TimeoutExpired:
            return _not_measured("the tests timed out on the unmutated code")
        if not baseline_green:
            return _not_measured("the tests do not pass on the unmutated code")

        diff_lines = self.get_diff_lines(target_files)
        all_mutants: List[Mutant] = []

        for file_path, lines in diff_lines.items():
            if not lines or not file_path.suffix == ".py":
                continue

            orig_source = file_path.read_text(encoding="utf-8")
            try:
                tree = ast.parse(orig_source, filename=str(file_path))
            except SyntaxError:
                continue
            orig_unparsed = ast.unparse(tree)

            collector = ASTMutator(lines)
            collector.visit(tree)

            for idx, (mut_node, lineno, desc) in enumerate(collector.generated_mutants[:max_mutants]):
                mid = f"{file_path.stem}_L{lineno}_m{idx}"
                # Clone original tree and replace single node
                fresh_tree = ast.parse(orig_source, filename=str(file_path))
                replacer = SingleNodeReplacer(lineno, mut_node)
                mutated_tree = replacer.visit(fresh_tree)
                ast.fix_missing_locations(mutated_tree)

                try:
                    mutated_code = ast.unparse(mutated_tree)
                except Exception:
                    continue
                if not replacer.replaced or mutated_code == orig_unparsed:
                    continue                                # not a mutant: the program is unchanged

                all_mutants.append(
                    Mutant(
                        mutant_id=mid,
                        file_path=file_path,
                        lineno=lineno,
                        description=desc,
                        original_code=orig_source,
                        mutated_code=mutated_code,
                    )
                )

        if not all_mutants:
            # Nothing was challenged (no arithmetic/comparison operator or numeric/boolean constant on the
            # changed lines, or no changed Python file): that is "unknown", not "every mutant killed".
            return _not_measured("no mutant could be generated for the changed lines")

        killed_count = 0
        survived_count = 0

        for mutant in all_mutants:
            # Apply mutant
            mutant.file_path.write_text(mutant.mutated_code, encoding="utf-8")
            try:
                passed = self.run_tests(baseline_counts=baseline_counts)
                if not passed:
                    mutant.killed = True
                    killed_count += 1
                else:
                    mutant.killed = False
                    survived_count += 1
            except subprocess.TimeoutExpired:
                # the tests passed in time without the mutant (baseline above), so not finishing is its doing
                mutant.killed = True
                mutant.killer_test_output = "timeout"
                killed_count += 1
            finally:
                # Restore original source
                mutant.file_path.write_text(mutant.original_code, encoding="utf-8")

        score = float(killed_count) / float(len(all_mutants))
        return MutationKillResult(
            total_mutants=len(all_mutants),
            killed_mutants=killed_count,
            survived_mutants=survived_count,
            mutation_kill_score=round(score, 4),
            mutants=all_mutants,
        )
