"""Regression tests for Work Item 1: JUnit XML evaluation and subprocess isolation."""

from __future__ import annotations

import sys
from pathlib import Path

from autopoiesis.evaluator import DEFAULT_ENV_STRIP, SubprocessFitnessEvaluator, _parse_junit_xml
from autopoiesis.models import MutationProposal

PY = sys.executable


def _proposal(worktree: Path) -> MutationProposal:
    return MutationProposal(
        proposal_id="mut_junit",
        cluster_id="c_junit",
        target_repo="repo",
        target_files=["app.py"],
        diff="+x",
        branch_name="cand",
        worktree_path=str(worktree),
        rationale="test junit",
    )


def test_junit_fractional_pass_rate_and_failed_ids(tmp_path: Path):
    (tmp_path / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (tmp_path / "test_suite.py").write_text(
        "import pytest\n"
        "def test_one():\n    assert 1 == 1\n"
        "def test_two():\n    assert 2 == 2\n"
        "def test_three():\n    assert 3 == 3\n"
        "def test_regressed():\n    assert 1 == 2\n"
        "@pytest.mark.skip(reason='optional')\n"
        "def test_skipped():\n    assert False\n",
        encoding="utf-8",
    )
    synth = tmp_path / "test_synth.py"
    synth.write_text("import app\ndef test_s():\n    assert app.ok() == 1\n", encoding="utf-8")

    ev = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q test_suite.py")
    report = ev.evaluate(_proposal(tmp_path), [synth])

    assert report.golden_tests_passed == 3
    assert report.golden_tests_failed == 1
    assert report.test_pass_rate == 0.75
    assert report.details["junit_counts"] == {
        "passed": 3,
        "failed": 1,
        "error": 0,
        "skipped": 1,
    }
    assert len(report.details["failed_test_ids"]) == 1
    assert report.details["failed_test_ids"][0].endswith("::test_regressed")


def test_junit_collection_or_setup_error_counts_as_failure(tmp_path: Path):
    (tmp_path / "test_err.py").write_text(
        "import pytest\n"
        "@pytest.fixture\n"
        "def broken():\n    raise RuntimeError('boom')\n"
        "def test_pass():\n    assert True\n"
        "def test_setup_err(broken):\n    assert broken\n",
        encoding="utf-8",
    )
    ev = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q test_err.py")
    report = ev.evaluate(_proposal(tmp_path), [])

    assert report.golden_tests_passed == 1
    assert report.golden_tests_failed == 1
    assert report.test_pass_rate == 0.5
    assert report.details["junit_counts"]["error"] == 1
    assert any(tid.endswith("::test_setup_err") for tid in report.details["failed_test_ids"])


def test_non_pytest_command_falls_back_to_exit_code(tmp_path: Path):
    ev_ok = SubprocessFitnessEvaluator(golden_test_cmd=f"{PY} -c 'print(123)'")
    rep_ok = ev_ok.evaluate(_proposal(tmp_path), [])
    assert (rep_ok.golden_tests_passed, rep_ok.golden_tests_failed, rep_ok.test_pass_rate) == (1, 0, 1.0)
    assert rep_ok.details["junit_counts"] is None
    assert rep_ok.details["failed_test_ids"] == []

    ev_bad = SubprocessFitnessEvaluator(golden_test_cmd=f"{PY} -c 'raise SystemExit(1)'")
    rep_bad = ev_bad.evaluate(_proposal(tmp_path), [])
    assert (rep_bad.golden_tests_passed, rep_bad.golden_tests_failed, rep_bad.test_pass_rate) == (0, 1, 0.0)


def test_parse_junit_xml_handles_corrupt_or_missing_file(tmp_path: Path):
    assert _parse_junit_xml(tmp_path / "missing.xml") is None
    bad = tmp_path / "bad.xml"
    bad.write_text("<not valid xml", encoding="utf-8")
    assert _parse_junit_xml(bad) is None


def test_subprocess_env_stripping_python_path_and_no_bytecode_pollution(tmp_path: Path, monkeypatch):
    for key in DEFAULT_ENV_STRIP:
        monkeypatch.setenv(key, f"secret_{key}")
    monkeypatch.setenv("CUSTOM_SECRET_VAR", "top_secret")

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "pkg_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
    (tmp_path / "test_env.py").write_text(
        "import os\n"
        "import pkg_mod\n"
        "def test_isolation():\n"
        "    assert pkg_mod.VALUE == 42\n"
        "    assert os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'\n"
        "    for k in ('KIBISIS_PASSPHRASE', 'KIBISIS_PASSPHRASE_FILE', 'KIBISIS_SRC', 'CI', 'CUSTOM_SECRET_VAR'):\n"
        "        assert k not in os.environ, f'leaked env var: {k}'\n",
        encoding="utf-8",
    )

    ev = SubprocessFitnessEvaluator(
        golden_test_cmd="pytest -q test_env.py",
        env_strip=[*DEFAULT_ENV_STRIP, "CUSTOM_SECRET_VAR"],
        python_path="src",
    )
    report = ev.evaluate(_proposal(tmp_path), [])
    assert report.golden_tests_passed == 1
    assert report.golden_tests_failed == 0
    assert report.test_pass_rate == 1.0

    # Worktree cleanliness: no __pycache__, .pyc, .pytest_cache, or stray xml files
    assert list(tmp_path.rglob("__pycache__")) == []
    assert list(tmp_path.rglob("*.pyc")) == []
    assert not (tmp_path / ".pytest_cache").exists()
    assert list(tmp_path.rglob("*.xml")) == []


def test_all_skipped_golden_suite_fails_closed_and_dashdash_cmd_works(tmp_path: Path):
    (tmp_path / "test_skip.py").write_text(
        "import pytest\n@pytest.mark.skip(reason='evasion')\ndef test_s():\n    assert False\n",
        encoding="utf-8",
    )
    ev = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q -- test_skip.py")
    rep = ev.evaluate(_proposal(tmp_path), [])
    assert rep.golden_tests_passed == 0
    assert rep.golden_tests_failed == 1
    assert rep.test_pass_rate == 0.0
    assert rep.details["junit_counts"]["skipped"] == 1


def test_golden_suite_ignores_synthetic_tests_directory(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_golden.py").write_text(
        "def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8"
    )
    synth_dir = tmp_path / "tests" / "autopoiesis_synthetic"
    synth_dir.mkdir()
    synth = synth_dir / "test_cluster_abc.py"
    synth.write_text("def test_red():\n    assert 1 == 2\n", encoding="utf-8")

    ev = SubprocessFitnessEvaluator(golden_test_cmd="pytest -q")
    rep = ev.evaluate(_proposal(tmp_path), [synth])
    # Golden suite must remain 1/1 passing and not double-count or fail on the synthetic challenge test
    assert rep.golden_tests_passed == 1
    assert rep.golden_tests_failed == 0
    assert rep.test_pass_rate == 1.0
    assert rep.synthetic_tests_passed == 0
    assert rep.synthetic_tests_failed == 1


def test_parse_junit_xml_accepts_pytest9_subtests_and_rejects_header_lies(tmp_path: Path):
    from autopoiesis.mutation_test import _parse_mutation_junit_counts

    # Valid pytest >= 9.0 JUnit XML where built-in subtests increments tests="8" for 2 testcases
    subtest_xml = tmp_path / "subtests.xml"
    subtest_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<testsuites name="pytest tests">'
        '<testsuite name="pytest" errors="0" failures="0" skipped="0" tests="8" time="0.1">'
        '<testcase classname="tests.test_sub" name="test_one" time="0.05" />'
        '<testcase classname="tests.test_sub" name="test_two" time="0.05" />'
        '</testsuite></testsuites>',
        encoding="utf-8",
    )
    parsed = _parse_junit_xml(subtest_xml)
    assert parsed is not None
    assert parsed["passed"] == 2
    assert parsed["failed"] == 0
    assert _parse_mutation_junit_counts(subtest_xml) == (2, 0, 0, 0)

    # Forged header: declared_total < case_count -> rejected fail-closed
    under_xml = tmp_path / "under.xml"
    under_xml.write_text(
        '<testsuite name="pytest" errors="0" failures="0" skipped="0" tests="1">'
        '<testcase classname="t" name="test_a" time="0.01" />'
        '<testcase classname="t" name="test_b" time="0.01" />'
        '</testsuite>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(under_xml) is None
    assert _parse_mutation_junit_counts(under_xml) is None

    # Forged/truncated header: tests="2" with zero testcase nodes -> rejected fail-closed
    empty_cases = tmp_path / "empty_cases.xml"
    empty_cases.write_text(
        '<testsuite name="pytest" errors="0" failures="0" skipped="0" tests="2"></testsuite>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(empty_cases) is None
    assert _parse_mutation_junit_counts(empty_cases) is None

    # Header claims errors="1" with no error testcase -> rejected fail-closed
    hidden_err = tmp_path / "hidden_err.xml"
    hidden_err.write_text(
        '<testsuite name="pytest" errors="1" failures="0" skipped="0" tests="2">'
        '<testcase classname="t" name="test_a" time="0.01" />'
        '</testsuite>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(hidden_err) is None
    assert _parse_mutation_junit_counts(hidden_err) is None

    # Valid pytest XML with call failure + teardown error on same tid (must NOT false-reject)
    call_fail_teardown_err = tmp_path / "call_fail_teardown_err.xml"
    call_fail_teardown_err.write_text(
        '<testsuite name="pytest" errors="1" failures="1" skipped="0" tests="3">'
        '<testcase classname="t" name="test_a" time="0.01"><failure message="boom">fail</failure></testcase>'
        '<testcase classname="t" name="test_a" time="0.01"><error message="teardown">err</error></testcase>'
        '<testcase classname="t" name="test_b" time="0.01" />'
        '</testsuite>',
        encoding="utf-8",
    )
    parsed_mix = _parse_junit_xml(call_fail_teardown_err)
    assert parsed_mix is not None
    assert parsed_mix["passed"] == 1
    assert parsed_mix["failed"] == 1
    assert _parse_mutation_junit_counts(call_fail_teardown_err) == (1, 0, 1, 0)

    # Partial omission (failures="2" with only 1 <failure> element) -> rejected fail-closed
    partial_omit = tmp_path / "partial_omit.xml"
    partial_omit.write_text(
        '<testsuite name="pytest" errors="0" failures="2" skipped="0" tests="2">'
        '<testcase classname="t" name="test_a" time="0.01"><failure message="boom">fail</failure></testcase>'
        '<testcase classname="t" name="test_b" time="0.01" />'
        '</testsuite>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(partial_omit) is None
    assert _parse_mutation_junit_counts(partial_omit) is None

    # Multi-suite with one empty suite claiming tests="5" -> rejected fail-closed
    multi_empty = tmp_path / "multi_empty.xml"
    multi_empty.write_text(
        '<testsuites>'
        '<testsuite name="s1" errors="0" failures="0" skipped="0" tests="5"></testsuite>'
        '<testsuite name="s2" errors="0" failures="0" skipped="0" tests="1">'
        '<testcase classname="t" name="test_ok" time="0.01" />'
        '</testsuite></testsuites>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(multi_empty) is None
    assert _parse_mutation_junit_counts(multi_empty) is None

    # Malformed empty string attribute failures="" -> rejected fail-closed
    empty_attr = tmp_path / "empty_attr.xml"
    empty_attr.write_text(
        '<testsuite name="pytest" errors="0" failures="" skipped="0" tests="1">'
        '<testcase classname="t" name="test_ok" time="0.01" />'
        '</testsuite>',
        encoding="utf-8",
    )
    assert _parse_junit_xml(empty_attr) is None
    assert _parse_mutation_junit_counts(empty_attr) is None

