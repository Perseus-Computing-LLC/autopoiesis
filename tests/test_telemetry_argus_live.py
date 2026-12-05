"""Tests for live Argus telemetry schema parsing, lookback filtering, and Wilson CIs."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import pytest

from autopoiesis.telemetry import ArgusTelemetrySource, ClusterEngine, JsonlTelemetrySource, wilson_ci


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def test_argus_source_parses_telarch_v314_payload_fields(tmp_path: Path):
    ledger = tmp_path / "audit.jsonl"
    now = datetime.datetime(2026, 12, 4, 20, 0, 0, tzinfo=datetime.timezone.utc)
    rows = [
        {
            "sequence": 1,
            "timestamp": (now - datetime.timedelta(days=10)).isoformat(),
            "event_type": "tool_execution",
            "payload": {
                "tool": "terminal",
                "status": "error",
                "failure_class": "command_not_found",
                "error_snippet": "sh: foo: command not found",
                "exit_code": 127,
                "duration_ms": 42,
            },
        },
        {
            "sequence": 2,
            "timestamp": (now - datetime.timedelta(days=2)).isoformat(),
            "event_type": "tool_execution",
            "payload": {
                "tool": "terminal",
                "status": "error",
                "failure_class": "command_not_found",
                "error_snippet": "sh: bar: command not found",
                "exit_code": 127,
                "duration_ms": 55,
            },
        },
        {
            "sequence": 3,
            "timestamp": (now - datetime.timedelta(hours=3)).isoformat(),
            "event_type": "tool_execution",
            "payload": {
                "tool": "terminal",
                "status": "error",
                "failure_class": "command_not_found",
                "stderr_tail": "sh: baz: command not found",
                "exit_code": 127,
                "duration_ms": 61,
            },
        },
        {
            "sequence": 4,
            "timestamp": (now - datetime.timedelta(hours=1)).isoformat(),
            "event_type": "tool_execution",
            "payload": {
                "tool": "patch",
                "status": "error",
                "failure_class": "no_match",
                "exception_class": "PatchMatchError",
                "duration_ms": 18,
            },
        },
        {
            "sequence": 5,
            "timestamp": (now - datetime.timedelta(minutes=30)).isoformat(),
            "event_type": "tool_execution",
            "payload": {
                "tool": "read_file",
                "status": "ok",
                "duration_ms": 9,
            },
        },
    ]
    _write_jsonl(ledger, rows)

    # With 7-day lookback, seq 1 (10 days old) is excluded
    src = ArgusTelemetrySource(ledger, lookback_days=7, now=now)
    events = list(src.iter_events())
    assert [e.sequence for e in events] == [2, 3, 4, 5]
    assert events[0].error_message == "sh: bar: command not found"
    assert events[0].latency_ms == 55.0
    assert events[1].error_message == "sh: baz: command not found"
    assert events[2].error_message == "PatchMatchError"

    clusters = ClusterEngine().cluster_events(events)
    assert len(clusters) == 2

    by_fc = {c.failure_class: c for c in clusters}
    assert "terminal.command_not_found" in by_fc
    assert "patch.no_match" in by_fc

    term = by_fc["terminal.command_not_found"]
    assert term.occurrences == 2
    # Seq 2 is 2 days ago (>24h before latest seq 5), seq 3 is 3h ago -> 1 recent 24h occurrence
    assert term.recent_24h_occurrences == 1
    assert term.baseline_rate == pytest.approx(0.5)
    assert 0.0 < term.wilson_lower < term.baseline_rate < term.wilson_upper < 1.0


def test_jsonl_source_lookback_keeps_events_without_timestamps(tmp_path: Path):
    log = tmp_path / "telem.jsonl"
    now = datetime.datetime(2026, 12, 4, 20, 0, 0, tzinfo=datetime.timezone.utc)
    rows = [
        {"sequence": 1, "timestamp": (now - datetime.timedelta(days=15)).isoformat(), "tool": "t", "status": "error", "error_message": "old"},
        {"sequence": 2, "timestamp": (now - datetime.timedelta(hours=2)).isoformat(), "tool": "t", "status": "error", "error_message": "new"},
        {"sequence": 3, "tool": "t", "status": "error", "error_message": "no_ts"},
    ]
    _write_jsonl(log, rows)

    events = list(JsonlTelemetrySource(log, lookback_days=7, now=now).iter_events())
    assert [e.sequence for e in events] == [2, 3]


def test_wilson_ci_bounds():
    assert wilson_ci(0, 0) == (0.0, 0.0)
    lo, hi = wilson_ci(0, 100)
    assert lo == 0.0 and 0.03 < hi < 0.05
    lo2, hi2 = wilson_ci(100, 100)
    assert 0.95 < lo2 < 0.98 and hi2 == 1.0
    lo3, hi3 = wilson_ci(50, 100)
    assert lo3 == pytest.approx(0.4038, abs=0.005)
    assert hi3 == pytest.approx(0.5962, abs=0.005)
