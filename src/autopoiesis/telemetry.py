"""Telemetry ingestion and failure clustering."""

from __future__ import annotations

import abc
import datetime
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from autopoiesis.models import FailureCluster, TelemetryEvent

# Z-score for two-sided 95% confidence interval
_WILSON_Z95 = 1.959963984540054


def parse_iso_timestamp(value: Optional[str]) -> Optional[datetime.datetime]:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def wilson_ci(successes: int, total: int, z: float = _WILSON_Z95) -> Tuple[float, float]:
    """Compute the two-sided Wilson score confidence interval for `successes / total`."""
    if total <= 0 or successes < 0:
        return (0.0, 0.0)
    k = min(successes, total)
    n = float(total)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    lo = 0.0 if k == 0 else max(0.0, center - half)
    hi = 1.0 if k == total else min(1.0, center + half)
    return (lo, hi)


def _coerce_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _coerce_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _first_non_empty_str(mapping: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[str]:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


class TelemetrySource(abc.ABC):
    """Abstract interface for ingesting execution telemetry."""

    @abc.abstractmethod
    def iter_events(self, since_seq: int = 0) -> Iterator[TelemetryEvent]:
        """Yield telemetry events strictly ordered by sequence."""
        pass


class JsonlTelemetrySource(TelemetrySource):
    """Ingests telemetry from a standard JSONL log file."""

    def __init__(
        self,
        log_path: Path,
        lookback_days: Optional[int] = None,
        now: Optional[datetime.datetime] = None,
    ):
        self.log_path = Path(log_path)
        self.lookback_days = lookback_days
        self._now = now

    def _cutoff(self) -> Optional[datetime.datetime]:
        if self.lookback_days is None or self.lookback_days <= 0:
            return None
        ref = self._now or datetime.datetime.now(datetime.timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=datetime.timezone.utc)
        return ref.astimezone(datetime.timezone.utc) - datetime.timedelta(days=self.lookback_days)

    def iter_events(self, since_seq: int = 0) -> Iterator[TelemetryEvent]:
        if not self.log_path.exists():
            return
        cutoff = self._cutoff()
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    seq = int(data.get("sequence", 0))
                    if seq <= since_seq:
                        continue
                    ts = data.get("timestamp", "")
                    if cutoff is not None:
                        ev_dt = parse_iso_timestamp(ts)
                        if ev_dt is not None and ev_dt < cutoff:
                            continue
                    yield TelemetryEvent(
                        sequence=seq,
                        timestamp=ts,
                        tool=data.get("tool", "unknown"),
                        status=data.get("status", "ok"),
                        error_message=_first_non_empty_str(
                            data,
                            (
                                "error_message",
                                "error",
                                "error_detail",
                                "error_snippet",
                                "stderr_tail",
                                "exception_class",
                                "failure_class",
                            ),
                        ),
                        exit_code=_coerce_int(data.get("exit_code")),
                        latency_ms=_coerce_float(
                            data.get("latency_ms") if data.get("latency_ms") is not None else data.get("duration_ms")
                        ),
                        metadata=data.get("metadata", {}) if isinstance(data.get("metadata"), dict) else {},
                    )
                except Exception:
                    continue


class ArgusTelemetrySource(TelemetrySource):
    """Ingests telemetry from an immutable Argus audit ledger (including Telarch v3.14 payloads)."""

    def __init__(
        self,
        ledger_path: Path,
        lookback_days: Optional[int] = None,
        now: Optional[datetime.datetime] = None,
    ):
        self.ledger_path = Path(ledger_path)
        self.lookback_days = lookback_days
        self._now = now

    def _cutoff(self) -> Optional[datetime.datetime]:
        if self.lookback_days is None or self.lookback_days <= 0:
            return None
        ref = self._now or datetime.datetime.now(datetime.timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=datetime.timezone.utc)
        return ref.astimezone(datetime.timezone.utc) - datetime.timedelta(days=self.lookback_days)

    def iter_events(self, since_seq: int = 0) -> Iterator[TelemetryEvent]:
        if not self.ledger_path.exists():
            return
        cutoff = self._cutoff()
        with open(self.ledger_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    seq = int(data.get("sequence", 0))
                    if seq <= since_seq:
                        continue
                    ev_type = data.get("event_type", "")
                    if ev_type not in ("tool_execution", "tool_failure", "process_execution"):
                        continue
                    ts = data.get("timestamp", "")
                    if cutoff is not None:
                        ev_dt = parse_iso_timestamp(ts)
                        if ev_dt is not None and ev_dt < cutoff:
                            continue
                    payload = data.get("payload", {})
                    if isinstance(payload, str):
                        payload = json.loads(payload)
                    if not isinstance(payload, dict):
                        continue
                    exit_code = _coerce_int(payload.get("exit_code"))
                    raw_is_err = payload.get("is_error")
                    if isinstance(raw_is_err, bool):
                        flag_err = raw_is_err
                    elif isinstance(raw_is_err, (int, float)):
                        flag_err = raw_is_err != 0
                    elif isinstance(raw_is_err, str):
                        flag_err = raw_is_err.strip().lower() in ("true", "1", "yes")
                    else:
                        flag_err = False
                    is_err = (
                        flag_err
                        or payload.get("status") == "error"
                        or (exit_code is not None and exit_code != 0)
                    )
                    error_msg = _first_non_empty_str(
                        payload,
                        (
                            "error",
                            "error_detail",
                            "error_snippet",
                            "stderr_tail",
                            "exception_class",
                            "error_type",
                            "failure_class",
                        ),
                    )
                    latency_raw = (
                        payload.get("latency_ms")
                        if payload.get("latency_ms") is not None
                        else payload.get("duration_ms")
                    )
                    yield TelemetryEvent(
                        sequence=seq,
                        timestamp=ts,
                        tool=str(payload.get("tool") or "unknown"),
                        status="error" if is_err else "ok",
                        error_message=error_msg,
                        exit_code=exit_code,
                        latency_ms=_coerce_float(latency_raw),
                        metadata=payload,
                    )
                except Exception:
                    continue


class ClusterEngine:
    """Clusters telemetry errors into actionable failure targets."""

    @staticmethod
    def normalize_template(error_text: str) -> str:
        """Strip variable strings, numbers, and hex IDs to produce a template."""
        if not error_text:
            return "empty_error"
        s = error_text.strip()
        # Replace hex hashes / UUIDs
        s = re.sub(r"\b[0-9a-fA-F]{8,64}\b", "<HEX>", s)
        # Replace line references in stack traces (e.g., file.py:142 -> file.py:<LINE>)
        s = re.sub(r"([a-zA-Z0-9_\-\./]+\.py):\d+", r"\1:<LINE>", s)
        # Replace duration tokens (e.g., 30s, 150ms, 2.5h)
        s = re.sub(r"\b\d+(\.\d+)?(ms|s|m|h)\b", "<DUR>", s)
        # Replace memory tokens (e.g., 50MB, 4.2GB, 1024bytes)
        s = re.sub(r"\b\d+(\.\d+)?(MB|GB|KB|bytes|B)\b", "<MEM>", s)
        # Replace IP addresses
        s = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b", "<IP>", s)
        # Normalize shell command-not-found before generic integer replacement
        s = re.sub(r"(command not found:\s*)\S+", r"\1<CMD>", s)
        s = re.sub(
            r"\b(?:sh|bash|zsh):\s*(?:line\s+\d+:\s*|\d+:\s*)?\S+:\s*command not found",
            "sh: <CMD>: command not found",
            s,
        )
        # Replace integers
        s = re.sub(r"\b\d+\b", "<N>", s)
        # Replace quoted paths / strings
        s = re.sub(r"'[^']*'", "'<S>'", s)
        s = re.sub(r'"[^"]*"', '"<S>"', s)
        s = re.sub(r"(No such file or directory:\s*)\S+", r"\1<PATH>", s)
        return s[:200]

    @staticmethod
    def _resolve_failure_class(ev: TelemetryEvent) -> str:
        raw_fc = ev.metadata.get("failure_class") if isinstance(ev.metadata, dict) else None
        if isinstance(raw_fc, str) and raw_fc.strip():
            fc = raw_fc.strip()
            if fc.startswith(f"{ev.tool}."):
                return fc
            return f"{ev.tool}.{fc}"
        return f"{ev.tool}.exit_{ev.exit_code}" if ev.exit_code else f"{ev.tool}.error"

    def cluster_events(self, events: List[TelemetryEvent]) -> List[FailureCluster]:
        clusters: Dict[str, FailureCluster] = {}
        total_calls = len(events)
        if total_calls == 0:
            return []

        parsed_times = [parse_iso_timestamp(ev.timestamp) for ev in events]
        valid_times = [dt for dt in parsed_times if dt is not None]
        cutoff_24h: Optional[datetime.datetime] = (
            max(valid_times) - datetime.timedelta(hours=24) if valid_times else None
        )

        # Track sequential retries per tool for transient deconvolution
        retry_attempts: Dict[str, int] = {}
        retry_successes: Dict[str, int] = {}
        last_error_for_tool: Dict[str, str] = {}  # tool -> cid

        for ev, ev_dt in zip(events, parsed_times):
            is_err = (ev.status == "error") or (ev.exit_code is not None and ev.exit_code != 0)

            # Check if this event follows a previous error for the same tool (retry deconvolution)
            if ev.tool in last_error_for_tool:
                prev_cid = last_error_for_tool.pop(ev.tool)
                retry_attempts[prev_cid] = retry_attempts.get(prev_cid, 0) + 1
                if not is_err:
                    retry_successes[prev_cid] = retry_successes.get(prev_cid, 0) + 1

            if not is_err:
                continue

            template = self.normalize_template(ev.error_message or f"exit_{ev.exit_code}")
            failure_class = self._resolve_failure_class(ev)

            raw_id = f"{ev.tool}:{failure_class}:{template}"
            cid = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:12]
            last_error_for_tool[ev.tool] = cid

            if cid not in clusters:
                clusters[cid] = FailureCluster(
                    cluster_id=cid,
                    tool=ev.tool,
                    failure_class=failure_class,
                    template=template,
                    occurrences=0,
                    recent_24h_occurrences=0,
                    sample_events=[],
                    baseline_rate=0.0,
                    is_transient=False,
                    transient_retry_rate=0.0,
                )
            c = clusters[cid]
            c.occurrences += 1
            if cutoff_24h is None or ev_dt is None or ev_dt >= cutoff_24h:
                c.recent_24h_occurrences += 1
            if len(c.sample_events) < 5:
                c.sample_events.append(ev.sequence)

        for cid, c in clusters.items():
            c.baseline_rate = c.occurrences / float(total_calls)
            lo, hi = wilson_ci(c.occurrences, total_calls)
            c.wilson_lower = lo
            c.wilson_upper = hi
            attempts = retry_attempts.get(cid, 0)
            if attempts > 0:
                succ = retry_successes.get(cid, 0)
                rate = float(succ) / float(attempts)
                c.transient_retry_rate = rate
                if attempts >= 2 and rate >= 0.5:
                    c.is_transient = True

        # Sort deterministic clusters first, then by occurrence count
        return sorted(clusters.values(), key=lambda x: (x.is_transient, -x.occurrences))
