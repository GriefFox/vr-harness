"""Structured logs, metrics and tamper-evident audit verification."""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .util import now_iso

_LOG_LOCK = threading.Lock()


def structured_log(
    data_dir: str | Path,
    level: str,
    component: str,
    event: str,
    **fields: Any,
) -> dict[str, Any]:
    """Append one JSON-lines structured log record under <data_dir>/logs/."""
    record = {
        "ts": now_iso(),
        "level": str(level).upper(),
        "component": str(component),
        "event": str(event),
        **fields,
    }
    try:
        log_dir = Path(data_dir).expanduser() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        path = log_dir / "harness.jsonl"
        line = json.dumps(record, default=str) + "\n"
        with _LOG_LOCK:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
    except OSError:
        pass
    return record


def read_logs(data_dir: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    path = Path(data_dir).expanduser() / "logs" / "harness.jsonl"
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    out: list[dict[str, Any]] = []
    for line in lines[-max(1, limit) :]:
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


def _parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def collect_metrics(store: Any) -> dict[str, Any]:
    """Aggregate run/stage/agent/PoC metrics from persisted state."""
    runs = store.list_runs()
    run_status: dict[str, int] = {}
    stage_durations_ms: dict[str, list[float]] = {}
    stage_status: dict[str, dict[str, int]] = {}
    for run in runs:
        run_status[run.get("status", "?")] = run_status.get(run.get("status", "?"), 0) + 1
        for stage in run.get("stages") or []:
            name = str(stage.get("name") or "?")
            st = str(stage.get("status") or "?")
            stage_status.setdefault(name, {})
            stage_status[name][st] = stage_status[name].get(st, 0) + 1
            start = _parse_ts(stage.get("started_at"))
            end = _parse_ts(stage.get("finished_at"))
            if start and end:
                stage_durations_ms.setdefault(name, []).append((end - start).total_seconds() * 1000.0)
    stage_duration_summary: dict[str, dict[str, float | int]] = {}
    for name, values in stage_durations_ms.items():
        if not values:
            continue
        stage_duration_summary[name] = {
            "count": len(values),
            "total_ms": round(sum(values), 2),
            "avg_ms": round(sum(values) / len(values), 2),
            "max_ms": round(max(values), 2),
        }
    audits = store.list_audits()
    audit_kinds: dict[str, int] = {}
    tokens_total = 0
    tokens_by_provider: dict[str, int] = {}
    tool_calls = 0
    errors = 0
    for audit in audits:
        kind = str(audit.get("kind") or "?")
        audit_kinds[kind] = audit_kinds.get(kind, 0) + 1
        payload = audit.get("payload") or {}
        if not isinstance(payload, dict):
            continue
        if kind in ("chat.tool", "agent.loop.tool", "chat.subagent"):
            tool_calls += 1
        if kind.endswith(".error") or payload.get("error"):
            errors += 1
        usage = payload.get("usage")
        if kind == "usage.recorded":
            usage = None
        if isinstance(usage, dict):
            tok = usage.get("estimated_tokens") or usage.get("total_tokens") or usage.get("tokens")
            if tok is None and isinstance(usage.get("input_tokens"), (int, float)):
                tok = int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0) or 0)
            if isinstance(tok, (int, float)):
                tokens_total += int(tok)
                prov = str(payload.get("provider") or payload.get("model") or "unknown")
                tokens_by_provider[prov] = tokens_by_provider.get(prov, 0) + int(tok)
        if kind.startswith("agent.") and isinstance(payload.get("usage"), dict):
            pass
    # Artefact outcomes across runs.
    poc_status: dict[str, int] = {}
    cluster_classes: dict[str, int] = {}
    fuzz_crashes = 0
    gates: dict[str, int] = {}
    for run in runs:
        for art in store.list_artefacts(run["id"], kind="poc"):
            data = art.get("data") or {}
            st = str(data.get("status") or "?")
            poc_status[st] = poc_status.get(st, 0) + 1
            if data.get("harness_mode") == "fuzz" or data.get("source") == "fuzz":
                fuzz_crashes += 1
        for art in store.list_artefacts(run["id"], kind="cluster"):
            cls = str((art.get("data") or {}).get("classification") or "?")
            cluster_classes[cls] = cluster_classes.get(cls, 0) + 1
        exp_art = store.get_artefact(run["id"], "exploit")
        if exp_art:
            for gate in (exp_art.get("data") or {}).get("gates") or []:
                st = str(gate.get("status") or "?")
                gates[st] = gates.get(st, 0) + 1
    jobs = store.list_jobs() if hasattr(store, "list_jobs") else []
    job_status: dict[str, int] = {}
    for job in jobs:
        st = str(job.get("status") or "?")
        job_status[st] = job_status.get(st, 0) + 1
    try:
        audit_chain = store.verify_audit_chain()
    except Exception as exc:
        audit_chain = {"valid": False, "error": str(exc)}
    return {
        "generated_at": now_iso(),
        "runs": {"total": len(runs), "by_status": run_status},
        "stages": {"status": stage_status, "durations": stage_duration_summary},
        "events": store.latest_seq(),
        "audits": {"total": len(audits), "by_kind": audit_kinds, "errors": errors, "chain": audit_chain},
        "tokens": {"estimated_total": tokens_total, "by_provider": tokens_by_provider},
        "tool_calls": tool_calls,
        "pocs": {"by_status": poc_status, "fuzz_crashes": fuzz_crashes},
        "clusters": {"by_classification": cluster_classes},
        "gates": gates,
        "jobs": {"total": len(jobs), "by_status": job_status},
    }


def _prom_line(name: str, value: Any, labels: dict[str, Any] | None = None) -> str:
    if labels:
        label_txt = ",".join(
            f'{k}="{str(v).replace(chr(34), "")}"' for k, v in labels.items()
        )
        return f"{name}{{{label_txt}}} {value}"
    return f"{name} {value}"


def prometheus_metrics(metrics: dict[str, Any]) -> str:
    lines: list[str] = []
    runs = metrics.get("runs") or {}
    lines.append(_prom_line("vr_harness_runs_total", runs.get("total", 0)))
    for st, count in sorted((runs.get("by_status") or {}).items()):
        lines.append(_prom_line("vr_harness_runs", count, {"status": st}))
    lines.append(_prom_line("vr_harness_events_total", metrics.get("events", 0)))
    aud = metrics.get("audits") or {}
    lines.append(_prom_line("vr_harness_audits_total", aud.get("total", 0)))
    lines.append(_prom_line("vr_harness_audit_errors_total", aud.get("errors", 0)))
    lines.append(_prom_line("vr_harness_tool_calls_total", metrics.get("tool_calls", 0)))
    lines.append(_prom_line("vr_harness_tokens_estimated_total", (metrics.get("tokens") or {}).get("estimated_total", 0)))
    for name, info in sorted((metrics.get("stages") or {}).get("durations", {}).items()):
        lines.append(_prom_line("vr_harness_stage_duration_avg_ms", info.get("avg_ms", 0), {"stage": name}))
        lines.append(_prom_line("vr_harness_stage_duration_max_ms", info.get("max_ms", 0), {"stage": name}))
    for st, count in sorted((metrics.get("pocs") or {}).get("by_status", {}).items()):
        lines.append(_prom_line("vr_harness_pocs", count, {"status": st}))
    lines.append(_prom_line("vr_harness_fuzz_crashes_total", (metrics.get("pocs") or {}).get("fuzz_crashes", 0)))
    for cls, count in sorted((metrics.get("clusters") or {}).get("by_classification", {}).items()):
        lines.append(_prom_line("vr_harness_clusters", count, {"classification": cls}))
    for status, count in sorted((metrics.get("gates") or {}).items()):
        lines.append(_prom_line("vr_harness_gates", count, {"status": status}))
    for status, count in sorted((metrics.get("jobs") or {}).get("by_status", {}).items()):
        lines.append(_prom_line("vr_harness_jobs", count, {"status": status}))
    return "\n".join(lines) + "\n"
