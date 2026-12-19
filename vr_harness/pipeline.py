from __future__ import annotations

import copy
import json
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from . import STAGES
from .agent import Agent
from .analysis import analyze_slice, build_vocab, merge_vocab, normalize_vocab
from .chain import build_chains, verify_chain, verify_chains
from .analysis.vocab import save_target_vocab
from .exploit import _run_lab_command, add_intervention, build_exploit, update_gate
from .fuzz import ingest_fuzz_crashes, run_fuzz_campaign
from .gitdiff import changed_functions_from_graph, git_changed_context
from .graph import GraphDB
from .poc import (
    minimize_poc_reproducer,
    rerun_poc_validation,
    run_poc,
    run_poc_matrix,
    store_cluster_seed,
)
from .recon import Recon, run_recon
from .store import Store
from .trace import analyze_trace
from .triage import VALID_CLASSIFICATIONS, apply_agent_review, triage_findings
from .util import now_iso


class PipelineError(RuntimeError):
    pass


class PipelineCancelled(PipelineError):
    pass


def _tool_schema(
    name: str,
    description: str,
    properties: dict[str, Any] | None = None,
    required: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties or {},
                "required": required or [],
            },
        },
    }


STAGE_ARTEFACT_KINDS: dict[str, tuple[str, ...]] = {
    "graph": ("graph.stats", "changed"),
    "recon": ("recon",),
    "slicing": ("slices",),
    "analysis": ("finding", "vocabulary"),
    "triage": ("cluster", "triage.summary"),
    "poc": ("poc",),
    "chain": ("chain", "chain.summary"),
    "exploit": ("exploit",),
}


def new_run_id() -> str:
    stamp = now_iso().replace("-", "").replace(":", "").replace("+", "Z")
    return f"run_{stamp}_{secrets.token_hex(3)}"


def _sanitize_config(config: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(config)
    if "api_key" in out:
        out["api_key"] = None

    def _stringify_paths(value: Any) -> Any:
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, dict):
            return {k: _stringify_paths(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_stringify_paths(v) for v in value]
        return value

    return _stringify_paths(out)


def _stage_entry(name: str, status: str = "pending") -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "started_at": None,
        "finished_at": None,
        "summary": None,
        "error": None,
    }


def _max_finding_number(findings: list[dict[str, Any]]) -> int:
    max_n = 0
    for f in findings:
        m = re.match(r"f-(\d+)$", str(f.get("id", "")))
        if m:
            max_n = max(max_n, int(m.group(1)))
    return max_n


AGENT_SYSTEM = (
    "You are part of a vulnerability research harness. The deterministic core "
    "(code graph, taint, lenses) produces candidates; your job is to add "
    "judgement and target-specific knowledge, not to invent findings without "
    "evidence. Always answer with a single strict JSON object and no prose."
)


class Pipeline:
    def __init__(
        self,
        store: Store,
        config: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        deadline: float | None = None,
        cancel_events: dict[str, threading.Event] | None = None,
        approval_handler: Any = None,
    ):
        self.store = store
        self.config = config
        self.cancel_event = cancel_event
        self.deadline = deadline
        self.cancel_events = cancel_events
        self.approval_handler = approval_handler

    def _resolve_target_config(self, run: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
        return config or run.get("config") or self.config

    # ------------------------------------------------------------- lifecycle
    def start_run(
        self,
        target: str | Path,
        *,
        from_stage: str = "graph",
        hypotheses: dict[str, str] | None = None,
        slice_ids: list[str] | None = None,
        max_slices: int | None = None,
        findings: list[dict[str, Any]] | None = None,
        artefacts: list[dict[str, Any]] | None = None,
        weights: dict[str, Any] | None = None,
        changed_only: bool = False,
        git_base: str | None = None,
        auto: bool = False,
        agent_enabled: bool | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        target_path = Path(target).expanduser().resolve()
        if not target_path.exists() or not target_path.is_dir():
            raise PipelineError(f"target directory not found: {target_path}")
        if from_stage not in STAGES:
            raise PipelineError(f"unknown stage: {from_stage} (expected one of {', '.join(STAGES)})")
        from_idx = STAGES.index(from_stage)
        stages = []
        for i, name in enumerate(STAGES):
            stages.append(_stage_entry(name, "skipped" if i < from_idx else "pending"))
        run_id = str(run_id) if run_id else new_run_id()
        if self.cancel_events is not None and self.cancel_event is not None:
            self.cancel_events[run_id] = self.cancel_event
        stored_config = _sanitize_config(self.config)
        if agent_enabled is not None:
            stored_config.setdefault("agent", {})["enabled"] = bool(agent_enabled)
        run = self.store.create_run(run_id, str(target_path), stored_config, stages)
        self.store.append_event(
            run_id,
            "run.created",
            {"target": str(target_path), "from_stage": from_stage, "stages": STAGES},
        )
        self.store.append_audit(
            run_id,
            "pipeline",
            "run.started",
            {"target": str(target_path), "from_stage": from_stage, "auto": auto},
        )
        options: dict[str, Any] = {}
        if hypotheses:
            options["hypotheses"] = hypotheses
        if slice_ids:
            options["slice_ids"] = slice_ids
        if max_slices is not None:
            options["max_slices"] = int(max_slices)
        if weights:
            options["weights"] = weights
        if changed_only:
            options["changed_only"] = True
        if git_base:
            options["git_base"] = git_base
        if options:
            self.store.put_artefact(
                run_id, "system", "run.options", "options", options, emit_event=False
            )
        if findings:
            for finding in findings:
                self.inject_finding(run_id, finding)
        if artefacts:
            for item in artefacts:
                if not isinstance(item, dict):
                    raise PipelineError("each injected artefact must be a JSON object")
                kind = item.get("kind")
                if not kind:
                    raise PipelineError("injected artefact requires 'kind'")
                data = item.get("data")
                if not isinstance(data, dict):
                    data = {
                        k: v
                        for k, v in item.items()
                        if k not in ("kind", "stage", "artefact_id")
                    }
                self.inject_artefact(
                    run_id,
                    str(kind),
                    data,
                    stage=item.get("stage"),
                    artefact_id=item.get("artefact_id") or item.get("id"),
                )
        return self._advance(run, auto=auto)

    def _next_pending(self, run: dict[str, Any]) -> dict[str, Any] | None:
        for stage in run["stages"]:
            if stage["status"] == "pending":
                return stage
        return None

    def _has_pending_after(self, run: dict[str, Any], stage_name: str) -> bool:
        idx = next(i for i, s in enumerate(run["stages"]) if s["name"] == stage_name)
        return any(s["status"] == "pending" for s in run["stages"][idx + 1 :])

    def _checkpoints_enabled(self, run: dict[str, Any]) -> bool:
        return bool((run.get("config") or {}).get("checkpoints", True))

    def _stop_reason(self) -> str | None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            return "cancelled"
        if self.deadline is not None and time.time() > self.deadline:
            return "timeout"
        return None

    def _check_stopped(self, run_id: str, stage_name: str | None = None) -> None:
        reason = self._stop_reason()
        if reason:
            raise PipelineCancelled(
                f"run {run_id} stopped ({reason})"
                + (f" during stage {stage_name}" if stage_name else "")
            )

    def _finalize_stopped(
        self, run: dict[str, Any], reason: str, stage_name: str | None = None
    ) -> dict[str, Any]:
        run_id = run["id"]
        for item in run["stages"]:
            if item["status"] in ("running", "awaiting_checkpoint"):
                item["status"] = "cancelled" if reason == "cancelled" else "failed"
                item["finished_at"] = item["finished_at"] or now_iso()
                if reason == "timeout":
                    item["error"] = item.get("error") or "run timeout exceeded"
        run["status"] = "cancelled" if reason == "cancelled" else "failed"
        run["current_stage"] = stage_name or run.get("current_stage")
        self.store.save_run(run)
        event_type = "run.cancelled" if reason == "cancelled" else "run.failed"
        self.store.append_event(
            run_id,
            event_type,
            {"stage": stage_name, "reason": reason, "status": run["status"]},
        )
        self.store.append_audit(
            run_id,
            stage_name or "pipeline",
            f"run.{reason}",
            {"run_id": run_id, "stage": stage_name, "reason": reason},
        )
        return self.store.get_run(run_id) or run

    def cancel_run(self, run_id: str, reason: str = "cancelled by request") -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        if self.cancel_event is not None:
            self.cancel_event.set()
        if run["status"] in ("completed", "cancelled"):
            return run
        result = self._finalize_stopped(run, "cancelled", run.get("current_stage"))
        self.store.append_audit(run_id, "researcher", "run.cancel", {"reason": reason})
        return result

    def rerun_stage(
        self,
        run_id: str,
        stage: str,
        *,
        auto: bool = True,
        clear_downstream: bool = True,
        keep_artefacts: bool = False,
    ) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        if stage not in STAGES:
            raise PipelineError(
                f"unknown stage: {stage} (expected one of {', '.join(STAGES)})"
            )
        idx = STAGES.index(stage)
        for i, item in enumerate(run["stages"]):
            if i < idx:
                continue
            if i == idx or clear_downstream:
                item["status"] = "pending"
                item["started_at"] = None
                item["finished_at"] = None
                item["summary"] = None
                item["error"] = None
        if clear_downstream:
            for sname in STAGES[idx:]:
                if keep_artefacts:
                    break
                for kind in STAGE_ARTEFACT_KINDS.get(sname, ()):
                    for art in self.store.list_artefacts(run_id, kind=kind):
                        if kind == "finding" and art["data"].get("source") == "researcher":
                            continue
                        self.store.delete_artefact(run_id, art["id"])
        run["status"] = "running" if auto else "awaiting_checkpoint"
        run["current_stage"] = stage
        self.store.save_run(run)
        self.store.append_event(
            run_id, "stage.rerun", {"stage": stage, "clear_downstream": clear_downstream}
        )
        self.store.append_audit(
            run_id,
            "researcher",
            "stage.rerun",
            {"stage": stage, "auto": auto, "clear_downstream": clear_downstream},
        )
        return self._advance(run, auto=auto)

    def rerun_poc(
        self,
        run_id: str,
        *,
        poc_id: str | None = None,
        cluster_id: str | None = None,
        compile_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        config = run.get("config") or self.config
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        clusters = {a["id"]: a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")}
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        selected: list[dict[str, Any]] = []
        if poc_id:
            match = next((p for p in pocs if p.get("id") == poc_id), None)
            if not match:
                cluster_id = cluster_id or (poc_id[4:] if poc_id.startswith("poc-") else None)
                if not cluster_id:
                    raise PipelineError(f"poc not found: {poc_id}")
            else:
                selected.append(match)
        if not selected:
            target_cid = cluster_id
            if not target_cid:
                raise PipelineError("poc_id or cluster_id is required")
            match = next((p for p in pocs if p.get("cluster_id") == target_cid), None)
            if not match:
                cluster = clusters.get(target_cid)
                if not cluster:
                    raise PipelineError(f"cluster not found: {target_cid}")
                graph = None
                graph_db = self._graph_db_path(run_id)
                type_map = None
                try:
                    if graph_db.exists():
                        graph = GraphDB(graph_db)
                        type_map = {t["name"]: t for t in graph.list_types()}
                        if compile_meta is None:
                            compile_meta = (graph.stats().get("compile_commands") or None)
                    poc = run_poc(
                        cluster,
                        findings,
                        target_root=run["target"],
                        config=config,
                        run_dir=self.store.run_dir(run_id),
                        run_id=run_id,
                        graph=graph,
                        type_map=type_map,
                        compile_meta=compile_meta,
                    )
                finally:
                    if graph is not None:
                        graph.close()
                self.store.put_artefact(run_id, "poc", "poc", poc["id"], poc)
                self.store.append_audit(
                    run_id,
                    "poc",
                    "poc.rerun",
                    {"poc_id": poc["id"], "cluster_id": poc["cluster_id"], "status": poc["status"]},
                )
                return {"pocs": [poc], "count": 1}
            selected.append(match)
        graph = None
        if compile_meta is None:
            graph = GraphDB(self._graph_db_path(run_id)) if self._graph_db_path(run_id).exists() else None
            if graph is not None:
                compile_meta = graph.stats().get("compile_commands") or None
        updated_list: list[dict[str, Any]] = []
        try:
            for poc in selected:
                cluster = clusters.get(str(poc.get("cluster_id")))
                if not cluster:
                    raise PipelineError(f"cluster not found for poc {poc.get('id')}")
                updated = rerun_poc_validation(
                    poc,
                    cluster,
                    target_root=run["target"],
                    config=config,
                    run_id=run_id,
                    findings=findings,
                    compile_meta=compile_meta,
                )
                try:
                    updated["seed"] = store_cluster_seed(
                        self.store.run_dir(run_id), cluster, updated, config=config
                    )
                except Exception:
                    pass
                self.store.put_artefact(run_id, "poc", "poc", updated["id"], updated)
                self.store.append_audit(
                    run_id,
                    "poc",
                    "poc.rerun",
                    {
                        "poc_id": updated["id"],
                        "cluster_id": updated.get("cluster_id"),
                        "status": updated.get("status"),
                        "validated": updated.get("validated"),
                        "deterministic": updated.get("deterministic"),
                        "measurement": updated.get("measurement"),
                    },
                )
                updated_list.append(updated)
        finally:
            if graph is not None:
                graph.close()
        return {"pocs": updated_list, "count": len(updated_list)}

    def _advance(self, run: dict[str, Any], *, auto: bool = False) -> dict[str, Any]:
        while True:
            reason = self._stop_reason()
            if reason:
                return self._finalize_stopped(
                    run, reason, run.get("current_stage")
                )
            stage = self._next_pending(run)
            if stage is None:
                run["status"] = "completed"
                run["current_stage"] = None
                self.store.save_run(run)
                self.store.append_event(
                    run["id"], "run.completed", {"status": "completed", "stages": run["stages"]}
                )
                self.store.append_audit(
                    run["id"], "pipeline", "run.completed", {"status": "completed"}
                )
                return self.store.get_run(run["id"]) or run

            name = stage["name"]
            stage["status"] = "running"
            stage["started_at"] = now_iso()
            run["status"] = "running"
            run["current_stage"] = name
            self.store.save_run(run)
            self.store.append_event(
                run["id"], "stage.started", {"stage": name, "status": "running"}
            )
            try:
                summary = self._run_stage(run, name)
            except PipelineCancelled:
                return self._finalize_stopped(
                    run, self._stop_reason() or "cancelled", name
                )
            except Exception as exc:
                stage["status"] = "failed"
                stage["error"] = str(exc)
                stage["finished_at"] = now_iso()
                run["status"] = "failed"
                self.store.save_run(run)
                self.store.append_event(
                    run["id"], "stage.failed", {"stage": name, "error": str(exc)}
                )
                self.store.append_event(
                    run["id"], "run.failed", {"stage": name, "error": str(exc)}
                )
                self.store.append_audit(
                    run["id"], name, "stage.failed", {"error": str(exc)}
                )
                return self.store.get_run(run["id"]) or run

            stop_reason = self._stop_reason()
            if stop_reason:
                stage["summary"] = summary
                return self._finalize_stopped(run, stop_reason, name)
            stage["summary"] = summary
            stage["finished_at"] = now_iso()
            self.store.append_audit(
                run["id"], name, "stage.completed", {"summary": summary}
            )
            if (
                not auto
                and self._checkpoints_enabled(run)
                and self._has_pending_after(run, name)
            ):
                stage["status"] = "awaiting_checkpoint"
                run["status"] = "awaiting_checkpoint"
                run["current_stage"] = name
                self.store.save_run(run)
                self.store.append_event(
                    run["id"],
                    "stage.finished",
                    {"stage": name, "status": "awaiting_checkpoint", "summary": summary},
                )
                self.store.append_event(
                    run["id"],
                    "checkpoint.requested",
                    {
                        "stage": name,
                        "next_stages": [
                            s["name"]
                            for s in run["stages"]
                            if s["status"] == "pending"
                        ],
                    },
                )
                return self.store.get_run(run["id"]) or run
            stage["status"] = "done"
            self.store.save_run(run)
            self.store.append_event(
                run["id"],
                "stage.finished",
                {"stage": name, "status": "done", "summary": summary},
            )

    def resume_run(
        self,
        run_id: str,
        *,
        action: str = "approve",
        note: str = "",
        auto: bool = False,
        activate_gate: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        if action not in ("approve", "reject"):
            raise PipelineError("action must be 'approve' or 'reject'")
        if run["status"] != "awaiting_checkpoint":
            raise PipelineError(
                f"run {run_id} is not awaiting a checkpoint (status={run['status']})"
            )
        current = next(
            (s for s in run["stages"] if s["status"] == "awaiting_checkpoint"), None
        )
        if not current:
            raise PipelineError(f"run {run_id} has no stage awaiting checkpoint")
        if action == "reject":
            current["status"] = "rejected"
            current["finished_at"] = now_iso()
            run["status"] = "rejected"
            if note:
                run["notes"] = (run.get("notes") or "") + "\n" + note
            self.store.save_run(run)
            self.store.append_event(
                run_id,
                "checkpoint.resolved",
                {"stage": current["name"], "action": "reject", "note": note},
            )
            self.store.append_event(run_id, "run.rejected", {"stage": current["name"]})
            self.store.append_audit(
                run_id, current["name"], "checkpoint.rejected", {"note": note}
            )
            return self.store.get_run(run_id) or run

        current["status"] = "done"
        if note:
            run["notes"] = (run.get("notes") or "") + "\n" + note
            run["notes"] = run["notes"].strip()
        self.store.save_run(run)
        self.store.append_event(
            run_id,
            "checkpoint.resolved",
            {"stage": current["name"], "action": "approve", "note": note},
        )
        self.store.append_audit(
            run_id, current["name"], "checkpoint.approved", {"note": note}
        )
        if activate_gate:
            self.update_gate(
                run_id,
                activate_gate.get("gate_id", ""),
                activate_gate.get("status", "passed"),
                activate_gate.get("evidence", ""),
                actor=activate_gate.get("actor", "researcher"),
            )
        return self._advance(run, auto=auto)

    # -------------------------------------------------------- finding inject
    def inject_finding(self, run_id: str, finding: dict[str, Any]) -> dict[str, Any]:
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        if not isinstance(finding, dict):
            raise PipelineError("finding must be a JSON object")
        title = str(finding.get("title") or "").strip()
        if not title:
            raise PipelineError("finding.title is required")
        existing = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        existing_ids = {f.get("id") for f in existing}
        fid = str(finding.get("id") or "").strip()
        if not fid or fid in existing_ids:
            fid = f"f-{_max_finding_number(existing) + 1:03d}"
        data = {
            "id": fid,
            "slice_id": finding.get("slice_id") or "researcher",
            "entry": finding.get("entry") or "",
            "lens": finding.get("lens") or "researcher",
            "kind": finding.get("kind") or "researcher",
            "title": title,
            "cwe": finding.get("cwe") or "",
            "file": finding.get("file") or "",
            "function": finding.get("function") or "",
            "function_id": finding.get("function_id"),
            "line": int(finding.get("line") or 0),
            "field_name": finding.get("field_name"),
            "field_expr": finding.get("field_expr"),
            "sink": finding.get("sink"),
            "evidence": finding.get("evidence") or title,
            "reachable": bool(finding.get("reachable", True)),
            "confidence": float(finding.get("confidence", 0.7)),
            "details": finding.get("details") or {},
            "source": "researcher",
        }
        self.store.put_artefact(run_id, "researcher", "finding", fid, data)
        self.store.append_audit(run_id, "researcher", "finding.injected", data)
        return data

    # ------------------------------------------------------ artefact inject
    _ARTEFACT_STAGE = {
        "finding": "analysis",
        "cluster": "triage",
        "poc": "poc",
        "chain": "chain",
        "chain.summary": "chain",
        "exploit": "exploit",
        "slices": "slicing",
        "recon": "recon",
        "vocabulary": "analysis",
        "triage.summary": "triage",
        "graph.stats": "graph",
        "changed": "graph",
        "run.options": "system",
        "options": "system",
    }
    _SINGLETON_ARTEFACTS = {
        "slices": "slices",
        "recon": "recon",
        "exploit": "exploit",
        "vocabulary": "vocabulary",
        "triage.summary": "triage",
        "chain.summary": "chains",
        "graph.stats": "graph",
        "run.options": "options",
        "options": "options",
    }

    def inject_artefact(
        self,
        run_id: str,
        kind: str,
        data: dict[str, Any],
        *,
        stage: str | None = None,
        artefact_id: str | None = None,
    ) -> dict[str, Any]:
        """Upsert an arbitrary artefact so runs can enter any stage with prior state."""
        run = self.store.get_run(run_id)
        if not run:
            raise PipelineError(f"run not found: {run_id}")
        if not isinstance(data, dict):
            raise PipelineError("artefact data must be a JSON object")
        kind = str(kind or "").strip()
        if not kind:
            raise PipelineError("artefact kind is required")
        if kind == "finding":
            finding = self.inject_finding(run_id, data)
            art = self.store.get_artefact(run_id, finding["id"])
            return art or {
                "run_id": run_id,
                "stage": "researcher",
                "kind": "finding",
                "id": finding["id"],
                "data": finding,
                "created_at": now_iso(),
            }
        data = copy.deepcopy(data)
        existing = self.store.list_artefacts(run_id, kind=kind)
        existing_ids = {a["id"] for a in existing}

        def next_id(prefix: str, width: int = 3) -> str:
            n = 1
            for eid in existing_ids:
                m = re.match(rf"^{re.escape(prefix)}-(\d+)$", str(eid))
                if m:
                    n = max(n, int(m.group(1)) + 1)
            return f"{prefix}-{n:0{width}d}"

        aid = str(artefact_id or data.get("id") or "").strip()
        if kind in self._SINGLETON_ARTEFACTS:
            aid = self._SINGLETON_ARTEFACTS[kind]
        elif not aid:
            if kind == "cluster":
                aid = next_id("c")
            elif kind == "poc":
                cid = str(data.get("cluster_id") or "")
                aid = f"poc-{cid}" if cid else next_id("poc")
            elif kind == "chain":
                aid = next_id("chain")
            else:
                aid = next_id(kind)

        if kind == "cluster":
            data["id"] = aid
            data.setdefault("classification", "real")
            data.setdefault("rationale", "injected via artefact endpoint")
            data.setdefault("finding_ids", [])
            data.setdefault("fields", [])
            data.setdefault("functions", [])
            data.setdefault("function_ids", [])
            data.setdefault("files", [])
            data.setdefault("slice_ids", [])
            data.setdefault("entries", [])
            data.setdefault("reachable", True)
            data.setdefault("kinds", [])
            data.setdefault("lenses", [])
            data["finding_count"] = len(data.get("finding_ids") or [])
            data.setdefault("size", data["finding_count"] or 1)
            data.setdefault("score", 0.0)
            data.setdefault("reviewed_by", "researcher")
        elif kind == "poc":
            cid = str(data.get("cluster_id") or "")
            if not cid and aid.startswith("poc-"):
                cid = aid[len("poc-") :]
            if not cid:
                raise PipelineError("poc artefact requires cluster_id")
            data["cluster_id"] = cid
            data.setdefault("id", aid)
            data["id"] = aid
            data.setdefault("status", "planned")
            data.setdefault(
                "validated", str(data.get("status")) == "confirmed"
            )
            data.setdefault("command", None)
            data.setdefault("command_template", None)
            data.setdefault("returncode", None)
            data.setdefault("output_excerpt", "")
            data.setdefault("measurement", {})
            data.setdefault("harness_path", None)
            data.setdefault("target_root", run["target"])
            data.setdefault("created_at", now_iso())
        elif kind == "chain":
            data["id"] = aid
            data.setdefault("cluster_ids", [])
            data.setdefault("poc_ids", [])
            data.setdefault("status", "planned")
            data.setdefault("strategy", "sequential-primitives")
            data.setdefault("primitives", [])
            data.setdefault("preconditions", [])
            data.setdefault("composition", [])
            data.setdefault("phases", [])
            if "payload_plan" not in data:
                data["payload_plan"] = {
                    "strategy": data["strategy"],
                    "phases": data["phases"],
                    "constraints": [],
                    "checks": [],
                }
            data.setdefault("created_at", now_iso())
        elif kind == "slices":
            if not isinstance(data.get("selected"), list):
                if isinstance(data.get("slices"), list):
                    data["selected"] = data["slices"]
                elif data.get("id"):
                    data["selected"] = [data]
                else:
                    data["selected"] = []
            data.setdefault("all_count", len(data["selected"]))
        elif kind == "recon":
            for key in ("components", "entries", "slices"):
                data.setdefault(key, [])
            if not isinstance(data.get("slices"), list):
                data["slices"] = []
        elif kind == "exploit":
            data.setdefault("id", "exploit")
            data.setdefault("gates", [])
            data.setdefault("chains", [])
            data.setdefault("interventions", [])
            data.setdefault("status", "in_progress")
            data.setdefault("created_at", now_iso())
        else:
            if aid and kind not in self._SINGLETON_ARTEFACTS:
                data.setdefault("id", aid)

        chosen_stage = str(stage or self._ARTEFACT_STAGE.get(kind) or "researcher")
        self.store.put_artefact(run_id, chosen_stage, kind, aid, data)
        self.store.append_event(
            run_id,
            "artefact.injected",
            {"id": aid, "kind": kind, "stage": chosen_stage},
        )
        self.store.append_audit(
            run_id,
            chosen_stage,
            "artefact.injected",
            {"id": aid, "kind": kind, "stage": chosen_stage},
        )
        art = self.store.get_artefact(run_id, aid)
        if not art:
            raise PipelineError(f"failed to store artefact {aid}")
        return art

    # ----------------------------------------------------------- gate edits
    def update_gate(
        self,
        run_id: str,
        gate_id: str,
        status: str,
        evidence: str | None,
        *,
        actor: str = "researcher",
    ) -> dict[str, Any]:
        art = self.store.get_artefact(run_id, "exploit")
        if not art:
            raise PipelineError(f"run {run_id} has no exploit artefact yet")
        exploit = update_gate(art["data"], gate_id, status, evidence, actor=actor)
        self.store.put_artefact(run_id, "exploit", "exploit", "exploit", exploit)
        try:
            state_path = self.store.run_dir(run_id) / "exploit" / "exploit_state.json"
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(
                json.dumps(exploit, indent=2, default=str) + "\n", encoding="utf-8"
            )
        except OSError:
            pass
        self.store.append_audit(
            run_id,
            "exploit",
            "gate.updated",
            {"gate_id": gate_id, "status": status, "evidence": evidence, "actor": actor},
        )
        return exploit

    def add_intervention(self, run_id: str, note: str, actor: str = "researcher") -> dict[str, Any]:
        art = self.store.get_artefact(run_id, "exploit")
        if not art:
            raise PipelineError(f"run {run_id} has no exploit artefact yet")
        exploit = add_intervention(art["data"], note, actor=actor)
        self.store.put_artefact(run_id, "exploit", "exploit", "exploit", exploit)
        self.store.append_audit(run_id, "exploit", "intervention.added", {"note": note, "actor": actor})
        return exploit

    # ---------------------------------------------------------- stage logic
    def _run_stage(self, run: dict[str, Any], stage: str) -> dict[str, Any]:
        # Always use latest run config from the passed run dict.
        if stage == "graph":
            return self._stage_graph(run)
        if stage == "recon":
            return self._stage_recon(run)
        if stage == "slicing":
            return self._stage_slicing(run)
        if stage == "analysis":
            return self._stage_analysis(run)
        if stage == "triage":
            return self._stage_triage(run)
        if stage == "poc":
            return self._stage_poc(run)
        if stage == "chain":
            return self._stage_chain(run)
        if stage == "exploit":
            return self._stage_exploit(run)
        raise PipelineError(f"unknown stage: {stage}")

    def _graph_db_path(self, run_id: str) -> Path:
        return self.store.run_dir(run_id) / "graph.db"

    def _stage_graph(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        db_path = self._graph_db_path(run_id)
        if db_path.exists():
            db_path.unlink()
        config = run.get("config") or self.config
        graph = GraphDB.build(run["target"], db_path, config=config)
        stats = graph.stats()
        options_art = self.store.get_artefact(run_id, "options")
        options = options_art["data"] if options_art else {}
        graph_cfg = config.get("graph", {}) if isinstance(config, dict) else {}
        changed_info: dict[str, Any] | None = None
        if options.get("changed_only") or graph_cfg.get("changed_only"):
            base = options.get("git_base") or graph_cfg.get("git_base")
            try:
                ctx = git_changed_context(
                    run["target"],
                    base=base,
                    include_working=bool(graph_cfg.get("git_include_working", True)),
                )
                changed_fns = changed_functions_from_graph(graph, ctx)
                ctx["changed_functions"] = changed_fns
                ctx["changed_function_ids"] = [fn["id"] for fn in changed_fns]
                changed_info = ctx
            except Exception as exc:
                changed_info = {"error": str(exc), "changed_function_ids": [], "changed_functions": []}
            self.store.put_artefact(run_id, "graph", "changed", "changed", changed_info, emit_event=False)
        graph.close()
        data = {"db_path": str(db_path), **stats}
        self.store.put_artefact(run_id, "graph", "graph.stats", "graph", data, emit_event=False)
        self.store.append_event(run_id, "graph.indexed", stats)
        summary = {
            "files": stats["files"],
            "functions": stats["functions"],
            "types": stats["types"],
            "edges": stats["edges"],
            "synthetic_edges": stats["synthetic_edges"],
        }
        if stats.get("languages"):
            summary["languages"] = stats["languages"]
        if stats.get("cache_hits") or stats.get("cache_misses"):
            summary["cache_hits"] = stats.get("cache_hits", 0)
            summary["cache_misses"] = stats.get("cache_misses", 0)
        if changed_info is not None:
            summary["changed_files"] = len(changed_info.get("changed_files") or [])
            summary["changed_functions"] = len(changed_info.get("changed_function_ids") or [])
            if changed_info.get("error"):
                summary["changed_error"] = changed_info["error"]
        return summary

    def _require_artefact(self, run_id: str, artefact_id: str, hint: str) -> dict[str, Any]:
        art = self.store.get_artefact(run_id, artefact_id)
        if not art:
            raise PipelineError(f"missing prerequisite artefact '{artefact_id}': {hint}")
        return art["data"]

    def _stage_recon(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        db_path = self._graph_db_path(run_id)
        if not db_path.exists():
            raise PipelineError(
                "graph database not found; run the graph stage first or start from 'graph'"
            )
        options_art = self.store.get_artefact(run_id, "options")
        options = options_art["data"] if options_art else {}
        graph = GraphDB(db_path)
        try:
            recon = run_recon(
                graph,
                config=run.get("config") or self.config,
                options=options,
            )
        finally:
            graph.close()
        self.store.put_artefact(run_id, "recon", "recon", "recon", recon)
        attack = (recon.get("threat_model") or {}).get("attack_surface") or {}
        return {
            "components": len(recon["components"]),
            "entries": len(recon["entries"]),
            "slices": len(recon["slices"]),
            "exported_functions": attack.get("exported_count", 0),
            "network_hinted_slices": attack.get("network_entry_count", 0),
            "top_slice": (
                {
                    "id": recon["slices"][0]["id"],
                    "entry": recon["slices"][0]["entry"],
                    "score": recon["slices"][0]["score"],
                    "entry_kind": recon["slices"][0].get("entry_kind"),
                    "network_input_hint": recon["slices"][0].get("network_input_hint"),
                    "researcher_weight": recon["slices"][0].get("researcher_weight"),
                }
                if recon["slices"]
                else None
            ),
        }

    def _stage_slicing(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        recon = self._require_artefact(run_id, "recon", "run recon first")
        all_slices: list[dict[str, Any]] = copy.deepcopy(recon.get("slices") or [])
        options_art = self.store.get_artefact(run_id, "options")
        options = options_art["data"] if options_art else {}
        hypotheses: dict[str, str] = dict(options.get("hypotheses") or {})

        # Agent proposes slice hypotheses (bounded context: top 20 slices only).
        agent = Agent(run.get("config") or self.config, self.store, run_id, stage="slicing")
        agent_hypotheses: dict[str, str] = {}
        if agent.available() and all_slices:
            top = [
                {
                    "slice_id": s["id"],
                    "rank": s["rank"],
                    "entry": s["entry"],
                    "file": s["entry_file"],
                    "component": s["component"],
                    "function_count": s["function_count"],
                    "files": (s.get("files") or [])[:15],
                    "score": s["score"],
                    "entry_kind": s.get("entry_kind"),
                    "network_input_hint": s.get("network_input_hint"),
                    "protocol_hints": s.get("protocol_hints") or [],
                    "callers": (s.get("callers") or [])[:3],
                    "researcher_weight": s.get("researcher_weight"),
                }
                for s in all_slices[:20]
            ]
            prompt = json.dumps(
                {
                    "task": "Propose one focused investigation hypothesis per slice. Each slice is a bounded entry point and its reachable working set.",
                    "slices": top,
                    "response_format": {
                        "hypotheses": [
                            {"slice_id": "s-001", "hypothesis": "short hypothesis"}
                        ]
                    },
                },
                indent=2,
            )
            resp = agent.complete_json(
                "slicing",
                AGENT_SYSTEM
                + " For this stage, propose concise, testable hypotheses about how attacker-controlled data may reach dangerous operations.",
                prompt,
                purpose="slice_hypotheses",
            )
            if isinstance(resp, dict) and isinstance(resp.get("hypotheses"), list):
                valid_ids = {s["id"] for s in all_slices}
                for item in resp["hypotheses"]:
                    if (
                        isinstance(item, dict)
                        and item.get("slice_id") in valid_ids
                        and isinstance(item.get("hypothesis"), str)
                        and item["hypothesis"].strip()
                    ):
                        agent_hypotheses[item["slice_id"]] = item["hypothesis"].strip()[:500]
                self.store.append_audit(
                    run_id,
                    "slicing",
                    "agent.hypotheses",
                    {"hypotheses": agent_hypotheses},
                )

        selected = []
        slice_filter = set(options.get("slice_ids") or [])
        max_slices = options.get("max_slices")
        if max_slices is None:
            max_slices = (run.get("config") or {}).get("analysis", {}).get("max_slices", 50)
        for s in all_slices:
            if slice_filter and s["id"] not in slice_filter:
                continue
            if s["id"] in agent_hypotheses:
                s["hypothesis"] = agent_hypotheses[s["id"]]
                s["hypothesis_source"] = "agent"
            if s["id"] in hypotheses:
                s["hypothesis"] = hypotheses[s["id"]]
                s["hypothesis_source"] = "researcher"
            elif s["entry"] in hypotheses:
                s["hypothesis"] = hypotheses[s["entry"]]
                s["hypothesis_source"] = "researcher"
            if not s.get("hypothesis"):
                s["hypothesis"] = (
                    f"Audit attacker-controlled input reaching {s['entry']} and trace it to dangerous sinks."
                )
                s["hypothesis_source"] = s.get("hypothesis_source") or "default"
            selected.append(s)
        try:
            max_slices = int(max_slices)
        except (TypeError, ValueError):
            max_slices = 50
        if max_slices > 0:
            selected = selected[:max_slices]
        top_hypothesis = hypotheses.get("__top__")
        if top_hypothesis and selected:
            selected[0]["hypothesis"] = top_hypothesis
            selected[0]["hypothesis_source"] = "researcher"

        # Recon slices are compact on large trees; hydrate reachable function
        # and file lists only for the selected slices.
        if any("function_ids" not in s for s in selected):
            db_path = self._graph_db_path(run_id)
            if not db_path.exists():
                raise PipelineError(
                    "graph database not found; run the graph stage first to hydrate slices"
                )
            graph = GraphDB(db_path)
            try:
                recon_svc = Recon(graph)
                for s in selected:
                    if "function_ids" not in s:
                        recon_svc.hydrate_slice(s)
            finally:
                graph.close()

        changed_art = self.store.get_artefact(run_id, "changed")
        changed_only = bool(options.get("changed_only") or ((run.get("config") or {}).get("graph") or {}).get("changed_only"))
        if changed_only and changed_art:
            changed_ids = set(changed_art["data"].get("changed_function_ids") or [])
            filtered_slices = []
            for s in selected:
                ids = [fid for fid in (s.get("function_ids") or []) if fid in changed_ids]
                if not ids:
                    continue
                entry_id = s.get("entry_id")
                if isinstance(entry_id, int) and entry_id not in ids and entry_id in (s.get("function_ids") or []):
                    ids = [entry_id, *ids]
                s["function_ids"] = ids
                s["function_count"] = len(ids)
                s["changed_only"] = True
                s["changed_function_count"] = len([fid for fid in ids if fid in changed_ids])
                filtered_slices.append(s)
            selected = filtered_slices

        data = {
            "selected": selected,
            "total_available": len(all_slices),
            "selected_count": len(selected),
            "hypothesis_overrides": hypotheses,
            "agent_hypotheses": agent_hypotheses,
            "changed_only": changed_only,
        }
        self.store.put_artefact(run_id, "slicing", "slices", "slices", data)
        return {
            "selected": len(selected),
            "available": len(all_slices),
            "top": (
                {"id": selected[0]["id"], "entry": selected[0]["entry"]}
                if selected
                else None
            ),
        }

    def _run_agent_vocab(
        self,
        run: dict[str, Any],
        graph: GraphDB,
        base_vocab: dict[str, Any],
    ) -> dict[str, Any]:
        run_id = run["id"]
        agent = Agent(run.get("config") or self.config, self.store, run_id, stage="analysis")
        if not agent.available():
            agent.complete_json("analysis", AGENT_SYSTEM, "", purpose="vocabulary_probe")
            return {"sources": [], "sinks": [], "rules": []}
        funcs = graph.all_functions()
        sample = [
            {
                "name": f["name"],
                "signature": f["signature"],
                "file": f["file"],
                "params": f["params"],
            }
            for f in funcs[:120]
        ]
        prompt = json.dumps(
            {
                "task": (
                    "Identify target-specific taint sources, dangerous sinks and regex "
                    "patterns that the default engine vocabulary may miss. Only add "
                    "identifiers that actually appear in the codebase."
                ),
                "existing_sources": base_vocab.get("sources"),
                "existing_sinks": base_vocab.get("sinks"),
                "sample_functions": sample,
                "response_format": {
                    "sources": ["function_name"],
                    "sinks": ["function_name"],
                    "rules": [
                        {
                            "id": "target-rule-1",
                            "title": "short title",
                            "cwe": "CWE-120",
                            "patterns": ["regex"],
                        }
                    ],
                },
            },
            indent=2,
        )
        resp = agent.complete_json(
            "analysis",
            AGENT_SYSTEM
            + " For this stage, act as a target-specific vocabulary scout for static taint analysis.",
            prompt,
            purpose="vocabulary",
        )
        additions: dict[str, Any] = {"sources": [], "sinks": [], "rules": []}
        if isinstance(resp, dict):
            valid_names = {f["name"] for f in funcs}
            for key in ("sources", "sinks"):
                for item in resp.get(key, []) or []:
                    if isinstance(item, str) and item in valid_names and item not in base_vocab.get(key, []):
                        additions[key].append(item)
            for rule in resp.get("rules", []) or []:
                if not isinstance(rule, dict):
                    continue
                patterns = rule.get("patterns") or ([rule.get("pattern")] if rule.get("pattern") else [])
                good_patterns = []
                for pat in patterns:
                    if isinstance(pat, str) and pat:
                        try:
                            re.compile(pat)
                            good_patterns.append(pat)
                        except re.error:
                            continue
                if good_patterns:
                    additions["rules"].append(
                        {
                            "id": rule.get("id") or rule.get("title") or f"agent-rule-{len(additions['rules'])+1}",
                            "title": rule.get("title") or "agent-proposed pattern",
                            "cwe": rule.get("cwe") or "",
                            "patterns": good_patterns,
                        }
                    )
        self.store.append_audit(
            run_id, "analysis", "agent.vocabulary", {"additions": additions}
        )
        return additions

    def _analyze_with_vocab(
        self,
        graph: GraphDB,
        slices: list[dict[str, Any]],
        vocab: dict[str, Any],
        start_index: int,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        next_index = start_index
        for slice_obj in slices:
            local = analyze_slice(graph, slice_obj, vocab, start_index=next_index)
            findings.extend(local)
            next_index += len(local)
        return findings

    def _stage_analysis(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        slices_art = self._require_artefact(run_id, "slices", "run slicing first")
        slices = slices_art.get("selected") or []
        db_path = self._graph_db_path(run_id)
        if not db_path.exists():
            raise PipelineError("graph database not found; run the graph stage first")
        config = run.get("config") or self.config
        graph = GraphDB(db_path)
        try:
            base_vocab = build_vocab(config, target_dir=run["target"])
            existing_injected = [
                a["data"]
                for a in self.store.list_artefacts(run_id, kind="finding")
                if a["data"].get("source") == "researcher"
            ]
            start_index = _max_finding_number(existing_injected) + 1

            pass1 = self._analyze_with_vocab(graph, slices, base_vocab, start_index)
            additions = self._run_agent_vocab(run, graph, base_vocab)
            has_additions = bool(
                additions.get("sources") or additions.get("sinks") or additions.get("rules")
            )
            final_vocab = merge_vocab(base_vocab, normalize_vocab(additions)) if has_additions else base_vocab
            if has_additions:
                final_findings = self._analyze_with_vocab(graph, slices, final_vocab, start_index)
                passes = {"pass1": len(pass1), "pass2": len(final_findings), "reran": True}
            else:
                final_findings = pass1
                passes = {"pass1": len(pass1), "pass2": None, "reran": False}
            analysis_cfg = config.get("analysis", {}) if isinstance(config, dict) else {}
            if has_additions and analysis_cfg.get("persist_agent_vocab", True):
                try:
                    saved = save_target_vocab(run["target"], additions, config)
                    self.store.append_audit(
                        run_id,
                        "analysis",
                        "vocab.saved",
                        {"path": saved.get("path"), "written": saved.get("written")},
                    )
                except Exception:
                    pass
        finally:
            graph.close()

        options_art = self.store.get_artefact(run_id, "options")
        options = options_art["data"] if options_art else {}
        changed_art = self.store.get_artefact(run_id, "changed")
        if (options.get("changed_only") or config.get("graph", {}).get("changed_only")) and changed_art:
            changed_ids = set(changed_art["data"].get("changed_function_ids") or [])
            final_findings = [f for f in final_findings if f.get("function_id") in changed_ids]
            if has_additions:
                passes["changed_only_filtered"] = len(final_findings)

        # Remove artifacts from a previous analysis run (keep researcher findings).
        for art in self.store.list_artefacts(run_id, kind="finding", stage="analysis"):
            self.store.conn.execute(
                "DELETE FROM artefacts WHERE run_id=? AND artefact_id=?",
                (run_id, art["id"]),
            )
        self.store.conn.commit()
        for finding in final_findings:
            self.store.put_artefact(
                run_id, "analysis", "finding", finding["id"], finding
            )
        self.store.put_artefact(
            run_id,
            "analysis",
            "vocabulary",
            "vocabulary",
            {
                "base": base_vocab,
                "agent_additions": additions,
                "final": final_vocab,
                "passes": passes,
            },
            emit_event=False,
        )
        by_lens: dict[str, int] = {}
        for f in final_findings:
            by_lens[f["lens"]] = by_lens.get(f["lens"], 0) + 1
        return {
            "findings": len(final_findings),
            "injected_findings": len(existing_injected),
            "by_lens": by_lens,
            "taint_passes": passes,
        }

    def _stage_triage(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        result = triage_findings(findings)
        clusters: list[dict[str, Any]] = result["clusters"]
        summary = result["summary"]
        heuristic_counts = dict(summary["classification_counts"])

        agent = Agent(run.get("config") or self.config, self.store, run_id, stage="triage")
        if agent.available():
            compact = []
            for c in clusters:
                compact.append(
                    {
                        "id": c["id"],
                        "heuristic_classification": c["classification"],
                        "heuristic_rationale": c["rationale"],
                        "fields": c["fields"],
                        "functions": c["functions"],
                        "kinds": c["kinds"],
                        "reachable": c["reachable"],
                        "findings": [
                            {
                                "id": m["id"],
                                "title": m["title"],
                                "evidence": m["evidence"],
                                "file": m["file"],
                                "line": m["line"],
                            }
                            for m in c["findings"]
                        ],
                    }
                )
            prompt = json.dumps(
                {
                    "task": (
                        "Review the heuristic triage of findings. Keep or revise each "
                        "cluster classification (real, latent, mixed, noise) and give a "
                        "one-sentence evidence-based rationale."
                    ),
                    "allowed_classifications": list(VALID_CLASSIFICATIONS),
                    "clusters": compact,
                    "response_format": {
                        "clusters": [
                            {
                                "id": "c-001",
                                "classification": "real",
                                "rationale": "why",
                            }
                        ]
                    },
                },
                indent=2,
            )
            resp = agent.complete_json(
                "triage",
                AGENT_SYSTEM
                + " For this stage, judge whether clustered findings are real, latent, mixed or noise using only the supplied evidence.",
                prompt,
                purpose="cluster_review",
            )
            clusters = apply_agent_review(clusters, resp)
            counts = {label: 0 for label in VALID_CLASSIFICATIONS}
            for c in clusters:
                counts[c["classification"]] = counts.get(c["classification"], 0) + 1
            summary["classification_counts"] = counts
            summary["real_and_reachable"] = sum(
                1 for c in clusters if c["classification"] == "real" and c["reachable"]
            )
            self.store.append_audit(
                run_id,
                "triage",
                "agent.review",
                {
                    "heuristic_counts": heuristic_counts,
                    "final_counts": counts,
                    "response": resp,
                },
            )

        # Persist cluster artefacts (without embedded full findings) and link findings.
        by_finding_cluster: dict[str, dict[str, Any]] = {}
        for c in clusters:
            for fid in c["finding_ids"]:
                by_finding_cluster[fid] = c
        for c in clusters:
            stored = {k: v for k, v in c.items() if k != "findings"}
            stored["finding_count"] = len(c["finding_ids"])
            self.store.put_artefact(run_id, "triage", "cluster", c["id"], stored)
        for art in self.store.list_artefacts(run_id, kind="finding"):
            data = art["data"]
            cluster = by_finding_cluster.get(data["id"])
            if cluster:
                data["cluster_id"] = cluster["id"]
                data["classification"] = cluster["classification"]
                self.store.put_artefact(
                    run_id, art["stage"], "finding", data["id"], data, emit_event=False
                )
        self.store.put_artefact(
            run_id,
            "triage",
            "triage.summary",
            "triage",
            {"summary": summary, "cluster_ids": [c["id"] for c in clusters]},
            emit_event=False,
        )
        return summary

    def _stage_poc(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        clusters = [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")]
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        config = dict(run.get("config") or self.config)
        run_dir = self.store.run_dir(run_id)
        counts = {"confirmed": 0, "rejected": 0, "error": 0, "planned": 0}
        runnable = [c for c in clusters if c.get("classification") == "real"]
        graph = None
        type_map: dict[str, dict[str, Any]] | None = None
        compile_meta: dict[str, Any] | None = None
        db_path = self._graph_db_path(run_id)
        if db_path.exists():
            try:
                graph = GraphDB(db_path)
                type_map = {t["name"]: t for t in graph.list_types()}
                compile_meta = graph.stats().get("compile_commands")
            except Exception:
                graph = None
                type_map = None
        try:
            for cluster in runnable:
                self._check_stopped(run_id, "poc")
                poc = run_poc(
                    cluster,
                    findings,
                    target_root=run["target"],
                    config=config,
                    run_dir=run_dir,
                    run_id=run_id,
                    graph=graph,
                    type_map=type_map,
                    compile_meta=compile_meta if isinstance(compile_meta, dict) else None,
                )
                try:
                    poc["seed"] = store_cluster_seed(run_dir, cluster, poc, config=config)
                except Exception:
                    pass
                counts[poc["status"]] = counts.get(poc["status"], 0) + 1
                self.store.put_artefact(run_id, "poc", "poc", poc["id"], poc)
                self.store.append_audit(
                    run_id,
                    "poc",
                    "poc.result",
                    {
                        "poc_id": poc["id"],
                        "cluster_id": cluster["id"],
                        "status": poc["status"],
                        "harness_mode": poc.get("harness_mode"),
                        "measurement": poc.get("measurement"),
                    },
                )
            fuzz_cfg = config.get("fuzz", {}) if isinstance(config, dict) else {}
            if isinstance(fuzz_cfg, dict) and bool(fuzz_cfg.get("enabled")):
                try:
                    campaign = run_fuzz_campaign(
                        run["target"],
                        config,
                        run_dir=run_dir,
                        graph=graph,
                    )
                    fuzz_summary = ingest_fuzz_crashes(self.store, run_id, campaign)
                    self.store.append_audit(
                        run_id,
                        "poc",
                        "fuzz.campaign",
                        {
                            "engine": campaign.get("engine"),
                            "entries": len(campaign.get("entries") or []),
                            "unique_crashes": campaign.get("unique_crashes"),
                            "duplicate_crashes": campaign.get("duplicate_crashes"),
                            "ingested": fuzz_summary.get("ingested"),
                        },
                    )
                except Exception as exc:
                    self.store.append_audit(
                        run_id, "poc", "fuzz.error", {"error": str(exc)}
                    )
            agent_cfg = config.get("agent", {}) if isinstance(config, dict) else {}
            if (
                bool(agent_cfg.get("tool_loops", True))
                and bool(agent_cfg.get("poc_tool_loops", True))
                and runnable
            ):
                self._run_poc_agent_loop(
                    run,
                    runnable,
                    compile_meta if isinstance(compile_meta, dict) else None,
                )
        finally:
            if graph is not None:
                graph.close()
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        final_counts = {"confirmed": 0, "rejected": 0, "error": 0, "planned": 0}
        for p in pocs:
            final_counts[p.get("status", "planned")] = final_counts.get(p.get("status", "planned"), 0) + 1
        return {
            "candidates": len(runnable),
            "status_counts": final_counts,
            "with_command": sum(1 for p in pocs if p.get("command")),
            "synthesized": sum(1 for p in pocs if p.get("harness_mode") == "synthesized"),
            "auto_validated": sum(
                1 for p in pocs if (p.get("measurement") or {}).get("auto_harness")
            ),
            "sanitizer_traces": sum(1 for p in pocs if p.get("sanitizer_trace")),
            "sanitizer_findings": sum(len(p.get("sanitizer_findings") or []) for p in pocs),
            "seeds": sum(1 for p in pocs if p.get("seed")),
            "fuzz_crashes": sum(1 for p in pocs if p.get("harness_mode") == "fuzz"),
        }

    # ----------------------------------------------------- stage agent loops
    def _stage_path_guard(self, root: Path, path: str) -> Path:
        p = Path(str(path)).expanduser()
        if not p.is_absolute():
            p = (root / p).resolve()
        try:
            p.resolve().relative_to(root.resolve())
        except ValueError as exc:
            raise PipelineError(f"path outside stage working directory {root}: {p}") from exc
        return p.resolve()

    def _run_poc_agent_loop(
        self,
        run: dict[str, Any],
        runnable: list[dict[str, Any]],
        compile_meta: dict[str, Any] | None,
    ) -> None:
        run_id = run["id"]
        config = run.get("config") or self.config
        agent = Agent(config, self.store, run_id, stage="poc")
        if not agent.available():
            agent.run_tool_loop(
                "poc",
                AGENT_SYSTEM,
                "",
                tools=[],
                handlers={},
                purpose="poc_harness_loop",
            )
            return
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        pocs_dir = self.store.run_dir(run_id) / "pocs"
        tools = [
            _tool_schema("get_pocs", "List current PoC artefacts with status, command, measurement and output excerpt."),
            _tool_schema("get_clusters", "List triage clusters."),
            _tool_schema("get_findings", "List findings."),
            _tool_schema("get_artefacts", "List/fetch run artefacts.", {"kind": {"type": "string"}, "artefact_id": {"type": "string"}}),
            _tool_schema("read_file", "Read a harness/source file.", {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["path"]),
            _tool_schema("edit_file", "Edit a file inside this run's pocs harness directory.", {"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}, "replace_all": {"type": "boolean"}}, ["path", "old", "new"]),
            _tool_schema("write_file", "Write a file inside this run's pocs harness directory.", {"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"]),
            _tool_schema("run_poc", "Recompile/re-run one PoC (by poc_id or cluster_id) and return the updated status.", {"poc_id": {"type": "string"}, "cluster_id": {"type": "string"}}),
            _tool_schema("analyze_trace", "Parse ASan/GDB/leak output for a PoC.", {"poc_id": {"type": "string"}}, ["poc_id"]),
        ]
        summary_findings = {
            f.get("id"): f for f in findings
        }

        def get_pocs() -> dict[str, Any]:
            items = []
            for p in [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]:
                m = p.get("measurement") or {}
                compile_info = m.get("compile") or {}
                items.append(
                    {
                        "id": p.get("id"),
                        "cluster_id": p.get("cluster_id"),
                        "status": p.get("status"),
                        "validated": p.get("validated"),
                        "harness_path": p.get("harness_path"),
                        "harness_function": p.get("harness_function"),
                        "harness_functions": p.get("harness_functions"),
                        "returncode": p.get("returncode"),
                        "compile_flags_source": compile_info.get("compile_flags_source"),
                        "output_excerpt": (p.get("output_excerpt") or "")[-1200:],
                        "compile_error": (compile_info.get("output_excerpt") or "")[-1200:] if not compile_info.get("success", True) else None,
                    }
                )
            return {"pocs": items}

        def get_clusters() -> dict[str, Any]:
            return {"clusters": [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")][:80]}

        def get_findings() -> dict[str, Any]:
            return {"findings": [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")][:120]}

        def get_artefacts(kind: str | None = None, artefact_id: str | None = None) -> dict[str, Any]:
            if artefact_id:
                art = self.store.get_artefact(run_id, artefact_id)
                if not art:
                    raise PipelineError(f"artefact not found: {artefact_id}")
                return {"artefact": art}
            return {"artefacts": self.store.list_artefacts(run_id, kind=kind)[:80]}

        def read_file(path: str, start_line: int = 1, end_line: int | None = None) -> dict[str, Any]:
            p = Path(str(path)).expanduser()
            if not p.is_absolute():
                p = (pocs_dir / p).resolve()
            if not p.is_file():
                # Allow reading target source files by relative path.
                alt = Path(str(run["target"])) / str(path)
                if alt.is_file():
                    p = alt
                else:
                    raise PipelineError(f"file not found: {path}")
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            start = max(1, int(start_line or 1))
            end = int(end_line) if end_line is not None else min(len(lines), start + 199)
            end = min(max(end, start), len(lines))
            return {
                "path": str(p),
                "start_line": start,
                "end_line": end,
                "total_lines": len(lines),
                "content": "\n".join(lines[start - 1 : end])[:30000],
            }

        def edit_file(path: str, old: str, new: str, replace_all: bool = False) -> dict[str, Any]:
            p = self._stage_path_guard(pocs_dir, path)
            text = p.read_text(encoding="utf-8", errors="replace")
            count = text.count(old)
            if count == 0:
                raise PipelineError("old text not found")
            if count > 1 and not replace_all:
                raise PipelineError(f"old text occurs {count} times")
            updated = text.replace(old, new) if replace_all else text.replace(old, new, 1)
            p.write_text(updated, encoding="utf-8")
            return {"path": str(p), "replacements": count if replace_all else 1}

        def write_file(path: str, content: str) -> dict[str, Any]:
            p = self._stage_path_guard(pocs_dir, path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(content), encoding="utf-8")
            return {"path": str(p), "bytes_written": len(str(content).encode("utf-8"))}

        def run_poc_tool(poc_id: str | None = None, cluster_id: str | None = None) -> dict[str, Any]:
            self._check_stopped(run_id, "poc")
            result = self.rerun_poc(
                run_id,
                poc_id=poc_id,
                cluster_id=cluster_id,
                compile_meta=compile_meta,
            )
            return {
                "pocs": [
                    {
                        "id": p.get("id"),
                        "cluster_id": p.get("cluster_id"),
                        "status": p.get("status"),
                        "validated": p.get("validated"),
                        "returncode": p.get("returncode"),
                        "output_excerpt": (p.get("output_excerpt") or "")[-1000:],
                    }
                    for p in result["pocs"]
                ]
            }

        def analyze_trace_tool(poc_id: str) -> dict[str, Any]:
            art = self.store.get_artefact(run_id, poc_id)
            if not art:
                raise PipelineError(f"poc not found: {poc_id}")
            poc = art["data"]
            excerpt = poc.get("output_excerpt") or ""
            attempts = (poc.get("measurement") or {}).get("attempts") or []
            texts = [excerpt] + [str(a.get("output_excerpt") or "") for a in attempts]
            binary = None
            if poc.get("harness_path"):
                candidate = Path(str(poc["harness_path"])).with_suffix("")
                if candidate.is_file():
                    binary = str(candidate)
            traces = []
            for text in texts:
                if not text:
                    continue
                parsed = analyze_trace(text, binary=binary)
                if parsed.get("asan") or parsed.get("gdb") or parsed.get("leaks"):
                    traces.append(parsed)
            return {"poc_id": poc_id, "traces": traces[:4]}

        handlers = {
            "get_pocs": get_pocs,
            "get_clusters": get_clusters,
            "get_findings": get_findings,
            "get_artefacts": get_artefacts,
            "read_file": read_file,
            "edit_file": edit_file,
            "write_file": write_file,
            "run_poc": run_poc_tool,
            "analyze_trace": analyze_trace_tool,
        }
        evidence = {
            "task": (
                "Review the PoC harness results for this run. Focus on planned/rejected/error "
                "harnesses (compile errors, missing includes/flags, runtime crashes). You may "
                "read/edit harness files inside the run's pocs/ directory and call run_poc to "
                "recompile and re-run them under ASan. Only claim validation when status becomes "
                "confirmed from measured output."
            ),
            "pocs": get_pocs()["pocs"],
            "clusters": [
                {
                    "id": c.get("id"),
                    "classification": c.get("classification"),
                    "fields": c.get("fields"),
                    "functions": c.get("functions"),
                    "files": c.get("files"),
                    "finding_ids": c.get("finding_ids"),
                }
                for c in runnable[:20]
            ],
            "compile_flags_source": (compile_meta or {}).get("origin"),
            "response_hint": "Call tools as needed; finish with a concise summary when done.",
        }
        prompt = json.dumps(evidence, indent=2)
        loop = agent.run_tool_loop(
            "poc",
            AGENT_SYSTEM
            + " For this stage, act as a bounded PoC engineer with access to the listed tools.",
            prompt,
            tools=tools,
            handlers=handlers,
            purpose="poc_harness_loop",
            approval_required={"run_poc"},
            approval_callback=self.approval_handler,
        )
        self.store.append_audit(
            run_id,
            "poc",
            "agent.stage_loop",
            {
                "available": loop.get("available"),
                "turns": loop.get("turns"),
                "stopped": loop.get("stopped"),
                "tool_trace": loop.get("tool_trace"),
                "final_text": loop.get("final_text"),
                "reasoning": loop.get("reasoning") or None,
                "usage": loop.get("usage"),
                "approvals": loop.get("approvals") or [],
            },
        )

    def _stage_chain(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        clusters = [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")]
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        config = dict(run.get("config") or self.config)
        chains = build_chains(
            clusters,
            pocs,
            findings=findings,
            config=config,
        )
        verifications: list[dict[str, Any]] = []
        try:
            verifications = verify_chains(
                chains,
                pocs,
                target_root=run["target"],
                config=config,
                run_dir=self.store.run_dir(run_id),
            )
        except Exception as exc:
            self.store.append_audit(run_id, "chain", "chain.verify.error", {"error": str(exc)})
        ver_by_chain = {v.get("chain_id"): v for v in verifications}
        for chain in chains:
            ver = ver_by_chain.get(chain["id"])
            if ver:
                chain["verification"] = ver
                chain["verification_status"] = ver.get("status")
                chain["phase_verification"] = ver.get("phase_verification") or []
                chain["effect_comparison"] = ver.get("effect_comparison") or []
                chain["status"] = (
                    ver.get("status")
                    if ver.get("status") in ("verified", "partial", "failed")
                    else chain.get("status", "planned")
                )
            self.store.put_artefact(run_id, "chain", "chain", chain["id"], chain)
        if verifications:
            self.store.append_audit(
                run_id,
                "chain",
                "chain.verify",
                {
                    "chains": [
                        {
                            "chain_id": v.get("chain_id"),
                            "status": v.get("status"),
                            "same_session": v.get("same_session"),
                            "predicted_vs_measured": v.get("predicted_vs_measured"),
                        }
                        for v in verifications
                    ]
                },
            )
        summary = {
            "chains": len(chains),
            "validated_clusters": [
                p["cluster_id"] for p in pocs if p.get("status") == "confirmed"
            ],
            "chain_ids": [c["id"] for c in chains],
            "verification": {v.get("chain_id"): v.get("status") for v in verifications},
        }
        agent_cfg = config.get("agent", {}) if isinstance(config, dict) else {}
        if (
            chains
            and bool(agent_cfg.get("tool_loops", True))
            and bool(agent_cfg.get("chain_tool_loops", True))
        ):
            try:
                chain_loop = self._run_chain_agent_loop(run, chains, pocs, clusters)
                summary["agent_loop"] = {
                    "available": chain_loop.get("available"),
                    "turns": chain_loop.get("turns"),
                    "stopped": chain_loop.get("stopped"),
                    "tool_calls": len(chain_loop.get("tool_trace") or []),
                }
            except Exception as exc:
                self.store.append_audit(run_id, "chain", "chain.loop.error", {"error": str(exc)})
        self.store.put_artefact(
            run_id, "chain", "chain.summary", "chains", summary, emit_event=False
        )
        return summary

    def _run_chain_agent_loop(
        self,
        run: dict[str, Any],
        chains: list[dict[str, Any]],
        pocs: list[dict[str, Any]],
        clusters: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Bounded chain assistant: inspect/verify phases, no target-side actions."""
        run_id = run["id"]
        config = run.get("config") or self.config
        agent = Agent(config, self.store, run_id, stage="chain")
        tools = [
            _tool_schema("get_chains", "List chain plans with phase verifications and effect comparisons."),
            _tool_schema("get_pocs", "List PoCs (no recompile/execute here)."),
            _tool_schema("get_clusters", "List clusters."),
            _tool_schema("get_artefacts", "List/fetch run artefacts.", {"kind": {"type": "string"}, "artefact_id": {"type": "string"}}),
            _tool_schema("analyze_trace", "Parse sanitizer/debugger/leak text.", {"text": {"type": "string"}}, ["text"]),
            _tool_schema(
                "verify_chain",
                "Run the bounded single-session phase verification for a chain.",
                {"chain_id": {"type": "string"}},
                ["chain_id"],
            ),
            _tool_schema(
                "record_chain_note",
                "Attach an auditable note/status to a chain (does not mark gates).",
                {"chain_id": {"type": "string"}, "note": {"type": "string"}},
                ["chain_id", "note"],
            ),
        ]

        def get_chains() -> dict[str, Any]:
            return {"chains": chains}

        def get_pocs() -> dict[str, Any]:
            return {
                "pocs": [
                    {
                        "id": p.get("id"), "cluster_id": p.get("cluster_id"),
                        "status": p.get("status"), "validated": p.get("validated"),
                    }
                    for p in pocs
                ]
            }

        def get_clusters() -> dict[str, Any]:
            return {"clusters": clusters}

        def get_artefacts(kind: str | None = None, artefact_id: str | None = None) -> dict[str, Any]:
            if artefact_id:
                art = self.store.get_artefact(run_id, artefact_id)
                if not art:
                    raise PipelineError(f"artefact not found: {artefact_id}")
                return {"artefact": art}
            return {"artefacts": self.store.list_artefacts(run_id, kind=kind)[:80]}

        def analyze_trace_tool(text: str) -> dict[str, Any]:
            return {"trace": analyze_trace(text)}

        def verify_chain_tool(chain_id: str) -> dict[str, Any]:
            chain = next((c for c in chains if c.get("id") == chain_id), None)
            if not chain:
                raise PipelineError(f"chain not found: {chain_id}")
            ver = verify_chain(
                chain, pocs, target_root=run["target"], config=config,
                run_dir=self.store.run_dir(run_id),
            )
            chain["verification"] = ver
            chain["verification_status"] = ver.get("status")
            chain["phase_verification"] = ver.get("phase_verification") or []
            chain["effect_comparison"] = ver.get("effect_comparison") or []
            self.store.put_artefact(run_id, "chain", "chain", chain["id"], chain)
            return {"chain_id": chain_id, "verification": {
                "status": ver.get("status"), "same_session": ver.get("same_session"),
                "predicted_vs_measured": ver.get("predicted_vs_measured"),
                "effect_comparison": ver.get("effect_comparison"),
            }}

        def record_chain_note_tool(chain_id: str, note: str) -> dict[str, Any]:
            chain = next((c for c in chains if c.get("id") == chain_id), None)
            if not chain:
                raise PipelineError(f"chain not found: {chain_id}")
            chain.setdefault("agent_notes", []).append({"note": note, "at": now_iso()})
            self.store.put_artefact(run_id, "chain", "chain", chain["id"], chain)
            return {"chain_id": chain_id, "notes": chain["agent_notes"]}

        handlers = {
            "get_chains": get_chains,
            "get_pocs": get_pocs,
            "get_clusters": get_clusters,
            "get_artefacts": get_artefacts,
            "analyze_trace": analyze_trace_tool,
            "verify_chain": verify_chain_tool,
            "record_chain_note": record_chain_note_tool,
        }
        prompt = json.dumps(
            {
                "task": (
                    "Review chain composition plans and their single-session phase verification "
                    "results. You may verify a chain and record concise analytical notes. "
                    "You cannot execute arbitrary target commands in this stage and must not "
                    "claim an effect that was not measured."
                ),
                "chains": [
                    {
                        "id": c.get("id"),
                        "strategy": c.get("strategy"),
                        "cluster_ids": c.get("cluster_ids"),
                        "status": c.get("status"),
                        "verification_status": c.get("verification_status"),
                        "effect_comparison": c.get("effect_comparison"),
                    }
                    for c in chains
                ],
            },
            indent=2,
            default=str,
        )
        loop = agent.run_tool_loop(
            "chain",
            AGENT_SYSTEM
            + " For this stage, act as a bounded chain composition analyst with no target-side execution.",
            prompt,
            tools=tools,
            handlers=handlers,
            purpose="chain_phase_loop",
            approval_required={"verify_chain"},
            approval_callback=self.approval_handler,
        )
        self.store.append_audit(
            run_id,
            "chain",
            "agent.stage_loop",
            {
                "available": loop.get("available"),
                "turns": loop.get("turns"),
                "stopped": loop.get("stopped"),
                "tool_trace": loop.get("tool_trace"),
                "final_text": loop.get("final_text"),
                "reasoning": loop.get("reasoning") or None,
                "usage": loop.get("usage"),
            },
        )
        return loop

    def _stage_exploit(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        chains = [a["data"] for a in self.store.list_artefacts(run_id, kind="chain")]
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        clusters = [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")]
        config = run.get("config") or self.config
        exploit = build_exploit(
            chains,
            pocs,
            clusters,
            config=config,
            run_dir=str(self.store.run_dir(run_id)),
            target=run["target"],
            run_id=run_id,
        )
        self.store.put_artefact(run_id, "exploit", "exploit", "exploit", exploit)
        if (exploit.get("lab") or {}).get("enabled"):
            self.store.append_audit(run_id, "exploit", "exploit.lab", exploit["lab"])
        agent_cfg = config.get("agent", {}) if isinstance(config, dict) else {}
        agent_loop: dict[str, Any] | None = None
        if bool(agent_cfg.get("tool_loops", True)) and bool(agent_cfg.get("exploit_tool_loops", True)):
            agent_loop = self._run_exploit_agent_loop(run, chains, pocs, clusters, exploit)
        art = self.store.get_artefact(run_id, "exploit")
        if art:
            exploit = art["data"]
        passed = [g["id"] for g in exploit["gates"] if g["status"] == "passed"]
        pending = [g["id"] for g in exploit["gates"] if g["status"] == "pending"]
        failed = [g["id"] for g in exploit["gates"] if g["status"] == "failed"]
        return {
            "status": exploit["status"],
            "gates_passed": passed,
            "gates_pending": pending,
            "gates_failed": failed,
            "lab_enabled": bool((exploit.get("lab") or {}).get("enabled")),
            "trace_items": len(exploit.get("trace_analysis") or []),
            "payload_chains": len(exploit.get("payload_composition") or []),
            "agent_loop": (
                {
                    "available": agent_loop.get("available"),
                    "turns": agent_loop.get("turns"),
                    "stopped": agent_loop.get("stopped"),
                    "tool_calls": len(agent_loop.get("tool_trace") or []),
                }
                if agent_loop
                else None
            ),
        }

    def _run_exploit_agent_loop(
        self,
        run: dict[str, Any],
        chains: list[dict[str, Any]],
        pocs: list[dict[str, Any]],
        clusters: list[dict[str, Any]],
        exploit: dict[str, Any],
    ) -> dict[str, Any]:
        run_id = run["id"]
        config = run.get("config") or self.config
        agent = Agent(config, self.store, run_id, stage="exploit")
        tools = [
            _tool_schema("get_exploit", "Get current exploit gates, payload composition, trace analysis and lab report."),
            _tool_schema("get_chains", "List chain composition plans."),
            _tool_schema("get_pocs", "List PoC artefacts with statuses and output excerpts."),
            _tool_schema("get_clusters", "List clusters."),
            _tool_schema("get_artefacts", "List/fetch run artefacts.", {"kind": {"type": "string"}, "artefact_id": {"type": "string"}}),
            _tool_schema("read_file", "Read a target/harness file.", {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["path"]),
            _tool_schema("analyze_trace", "Parse sanitizer/debugger/leak text or a PoC output excerpt.", {"poc_id": {"type": "string"}, "text": {"type": "string"}}),
            _tool_schema(
                "run_lab_command",
                "Execute a configured exploit lab template (setup, compose or exec) via the lab backend and return measured output.",
                {
                    "command_name": {"type": "string", "enum": ["setup", "compose", "exec"]},
                    "chain_id": {"type": "string"},
                },
                ["command_name"],
            ),
            _tool_schema(
                "update_gate",
                "Update a gate only with non-empty measured evidence (from tool output, traces or lab commands).",
                {
                    "gate_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["pending", "passed", "failed"]},
                    "evidence": {"type": "string"},
                },
                ["gate_id", "status"],
            ),
            _tool_schema(
                "add_intervention",
                "Record an auditable researcher/agent intervention note.",
                {"note": {"type": "string"}},
                ["note"],
            ),
        ]

        def get_exploit() -> dict[str, Any]:
            art = self.store.get_artefact(run_id, "exploit")
            return {"exploit": art["data"] if art else None}

        def get_chains() -> dict[str, Any]:
            return {"chains": chains}

        def get_pocs() -> dict[str, Any]:
            return {
                "pocs": [
                    {
                        "id": p.get("id"),
                        "cluster_id": p.get("cluster_id"),
                        "status": p.get("status"),
                        "returncode": p.get("returncode"),
                        "command": p.get("command"),
                        "output_excerpt": (p.get("output_excerpt") or "")[-1000:],
                    }
                    for p in pocs
                ]
            }

        def get_clusters() -> dict[str, Any]:
            return {"clusters": clusters}

        def get_artefacts(kind: str | None = None, artefact_id: str | None = None) -> dict[str, Any]:
            if artefact_id:
                art = self.store.get_artefact(run_id, artefact_id)
                if not art:
                    raise PipelineError(f"artefact not found: {artefact_id}")
                return {"artefact": art}
            return {"artefacts": self.store.list_artefacts(run_id, kind=kind)[:80]}

        def read_file(path: str, start_line: int = 1, end_line: int | None = None) -> dict[str, Any]:
            p = Path(str(path)).expanduser()
            if not p.is_absolute():
                p = (Path(str(run["target"])) / str(path)).resolve()
            if not p.is_file():
                raise PipelineError(f"file not found: {path}")
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            start = max(1, int(start_line or 1))
            end = int(end_line) if end_line is not None else min(len(lines), start + 199)
            end = min(max(end, start), len(lines))
            return {
                "path": str(p),
                "start_line": start,
                "end_line": end,
                "total_lines": len(lines),
                "content": "\n".join(lines[start - 1 : end])[:30000],
            }

        def analyze_trace_tool(poc_id: str | None = None, text: str | None = None) -> dict[str, Any]:
            if poc_id:
                art = self.store.get_artefact(run_id, poc_id)
                if not art:
                    raise PipelineError(f"poc not found: {poc_id}")
                poc = art["data"]
                text = str(poc.get("output_excerpt") or "")
                for attempt in (poc.get("measurement") or {}).get("attempts") or []:
                    if attempt.get("output_excerpt"):
                        text += "\n" + str(attempt["output_excerpt"])
            if not text:
                raise PipelineError("poc_id or text is required")
            binary = None
            return {"trace": analyze_trace(text, binary=binary)}

        def run_lab_command_tool(command_name: str, chain_id: str | None = None) -> dict[str, Any]:
            exploit_cfg = config.get("exploit", {}) if isinstance(config, dict) else {}
            lab_cfg = exploit_cfg.get("lab", {}) if isinstance(exploit_cfg, dict) else {}
            key = {
                "setup": "setup_command",
                "compose": "compose_command",
                "exec": "exec_command",
            }.get(command_name)
            template = lab_cfg.get(key) if key else None
            if not template:
                raise PipelineError(f"exploit.lab.{key} is not configured")
            chain = next((c for c in chains if c.get("id") == chain_id), chains[0] if chains else {})
            peer = (exploit.get("lab") or {}).get("peer") or {}
            values = {
                "target": str(run["target"]),
                "run_dir": str(self.store.run_dir(run_id)),
                "run_id": run_id,
                "chain_id": str(chain.get("id") or ""),
                "cluster_ids": ",".join(chain.get("cluster_ids") or []),
                "poc_ids": ",".join(chain.get("poc_ids") or []),
                "strategy": str(chain.get("strategy") or ""),
                "peer_dir": str(peer.get("dir") or ""),
                "peer_port": str(peer.get("port") or ""),
                "peer_bind": str(peer.get("bind") or ""),
            }
            result = _run_lab_command(
                str(template),
                values,
                target_root=str(run["target"]),
                timeout=float(lab_cfg.get("timeout", 60)),
                purpose=command_name,
                extra=values,
                config=config,
            )
            gate_map = {
                "setup": "lab-setup",
                "compose": "payload-composed",
                "exec": "target-executed",
            }
            gate_id = gate_map[command_name]
            detail = (result.get("output_excerpt") or "").strip()[-800:]
            evidence = (
                f"agent lab command {command_name} succeeded (rc=0): {detail or 'no output'}"
                if result.get("success")
                else f"agent lab command {command_name} failed (rc={result.get('returncode')}): {detail or 'no output'}"
            )
            try:
                self.update_gate(
                    run_id,
                    gate_id,
                    "passed" if result.get("success") else "failed",
                    evidence,
                    actor="agent",
                )
                result["gate_id"] = gate_id
                result["gate_status"] = "passed" if result.get("success") else "failed"
            except Exception as exc:
                result["gate_error"] = str(exc)
            return {"command_name": command_name, "result": result, "gate_id": gate_id}

        def update_gate_tool(gate_id: str, status: str, evidence: str = "") -> dict[str, Any]:
            exploit_data = self.update_gate(run_id, gate_id, status, evidence, actor="agent")
            gate = next((g for g in exploit_data.get("gates", []) if g.get("id") == gate_id), None)
            return {"gate": gate, "exploit_status": exploit_data.get("status")}

        def add_intervention_tool(note: str) -> dict[str, Any]:
            exploit_data = self.add_intervention(run_id, note, actor="agent")
            return {"interventions": exploit_data.get("interventions") or []}

        handlers = {
            "get_exploit": get_exploit,
            "get_chains": get_chains,
            "get_pocs": get_pocs,
            "get_clusters": get_clusters,
            "get_artefacts": get_artefacts,
            "read_file": read_file,
            "analyze_trace": analyze_trace_tool,
            "run_lab_command": run_lab_command_tool,
            "update_gate": update_gate_tool,
            "add_intervention": add_intervention_tool,
        }
        prompt = json.dumps(
            {
                "task": (
                    "Review the exploit gates, payload composition, trace analysis and lab results. "
                    "Only mark gates passed/failed using concrete measured evidence already present "
                    "in tool output. You may run a configured lab command and analyze traces, and "
                    "record concise interventions. Do not invent addresses or gate evidence."
                ),
                "gates": exploit.get("gates"),
                "payload_composition": exploit.get("payload_composition"),
                "trace_summary": exploit.get("trace_summary"),
                "lab": {
                    "enabled": (exploit.get("lab") or {}).get("enabled"),
                    "backend": (exploit.get("lab") or {}).get("backend"),
                    "peer": (exploit.get("lab") or {}).get("peer"),
                    "setup_ok": ((exploit.get("lab") or {}).get("setup") or {}).get("success"),
                    "chain_results": (exploit.get("lab") or {}).get("chains"),
                },
                "config_lab_commands": {
                    k: bool((((config.get("exploit") or {}).get("lab") or {}).get(k)))
                    for k in ("setup_command", "compose_command", "exec_command")
                },
            },
            indent=2,
            default=str,
        )
        loop = agent.run_tool_loop(
            "exploit",
            AGENT_SYSTEM
            + " For this stage, act as a gate-checked exploit workflow assistant.",
            prompt,
            tools=tools,
            handlers=handlers,
            purpose="exploit_gate_loop",
            approval_required={"run_lab_command"},
            approval_callback=self.approval_handler,
        )
        self.store.append_audit(
            run_id,
            "exploit",
            "agent.stage_loop",
            {
                "available": loop.get("available"),
                "turns": loop.get("turns"),
                "stopped": loop.get("stopped"),
                "tool_trace": loop.get("tool_trace"),
                "final_text": loop.get("final_text"),
                "reasoning": loop.get("reasoning") or None,
                "usage": loop.get("usage"),
                "approvals": loop.get("approvals") or [],
            },
        )
        return loop


def run_detail(store: Store, run_id: str) -> dict[str, Any] | None:
    run = store.get_run(run_id)
    if not run:
        return None
    artefacts = store.list_artefacts(run_id)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for art in artefacts:
        grouped.setdefault(art["kind"], []).append(art)
    detail = dict(run)
    detail["artefacts"] = grouped
    detail["counts"] = {
        "artefacts": len(artefacts),
        "findings": len(grouped.get("finding", [])),
        "clusters": len(grouped.get("cluster", [])),
        "pocs": len(grouped.get("poc", [])),
        "chains": len(grouped.get("chain", [])),
        "audits": len(store.list_audits(run_id)),
    }
    return detail
