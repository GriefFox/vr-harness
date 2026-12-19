from __future__ import annotations

import copy
import json
import re
import secrets
from pathlib import Path
from typing import Any

from . import STAGES
from .agent import Agent
from .analysis import analyze_slice, build_vocab, merge_vocab, normalize_vocab
from .chain import build_chains
from .exploit import add_intervention, build_exploit, update_gate
from .graph import GraphDB
from .poc import run_poc
from .recon import Recon, run_recon
from .store import Store
from .triage import VALID_CLASSIFICATIONS, apply_agent_review, triage_findings
from .util import now_iso


class PipelineError(RuntimeError):
    pass


def new_run_id() -> str:
    stamp = now_iso().replace("-", "").replace(":", "").replace("+", "Z")
    return f"run_{stamp}_{secrets.token_hex(3)}"


def _sanitize_config(config: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(config)
    if "api_key" in out:
        out["api_key"] = None
    return out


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
    def __init__(self, store: Store, config: dict[str, Any]):
        self.store = store
        self.config = config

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
        auto: bool = False,
        agent_enabled: bool | None = None,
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
        run_id = new_run_id()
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

    def _advance(self, run: dict[str, Any], *, auto: bool = False) -> dict[str, Any]:
        while True:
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
        graph = GraphDB.build(
            run["target"], db_path, config=run.get("config") or self.config
        )
        stats = graph.stats()
        graph.close()
        data = {"db_path": str(db_path), **stats}
        self.store.put_artefact(run_id, "graph", "graph.stats", "graph", data, emit_event=False)
        self.store.append_event(run_id, "graph.indexed", stats)
        return {
            "files": stats["files"],
            "functions": stats["functions"],
            "types": stats["types"],
            "edges": stats["edges"],
            "synthetic_edges": stats["synthetic_edges"],
        }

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
        graph = GraphDB(db_path)
        try:
            recon = run_recon(graph)
        finally:
            graph.close()
        self.store.put_artefact(run_id, "recon", "recon", "recon", recon)
        return {
            "components": len(recon["components"]),
            "entries": len(recon["entries"]),
            "slices": len(recon["slices"]),
            "top_slice": (
                {
                    "id": recon["slices"][0]["id"],
                    "entry": recon["slices"][0]["entry"],
                    "score": recon["slices"][0]["score"],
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
                    "files": s["files"][:15],
                    "score": s["score"],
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

        data = {
            "selected": selected,
            "total_available": len(all_slices),
            "selected_count": len(selected),
            "hypothesis_overrides": hypotheses,
            "agent_hypotheses": agent_hypotheses,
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
            base_vocab = build_vocab(config)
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
        finally:
            graph.close()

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
        config = run.get("config") or self.config
        run_dir = self.store.run_dir(run_id)
        counts = {"confirmed": 0, "rejected": 0, "error": 0, "planned": 0}
        runnable = [c for c in clusters if c.get("classification") == "real"]
        graph = None
        type_map: dict[str, dict[str, Any]] | None = None
        db_path = self._graph_db_path(run_id)
        if db_path.exists():
            try:
                graph = GraphDB(db_path)
                type_map = {t["name"]: t for t in graph.list_types()}
            except Exception:
                graph = None
                type_map = None
        try:
            for cluster in runnable:
                poc = run_poc(
                    cluster,
                    findings,
                    target_root=run["target"],
                    config=config,
                    run_dir=run_dir,
                    run_id=run_id,
                    graph=graph,
                    type_map=type_map,
                )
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
        finally:
            if graph is not None:
                graph.close()
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        return {
            "candidates": len(runnable),
            "status_counts": counts,
            "with_command": sum(1 for p in pocs if p.get("command")),
            "synthesized": sum(1 for p in pocs if p.get("harness_mode") == "synthesized"),
            "auto_validated": sum(
                1 for p in pocs if (p.get("measurement") or {}).get("auto_harness")
            ),
        }

    def _stage_chain(self, run: dict[str, Any]) -> dict[str, Any]:
        run_id = run["id"]
        clusters = [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")]
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        chains = build_chains(
            clusters,
            pocs,
            findings=findings,
            config=run.get("config") or self.config,
        )
        for chain in chains:
            self.store.put_artefact(run_id, "chain", "chain", chain["id"], chain)
        summary = {
            "chains": len(chains),
            "validated_clusters": [
                p["cluster_id"] for p in pocs if p.get("status") == "confirmed"
            ],
            "chain_ids": [c["id"] for c in chains],
        }
        self.store.put_artefact(
            run_id, "chain", "chain.summary", "chains", summary, emit_event=False
        )
        return summary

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
        passed = [g["id"] for g in exploit["gates"] if g["status"] == "passed"]
        pending = [g["id"] for g in exploit["gates"] if g["status"] == "pending"]
        failed = [g["id"] for g in exploit["gates"] if g["status"] == "failed"]
        return {
            "status": exploit["status"],
            "gates_passed": passed,
            "gates_pending": pending,
            "gates_failed": failed,
            "lab_enabled": bool((exploit.get("lab") or {}).get("enabled")),
        }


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
