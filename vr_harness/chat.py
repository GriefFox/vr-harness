from __future__ import annotations

import copy
import hashlib
import json
import secrets
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from . import STAGES
from .config import load_config, resolve_data_dir
from .credentials import CredentialError, CredentialStore, provider_ready, resolve_provider
from .graph import GraphDB
from .pipeline import Pipeline, PipelineError, run_detail
from .provider import ProviderClient, ProviderError
from .store import Store
from .util import deep_merge, read_json, resolve_env_ref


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


TOOL_SPECS: dict[str, dict[str, Any]] = {}


def _register(name: str, description: str, properties=None, required=None, *, mutating=False):
    TOOL_SPECS[name] = {
        "schema": _tool_schema(name, description, properties, required),
        "mutating": mutating,
        "method": f"_tool_{name}",
    }


_register(
    "list_runs",
    "List vulnerability research runs: id, target, status, current stage, timestamps.",
)
_register(
    "start_run",
    "Start the 8-stage vulnerability research pipeline on a target C source tree. "
    "By default it pauses at the first checkpoint; pass auto=true to run all stages unattended.",
    {
        "target": {"type": "string", "description": "Target directory path (absolute or relative to cwd)."},
        "auto": {"type": "boolean", "description": "Run all stages without pausing at checkpoints.", "default": False},
        "from_stage": {"type": "string", "enum": STAGES, "description": "Stage to enter at (default graph)."},
        "max_slices": {"type": "integer", "description": "Maximum slices to analyse."},
        "hypothesis": {"type": "string", "description": "Optional hypothesis for the top-ranked slice."},
        "findings": {
            "type": "array",
            "items": {"type": "object"},
            "description": "Optional researcher findings to inject before running.",
        },
    },
    ["target"],
    mutating=True,
)
_register(
    "get_run",
    "Get a run summary: status, current stage, stage statuses/summaries, artefact counts, notes.",
    {"run_id": {"type": "string"}},
    ["run_id"],
)
for _name, _desc in [
    ("get_findings", "List findings for a run, including cluster classification, lens, file:line, field, evidence."),
    ("get_clusters", "List triaged clusters for a run: classification, rationale, fields, functions, finding ids."),
    ("get_pocs", "List PoC results for a run: status, command, measurement, output excerpt."),
    ("get_chains", "List chain composition plans for a run."),
    ("get_exploit", "Get exploit gates and interventions for a run."),
]:
    _register(_name, _desc, {"run_id": {"type": "string"}}, ["run_id"])

_register(
    "resume_run",
    "Approve or reject a run paused at a checkpoint and advance the pipeline.",
    {
        "run_id": {"type": "string"},
        "action": {"type": "string", "enum": ["approve", "reject"], "default": "approve"},
        "note": {"type": "string"},
        "auto": {"type": "boolean", "description": "After approving, run remaining stages without pausing.", "default": False},
    },
    ["run_id"],
    mutating=True,
)
_register(
    "inject_finding",
    "Inject a researcher finding into a run before triage. Finding fields: title (required), "
    "file, line, function, function_id, kind, lens, cwe, field_name, evidence, reachable, confidence.",
    {
        "run_id": {"type": "string"},
        "finding": {"type": "object", "description": "Finding object with at least a title."},
    },
    ["run_id", "finding"],
    mutating=True,
)
_register(
    "update_gate",
    "Update an exploit gate. Marking passed or failed requires non-empty measured evidence.",
    {
        "run_id": {"type": "string"},
        "gate_id": {"type": "string"},
        "status": {"type": "string", "enum": ["pending", "passed", "failed"]},
        "evidence": {"type": "string"},
    },
    ["run_id", "gate_id", "status"],
    mutating=True,
)
_register(
    "add_intervention",
    "Record a researcher intervention note on a run's exploit stage.",
    {"run_id": {"type": "string"}, "note": {"type": "string"}},
    ["run_id", "note"],
    mutating=True,
)
_register(
    "graph_stats",
    "Index a C target (or open an existing graph db) and return graph stats.",
    {"target": {"type": "string"}, "db": {"type": "string"}},
)
_register(
    "graph_reachable",
    "Return files and functions reachable from a function in the code graph.",
    {
        "function": {"type": "string"},
        "target": {"type": "string"},
        "db": {"type": "string"},
    },
    ["function"],
)
_register(
    "read_file",
    "Read a source/text file with line numbers. Prefer this over guessing code contents.",
    {
        "path": {"type": "string"},
        "start_line": {"type": "integer"},
        "end_line": {"type": "integer"},
    },
    ["path"],
)
_register(
    "list_events",
    "List recent harness events (run/stage lifecycle, checkpoints, findings, audits).",
    {
        "run_id": {"type": "string"},
        "since": {"type": "integer"},
        "limit": {"type": "integer"},
    },
)
_register(
    "list_credentials",
    "List configured provider subscriptions/credentials (secrets are not shown).",
)
_register(
    "shell",
    "Execute a shell command in the session working directory and return stdout/stderr/returncode. "
    "Use for compile/test/grep commands; user approval is required.",
    {
        "command": {"type": "string"},
        "timeout": {"type": "integer"},
    },
    ["command"],
    mutating=True,
)


HELP_TEXT = """Local commands:
  /help                     show this help
  /run <target> [--auto] [--from-stage STAGE] [--max-slices N] [--hypothesis TEXT]
  /resume [run_id] [--approve|--reject] [--note TEXT] [--auto]
  /runs                     list runs
  /show [run_id]            show run status and stage summaries
  /findings [run_id]        list findings
  /clusters [run_id]        list triaged clusters
  /pocs [run_id]            list PoC results
  /chains [run_id]          list chain plans
  /exploit [run_id]         show exploit gates/interventions
  /events [run_id] [--since N] [--limit N]
  /credentials              list provider credentials (secrets hidden)
  /model [name]             show or switch model for this chat
  /provider [name]          show or switch provider for this chat
  /yolo                     toggle automatic approval of mutating tools
  /target [dir]             show or set working directory
  /clear                    clear conversation history
  /exit, /quit              leave chat

Anything else is sent to the LLM assistant, which can call harness tools in real time
(list/inspect runs, start/resume pipeline, read files, query the graph, run PoCs, etc.).
Prefix a line with ! to run a shell command directly (e.g. !ls -la).
"""


class ChatSession:
    """Interactive, streaming terminal assistant with harness tool calling."""

    def __init__(
        self,
        config: dict[str, Any],
        store: Store,
        *,
        config_path: str | None = None,
        cwd: str | Path | None = None,
        model: str | None = None,
        provider: str | None = None,
        auto_approve: bool = False,
        tools_enabled: bool = True,
        stream: bool = True,
        max_tool_rounds: int = 12,
        output: Any = None,
        input_func: Callable[[], str] | None = None,
        event_sink: Callable[[str, dict[str, Any]], None] | None = None,
        confirm_func: Callable[[str, dict[str, Any]], bool] | None = None,
    ):
        self.config = copy.deepcopy(config)
        self.config_path = config_path
        self.store = store
        self.cwd = Path(cwd).expanduser().resolve() if cwd else Path.cwd()
        self.model_override = model
        self.provider_override = provider
        self.auto_approve = auto_approve
        self.tools_enabled = tools_enabled
        self.stream = stream
        self.max_tool_rounds = max_tool_rounds
        self.output = output if output is not None else sys.stdout
        self.input_func = input_func if input_func is not None else (lambda: input())
        self.event_sink = event_sink
        self.confirm_func = confirm_func
        self.session_id = "ses_chat_" + secrets.token_hex(8)
        self.last_run_id: str | None = None
        self.exit_requested = False
        self.resolved: dict[str, Any] | None = None
        self.provider_error: str | None = None
        self.client: ProviderClient | None = None
        self._setup_provider()
        self.system_prompt = self._build_system_prompt()
        self.messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt}
        ]

    # ------------------------------------------------------------- provider
    def _effective_config(self) -> dict[str, Any]:
        cfg = copy.deepcopy(self.config)
        if self.model_override:
            cfg["model"] = self.model_override
        if self.provider_override:
            cfg["provider"] = self.provider_override
        return cfg

    def _setup_provider(self) -> None:
        cfg = self._effective_config()
        try:
            cred_store = CredentialStore(resolve_data_dir(cfg))
            resolved = resolve_provider(cfg, cred_store)
        except CredentialError as exc:
            self.resolved = None
            self.client = None
            self.provider_error = str(exc)
            return
        self.resolved = resolved
        if not provider_ready(resolved):
            self.client = None
            self.provider_error = (
                "no LLM credential configured; add one with "
                "`vr-harness credentials add opencode --api-key ... --model <model>`, "
                "set OPENCODE_API_KEY, or use `--provider opencode-server` to reuse "
                "your local OpenCode login (/connect)"
            )
            return
        self.provider_error = None
        self.client = ProviderClient(resolved, session_id=self.session_id)
        if resolved.get("style") == "opencode-server" and not resolved.get("model"):
            try:
                self.client._resolve_local_model(timeout=8)
            except Exception:
                pass

    def _build_system_prompt(self) -> str:
        prov = (self.resolved or {}).get("provider") or self.config.get("provider")
        model = (self.resolved or {}).get("model") or self.config.get("model")
        data_dir = resolve_data_dir(self._effective_config())
        return (
            "You are the vr-harness interactive terminal assistant, similar to Codex/OpenCode. "
            "You help a security researcher operate an 8-stage vulnerability research pipeline: "
            "graph -> recon -> slicing -> analysis -> triage -> poc -> chain -> exploit.\n\n"
            f"Environment:\n"
            f"- working directory: {self.cwd}\n"
            f"- data directory: {data_dir}\n"
            f"- provider: {prov}\n"
            f"- model: {model}\n"
            f"- tools enabled: {self.tools_enabled}\n\n"
            "Operating rules:\n"
            "- Use tools to obtain facts; never invent run ids, findings, PoCs, paths or gate evidence.\n"
            "- Call list_runs/get_run before assuming a run's state; after start_run/resume_run report "
            "status, current stage, counts, and whether a checkpoint is waiting.\n"
            "- Mutating tools (start_run, resume_run, inject_finding, update_gate, add_intervention, shell) "
            "may ask the user for approval; if denied, explain and ask how to proceed.\n"
            "- update_gate passed/failed requires concrete measured evidence.\n"
            "- Keep replies concise and evidence-oriented; include run ids and file:line where relevant.\n"
            "- Use shell only for local commands the user asked for (build, run PoC, grep, tests).\n"
            "- The user can also use local slash commands; do not confuse them with tool calls.\n"
        )

    # ---------------------------------------------------------------- output
    def write(self, text: str) -> None:
        try:
            self.output.write(text)
            self.output.flush()
        except Exception:
            pass

    def _emit(self, kind: str, **payload: Any) -> None:
        if self.event_sink is not None:
            try:
                self.event_sink(kind, payload)
            except Exception:
                pass

    @staticmethod
    def _compact(obj: Any, limit: int = 280) -> str:
        try:
            text = json.dumps(obj, default=str)
        except Exception:
            text = str(obj)
        text = " ".join(text.split())
        if len(text) > limit:
            text = text[: limit - 3] + "..."
        return text

    # --------------------------------------------------------------- history
    def _default_run_id(self) -> str | None:
        if self.last_run_id and self.store.get_run(self.last_run_id):
            return self.last_run_id
        runs = self.store.list_runs()
        return runs[0]["id"] if runs else None

    def _resolve_path(self, path: str) -> Path:
        p = Path(str(path)).expanduser()
        if not p.is_absolute():
            p = (self.cwd / p).resolve()
        return p

    def _config_for_target(self, target: str | Path | None) -> dict[str, Any]:
        cfg = self._effective_config()
        if target:
            tpath = Path(target).expanduser()
            if self.config_path:
                try:
                    loaded = load_config(self.config_path, target_dir=tpath)
                    if self.model_override:
                        loaded["model"] = self.model_override
                    if self.provider_override:
                        loaded["provider"] = self.provider_override
                    return loaded
                except Exception:
                    pass
            for name in ("harness.json", ".vr-harness.json"):
                p = tpath / name
                if p.is_file():
                    try:
                        data = resolve_env_ref(read_json(p))
                        if isinstance(data, dict):
                            cfg = deep_merge(cfg, data)
                    except Exception:
                        pass
                    break
        return cfg

    def _pipeline_for_run(self, run_id: str) -> Pipeline:
        run = self.store.get_run(run_id)
        if not run:
            raise ValueError(f"run not found: {run_id}")
        return Pipeline(self.store, run.get("config") or self._effective_config())

    def _run_brief(self, run_id: str) -> dict[str, Any]:
        detail = run_detail(self.store, run_id)
        if not detail:
            raise ValueError(f"run not found: {run_id}")
        return {
            "id": detail["id"],
            "target": detail["target"],
            "status": detail["status"],
            "current_stage": detail.get("current_stage"),
            "stages": [
                {
                    "name": s["name"],
                    "status": s["status"],
                    "summary": s.get("summary"),
                    "error": s.get("error"),
                }
                for s in detail.get("stages", [])
            ],
            "counts": detail.get("counts"),
            "notes": detail.get("notes") or "",
        }

    # ----------------------------------------------------------- tool methods
    def _tool_list_runs(self) -> dict[str, Any]:
        runs = []
        for r in self.store.list_runs():
            runs.append(
                {
                    "id": r["id"],
                    "target": r["target"],
                    "status": r["status"],
                    "current_stage": r.get("current_stage"),
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                }
            )
        return {"runs": runs}

    def _tool_start_run(
        self,
        target: str,
        auto: bool = False,
        from_stage: str = "graph",
        max_slices: int | None = None,
        hypothesis: str | None = None,
        findings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        target_path = self._resolve_path(target)
        if not target_path.is_dir():
            raise ValueError(f"target directory not found: {target_path}")
        cfg = self._config_for_target(target_path)
        pipeline = Pipeline(self.store, cfg)
        hypotheses = {"__top__": hypothesis} if hypothesis else None
        run = pipeline.start_run(
            target_path,
            from_stage=from_stage,
            hypotheses=hypotheses,
            max_slices=max_slices,
            findings=findings,
            auto=bool(auto),
        )
        self.last_run_id = run["id"]
        return {"run": self._run_brief(run["id"])}

    def _tool_get_run(self, run_id: str) -> dict[str, Any]:
        return {"run": self._run_brief(run_id)}

    def _tool_get_findings(self, run_id: str) -> dict[str, Any]:
        if not self.store.get_run(run_id):
            raise ValueError(f"run not found: {run_id}")
        findings = [a["data"] for a in self.store.list_artefacts(run_id, kind="finding")]
        return {"run_id": run_id, "findings": findings}

    def _tool_get_clusters(self, run_id: str) -> dict[str, Any]:
        if not self.store.get_run(run_id):
            raise ValueError(f"run not found: {run_id}")
        clusters = [a["data"] for a in self.store.list_artefacts(run_id, kind="cluster")]
        return {"run_id": run_id, "clusters": clusters}

    def _tool_get_pocs(self, run_id: str) -> dict[str, Any]:
        if not self.store.get_run(run_id):
            raise ValueError(f"run not found: {run_id}")
        pocs = [a["data"] for a in self.store.list_artefacts(run_id, kind="poc")]
        return {"run_id": run_id, "pocs": pocs}

    def _tool_get_chains(self, run_id: str) -> dict[str, Any]:
        if not self.store.get_run(run_id):
            raise ValueError(f"run not found: {run_id}")
        chains = [a["data"] for a in self.store.list_artefacts(run_id, kind="chain")]
        return {"run_id": run_id, "chains": chains}

    def _tool_get_exploit(self, run_id: str) -> dict[str, Any]:
        if not self.store.get_run(run_id):
            raise ValueError(f"run not found: {run_id}")
        art = self.store.get_artefact(run_id, "exploit")
        return {"run_id": run_id, "exploit": art["data"] if art else None}

    def _tool_resume_run(
        self,
        run_id: str,
        action: str = "approve",
        note: str = "",
        auto: bool = False,
    ) -> dict[str, Any]:
        pipeline = self._pipeline_for_run(run_id)
        run = pipeline.resume_run(
            run_id, action=action, note=note, auto=bool(auto)
        )
        self.last_run_id = run["id"]
        return {"run": self._run_brief(run["id"])}

    def _tool_inject_finding(self, run_id: str, finding: dict[str, Any]) -> dict[str, Any]:
        if isinstance(finding, str):
            try:
                finding = json.loads(finding)
            except Exception as exc:
                raise ValueError(f"finding must be an object: {exc}") from exc
        if not isinstance(finding, dict):
            raise ValueError("finding must be an object")
        pipeline = self._pipeline_for_run(run_id)
        data = pipeline.inject_finding(run_id, finding)
        return {"finding": data}

    def _tool_update_gate(
        self, run_id: str, gate_id: str, status: str, evidence: str = ""
    ) -> dict[str, Any]:
        pipeline = self._pipeline_for_run(run_id)
        exploit = pipeline.update_gate(run_id, gate_id, status, evidence)
        gate = next((g for g in exploit.get("gates", []) if g["id"] == gate_id), None)
        return {"gate": gate, "exploit_status": exploit.get("status")}

    def _tool_add_intervention(self, run_id: str, note: str) -> dict[str, Any]:
        pipeline = self._pipeline_for_run(run_id)
        exploit = pipeline.add_intervention(run_id, note)
        return {"interventions": exploit.get("interventions", [])}

    def _tool_graph_stats(self, target: str | None = None, db: str | None = None) -> dict[str, Any]:
        graph, db_path = self._open_graph(target, db)
        try:
            stats = graph.stats()
        finally:
            graph.close()
        return {"stats": stats, "db_path": str(db_path) if db_path else db}

    def _tool_graph_reachable(
        self,
        function: str,
        target: str | None = None,
        db: str | None = None,
    ) -> dict[str, Any]:
        graph, _ = self._open_graph(target, db)
        try:
            res = graph.reachable(function)
        finally:
            graph.close()
        return {
            "entry": res["entry"],
            "files": res["files"],
            "functions": [
                {"name": f["name"], "file": f["file"], "line": f["start_line"]}
                for f in res["functions"]
            ],
        }

    def _open_graph(self, target: str | None, db: str | None) -> tuple[GraphDB, Path | None]:
        if db:
            db_path = self._resolve_path(db)
            if not db_path.exists():
                raise ValueError(f"graph db not found: {db_path}")
            return GraphDB(db_path), None
        if not target:
            raise ValueError("graph target or db is required")
        target_path = self._resolve_path(target)
        if not target_path.is_dir():
            raise ValueError(f"target directory not found: {target_path}")
        data_dir = resolve_data_dir(self._effective_config())
        cache = data_dir / "graph_cache"
        cache.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha1(str(target_path).encode("utf-8")).hexdigest()[:12]
        db_path = cache / f"{target_path.name}-{digest}.db"
        if db_path.exists():
            db_path.unlink()
        graph = GraphDB.build(target_path, db_path, config=self._effective_config())
        return graph, db_path

    def _tool_read_file(
        self, path: str, start_line: int = 1, end_line: int | None = None
    ) -> dict[str, Any]:
        p = self._resolve_path(path)
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line or 1))
        end = int(end_line) if end_line is not None else min(len(lines), start + 199)
        end = min(max(end, start), len(lines))
        chunk = "\n".join(lines[start - 1 : end]) if lines else ""
        if len(chunk) > 30000:
            chunk = chunk[:30000] + "\n...[truncated]"
        return {
            "path": str(p),
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "content": chunk,
        }

    def _tool_list_events(
        self,
        run_id: str | None = None,
        since: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        events = self.store.list_events(since=int(since or 0), run_id=run_id, limit=1000)
        lim = max(1, int(limit or 50))
        tail = events[-lim:]
        return {"events": tail, "count": len(tail)}

    def _tool_list_credentials(self) -> dict[str, Any]:
        cred_store = CredentialStore(resolve_data_dir(self._effective_config()))
        return {"credentials": cred_store.list()}

    def _tool_shell(self, command: str, timeout: int = 60) -> dict[str, Any]:
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(self.cwd),
                capture_output=True,
                text=True,
                timeout=float(timeout or 60),
            )
        except subprocess.TimeoutExpired as exc:
            return {"error": f"timeout after {timeout}s", "stdout": exc.stdout or "", "stderr": exc.stderr or ""}
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if len(stdout) > 8000:
            stdout = stdout[:8000] + "\n...[truncated]"
        if len(stderr) > 8000:
            stderr = stderr[:8000] + "\n...[truncated]"
        return {"returncode": proc.returncode, "stdout": stdout, "stderr": stderr}

    # ----------------------------------------------------------- tool runtime
    def _confirm(self, name: str, args: dict[str, Any]) -> bool:
        if self.auto_approve:
            return True
        if self.confirm_func is not None:
            try:
                return bool(self.confirm_func(name, args))
            except Exception:
                return False
        self.write(f"  allow {name}? [y/N] ")
        try:
            answer = self.input_func()
        except (EOFError, KeyboardInterrupt):
            self.write("\n")
            return False
        return str(answer).strip().lower() in ("y", "yes")

    def _display_tool_result(self, name: str, result: Any) -> str:
        if isinstance(result, dict) and result.get("error"):
            err = str(result["error"])
            return "ERROR: " + (err[:300] + "..." if len(err) > 300 else err)
        if name == "list_runs":
            return f"{len(result.get('runs', []))} run(s)"
        if name in ("start_run", "resume_run", "get_run"):
            run = result.get("run") or {}
            counts = run.get("counts") or {}
            stage_txt = f" stage={run.get('current_stage')}" if run.get("current_stage") else ""
            count_txt = (
                f" findings={counts.get('findings', 0)} clusters={counts.get('clusters', 0)} "
                f"pocs={counts.get('pocs', 0)} chains={counts.get('chains', 0)}"
                if counts
                else ""
            )
            return f"run {run.get('id')} status={run.get('status')}{stage_txt}{count_txt}"
        if name == "get_findings":
            return f"{len(result.get('findings', []))} finding(s)"
        if name == "get_clusters":
            clusters = result.get("clusters", [])
            counts: dict[str, int] = {}
            for c in clusters:
                counts[c.get("classification", "?")] = counts.get(c.get("classification", "?"), 0) + 1
            return f"{len(clusters)} cluster(s) {counts}"
        if name == "get_pocs":
            pocs = result.get("pocs", [])
            counts = {}
            for p in pocs:
                counts[p.get("status", "?")] = counts.get(p.get("status", "?"), 0) + 1
            return f"{len(pocs)} poc(s) {counts}"
        if name == "get_chains":
            return f"{len(result.get('chains', []))} chain(s)"
        if name == "get_exploit":
            exploit = result.get("exploit")
            if not exploit:
                return "no exploit artefact"
            gates = {g["id"]: g["status"] for g in exploit.get("gates", [])}
            return f"exploit status={exploit.get('status')} gates={gates}"
        if name == "inject_finding":
            f = result.get("finding") or {}
            return f"injected {f.get('id')}: {f.get('title')}"
        if name == "update_gate":
            gate = result.get("gate") or {}
            return f"gate {gate.get('id')} -> {gate.get('status')}"
        if name == "add_intervention":
            return f"{len(result.get('interventions', []))} intervention(s) recorded"
        if name == "read_file":
            return f"read {result.get('path')} lines {result.get('start_line')}-{result.get('end_line')}/{result.get('total_lines')}"
        if name == "graph_stats":
            stats = result.get("stats") or {}
            return f"graph files={stats.get('files')} functions={stats.get('functions')} edges={stats.get('edges')}"
        if name == "graph_reachable":
            return f"{len(result.get('functions', []))} function(s) in {len(result.get('files', []))} file(s)"
        if name == "list_events":
            return f"{result.get('count', 0)} event(s)"
        if name == "list_credentials":
            return f"{len(result.get('credentials', []))} credential(s)"
        if name == "shell":
            return f"rc={result.get('returncode')} stdout={len(result.get('stdout') or '')}B stderr={len(result.get('stderr') or '')}B"
        return self._compact(result, 200)

    def _execute_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        spec = TOOL_SPECS.get(name)
        if not spec:
            return {"error": f"unknown tool: {name}"}
        if self.event_sink is not None:
            self._emit("tool_start", name=name, arguments=args, mutating=spec["mutating"])
        else:
            self.write(f"tool> {name}({self._compact(args, 240)})\n")
        if spec["mutating"] and not self.auto_approve:
            if not self._confirm(name, args):
                denied_result = {"error": "user denied tool execution", "denied": True}
                if self.event_sink is not None:
                    self._emit(
                        "tool_result",
                        name=name,
                        arguments=args,
                        result=denied_result,
                        summary="denied by user",
                        error=True,
                        denied=True,
                    )
                else:
                    self.write("  denied by user\n")
                self.store.append_audit(
                    None, "chat", "chat.tool", {"name": name, "arguments": args, "denied": True}
                )
                return denied_result
        try:
            method = getattr(self, spec["method"])
            result = method(**args)
        except TypeError as exc:
            result = {"error": f"invalid arguments for {name}: {exc}"}
        except (ValueError, PipelineError, CredentialError, KeyError) as exc:
            result = {"error": str(exc)}
        except Exception as exc:
            result = {"error": f"{type(exc).__name__}: {exc}"}
        summary = self._display_tool_result(name, result)
        error_flag = isinstance(result, dict) and bool(result.get("error"))
        denied_flag = isinstance(result, dict) and bool(result.get("denied"))
        if self.event_sink is not None:
            self._emit(
                "tool_result",
                name=name,
                arguments=args,
                result=result if isinstance(result, dict) else {"result": result},
                summary=summary,
                error=error_flag,
                denied=denied_flag,
            )
        else:
            self.write(f"  -> {summary}\n")
        audit_result = result
        compacted = self._compact(result, 4000)
        self.store.append_audit(
            None,
            "chat",
            "chat.tool",
            {"name": name, "arguments": args, "result_preview": compacted, "error": error_flag},
        )
        return audit_result if isinstance(result, dict) else {"result": result}

    # ------------------------------------------------------------------ chat
    def ask(self, user_text: str) -> str:
        user_text = user_text.strip()
        if not user_text:
            return ""
        if self.client is None:
            msg = (
                f"LLM provider unavailable: {self.provider_error or 'no credential'}\n"
                "Configure a subscription with:\n"
                "  vr-harness credentials add opencode --api-key <key> --model <model> [--plan go]\n"
                "or set OPENCODE_API_KEY. To reuse your local OpenCode login/subscription without an API key:\n"
                "  run `opencode auth login` (or /connect), then use `--provider opencode-server`\n"
                "  with e.g. `--model opencode-go/deepseek-v4.1-flash`.\n"
                "Local commands still work: /help, /run, /show, /runs, /exit."
            )
            if self.event_sink is not None:
                self._emit("notice", text=msg)
            else:
                self.write(msg + "\n")
            return msg

        self.messages.append({"role": "user", "content": user_text})
        prov = self.resolved or {}
        self.store.append_audit(
            None,
            "chat",
            "chat.request",
            {
                "text": user_text,
                "provider": prov.get("provider"),
                "model": prov.get("model"),
                "base_url": prov.get("base_url"),
                "credential_id": prov.get("credential_id"),
                "session_id": self.session_id,
            },
        )
        final_text = ""
        turns = 0
        tool_trace: list[dict[str, Any]] = []
        agent_cfg = self.config.get("agent", {})
        temperature = float(agent_cfg.get("temperature", 0.2))
        tools = [spec["schema"] for spec in TOOL_SPECS.values()] if self.tools_enabled else None
        max_tokens = int(agent_cfg.get("max_tokens", 2000))
        try:
            while turns <= self.max_tool_rounds:
                turns += 1
                text_parts: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                wrote_prefix = False
                for ev in self.client.chat_stream(
                    self.messages,
                    tools=tools,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    stream=self.stream,
                ):
                    etype = ev.get("type")
                    if etype == "text_delta":
                        chunk = ev.get("text") or ""
                        if not chunk:
                            continue
                        if not wrote_prefix:
                            wrote_prefix = True
                            if self.event_sink is not None:
                                self._emit("assistant_start")
                            else:
                                self.write("assistant> ")
                        if self.event_sink is not None:
                            self._emit("assistant_delta", text=chunk)
                        else:
                            self.write(chunk)
                        text_parts.append(chunk)
                    elif etype == "tool_calls":
                        tool_calls = ev.get("tool_calls") or []
                text = "".join(text_parts)
                if wrote_prefix:
                    if self.event_sink is not None:
                        self._emit("assistant_end", text=text)
                    else:
                        self.write("\n")
                if text:
                    final_text = text
                assistant_msg: dict[str, Any] = {
                    "role": "assistant",
                    "content": text if text else None,
                }
                if tool_calls:
                    assistant_msg["tool_calls"] = tool_calls
                else:
                    assistant_msg["content"] = text
                self.messages.append(assistant_msg)
                self.store.append_audit(
                    None,
                    "chat",
                    "chat.turn",
                    {
                        "turn": turns,
                        "text": text,
                        "tool_calls": [
                            {
                                "id": tc.get("id"),
                                "name": (tc.get("function") or {}).get("name"),
                                "arguments": (tc.get("function") or {}).get("arguments"),
                            }
                            for tc in tool_calls
                        ],
                    },
                )
                if not tool_calls:
                    break
                for tc in tool_calls:
                    fn = tc.get("function") or {}
                    name = fn.get("name") or ""
                    raw_args = fn.get("arguments") or "{}"
                    tc_id = tc.get("id") or f"call_{turns}"
                    parse_error = None
                    try:
                        args = json.loads(raw_args) if raw_args.strip() else {}
                    except Exception as exc:
                        args = None
                        parse_error = str(exc)
                    if args is None or not isinstance(args, dict):
                        result = {"error": f"invalid JSON tool arguments: {parse_error}"}
                        if self.event_sink is not None:
                            self._emit("tool_start", name=name, arguments={}, mutating=False)
                            self._emit(
                                "tool_result",
                                name=name,
                                arguments={},
                                result=result,
                                summary=result["error"],
                                error=True,
                                denied=False,
                            )
                        else:
                            self.write(f"tool> {name} (invalid arguments: {parse_error})\n")
                    else:
                        result = self._execute_tool(name, args)
                    tool_trace.append({"name": name, "ok": not (isinstance(result, dict) and result.get("error"))})
                    content = json.dumps(result, default=str)
                    if len(content) > 20000:
                        content = content[:20000] + "...[truncated]"
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "name": name,
                            "content": content,
                        }
                    )
            else:
                note = "note: maximum tool-call rounds reached; stopping this turn."
                if self.event_sink is not None:
                    self._emit("notice", text=note)
                else:
                    self.write(note + "\n")
            self.store.append_audit(
                None,
                "chat",
                "chat.response",
                {"text": final_text, "turns": turns, "tools": tool_trace},
            )
            return final_text
        except ProviderError as exc:
            if self.event_sink is not None:
                self._emit("error", text=f"error: {exc}")
            else:
                self.write(f"error: {exc}\n")
            self.store.append_audit(None, "chat", "chat.error", {"error": str(exc)})
            return ""
        except KeyboardInterrupt:
            if self.event_sink is not None:
                self._emit("notice", text="[cancelled]")
            else:
                self.write("\n[cancelled]\n")
            self.store.append_audit(None, "chat", "chat.cancelled", {})
            return ""

    # --------------------------------------------------------- local commands
    def process_line(self, line: str) -> None:
        text = line.strip()
        if not text:
            return
        if text.startswith("!"):
            self._shell_passthrough(text[1:].strip())
        elif text.startswith("/"):
            self._handle_slash(text)
        else:
            self.ask(text)

    def _shell_passthrough(self, command: str) -> None:
        if not command:
            self.write("usage: !<shell command>\n")
            return
        self.write(f"$ {command}\n")
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=str(self.cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except Exception as exc:
            self.write(f"error: {exc}\n")
            return
        assert proc.stdout is not None
        try:
            for out_line in proc.stdout:
                self.write(out_line)
            rc = proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            rc = proc.wait()
            self.write("\n[cancelled]\n")
        if rc != 0:
            self.write(f"[exit {rc}]\n")

    def _print_run_brief(self, brief: dict[str, Any]) -> None:
        self.write(f"run: {brief['id']}\n")
        self.write(f"target: {brief['target']}\n")
        self.write(f"status: {brief['status']}\n")
        if brief.get("current_stage"):
            self.write(f"current_stage: {brief['current_stage']}\n")
        for stage in brief.get("stages", []):
            line = f"  [{stage['status']}] {stage['name']}"
            if stage.get("error"):
                line += f" error={stage['error']}"
            elif stage.get("summary"):
                line += " " + self._compact(stage["summary"], 200)
            self.write(line + "\n")
        counts = brief.get("counts") or {}
        if counts:
            self.write(
                "artefacts: "
                + ", ".join(f"{k}={counts.get(k, 0)}" for k in ("findings", "clusters", "pocs", "chains"))
                + "\n"
            )
        if brief.get("status") == "awaiting_checkpoint":
            self.write(
                f"paused after '{brief.get('current_stage')}'; use /resume {brief['id']} --approve [--auto] or /resume {brief['id']} --reject --note '...'\n"
            )

    def _handle_slash(self, text: str) -> None:
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            self.write(f"error: {exc}\n")
            return
        cmd = tokens[0]
        rest = tokens[1:]

        if cmd in ("/exit", "/quit"):
            self.exit_requested = True
            self.write("bye\n")
            return
        if cmd == "/help":
            self.write(HELP_TEXT)
            return
        if cmd == "/clear":
            self.messages = [{"role": "system", "content": self.system_prompt}]
            self.write("conversation cleared\n")
            return
        if cmd == "/yolo":
            self.auto_approve = not self.auto_approve
            self.write(f"auto-approve mutating tools: {'on' if self.auto_approve else 'off'}\n")
            return
        if cmd == "/target":
            if rest:
                p = self._resolve_path(rest[0])
                if not p.is_dir():
                    self.write(f"error: not a directory: {p}\n")
                    return
                self.cwd = p
            self.write(f"cwd: {self.cwd}\n")
            return
        if cmd in ("/model", "/provider"):
            prov = self.resolved or {}
            if not rest:
                if cmd == "/model":
                    self.write(f"model: {prov.get('model') or self._effective_config().get('model')}\n")
                else:
                    self.write(f"provider: {prov.get('provider') or self._effective_config().get('provider')}\n")
                self.write(f"base_url: {prov.get('base_url')}\nstyle: {prov.get('style')}\n")
                return
            if cmd == "/model":
                self.model_override = rest[0]
            else:
                self.provider_override = rest[0]
            self._setup_provider()
            if self.client is None:
                self.write(f"provider unavailable: {self.provider_error}\n")
            else:
                self.write(
                    f"using provider={self.resolved.get('provider')} model={self.resolved.get('model')} base_url={self.resolved.get('base_url')}\n"
                )
            return
        if cmd == "/credentials":
            creds = self._tool_list_credentials()["credentials"]
            if not creds:
                self.write("(no credentials)\n")
            for c in creds:
                mark = "*" if c.get("active") else " "
                self.write(
                    f"{mark} {c['id']} provider={c['provider']} kind={c['kind']} "
                    f"plan={c.get('plan') or '-'} model={c.get('model') or '-'} "
                    f"base_url={c.get('base_url') or '-'} secret={c.get('secret_source')}\n"
                )
            return
        if cmd == "/runs":
            runs = self._tool_list_runs()["runs"]
            if not runs:
                self.write("(no runs)\n")
            for r in runs:
                self.write(
                    f"{r['id']}  {r['status']:<18} stage={r.get('current_stage') or '-':<8} target={r['target']}\n"
                )
            return
        if cmd == "/run":
            if not rest:
                self.write("usage: /run <target> [--auto] [--from-stage STAGE] [--max-slices N] [--hypothesis TEXT]\n")
                return
            target = rest[0]
            auto = False
            from_stage = "graph"
            max_slices = None
            hypothesis = None
            i = 1
            while i < len(rest):
                tok = rest[i]
                if tok == "--auto":
                    auto = True
                elif tok == "--from-stage" and i + 1 < len(rest):
                    from_stage = rest[i + 1]
                    i += 1
                elif tok == "--max-slices" and i + 1 < len(rest):
                    try:
                        max_slices = int(rest[i + 1])
                    except ValueError:
                        self.write("error: --max-slices expects an integer\n")
                        return
                    i += 1
                elif tok == "--hypothesis" and i + 1 < len(rest):
                    hypothesis = rest[i + 1]
                    i += 1
                else:
                    self.write(f"error: unknown argument: {tok}\n")
                    return
                i += 1
            try:
                result = self._tool_start_run(
                    target,
                    auto=auto,
                    from_stage=from_stage,
                    max_slices=max_slices,
                    hypothesis=hypothesis,
                )
            except Exception as exc:
                self.write(f"error: {exc}\n")
                return
            self._print_run_brief(result["run"])
            return
        if cmd == "/resume":
            run_id = None
            action = "approve"
            note = ""
            auto = False
            i = 0
            while i < len(rest):
                tok = rest[i]
                if tok == "--approve":
                    action = "approve"
                elif tok == "--reject":
                    action = "reject"
                elif tok == "--note" and i + 1 < len(rest):
                    note = rest[i + 1]
                    i += 1
                elif tok == "--auto":
                    auto = True
                elif tok.startswith("-"):
                    self.write(f"error: unknown argument: {tok}\n")
                    return
                elif run_id is None:
                    run_id = tok
                else:
                    self.write(f"error: unexpected argument: {tok}\n")
                    return
                i += 1
            run_id = run_id or self._default_run_id()
            if not run_id:
                self.write("error: no run id given and no runs exist\n")
                return
            try:
                result = self._tool_resume_run(run_id, action=action, note=note, auto=auto)
            except Exception as exc:
                self.write(f"error: {exc}\n")
                return
            self._print_run_brief(result["run"])
            return
        if cmd in ("/show", "/findings", "/clusters", "/pocs", "/chains", "/exploit", "/events"):
            run_id = rest[0] if rest and not rest[0].startswith("--") else self._default_run_id()
            if cmd != "/events" and not run_id:
                self.write("error: no run id given and no runs exist\n")
                return
            if cmd == "/events":
                extra = rest[1:] if rest and not rest[0].startswith("--") else rest
                since = 0
                limit = 20
                j = 0
                while j < len(extra):
                    if extra[j] == "--since" and j + 1 < len(extra):
                        try:
                            since = int(extra[j + 1])
                        except ValueError:
                            self.write("error: --since expects an integer\n")
                            return
                        j += 1
                    elif extra[j] == "--limit" and j + 1 < len(extra):
                        try:
                            limit = int(extra[j + 1])
                        except ValueError:
                            self.write("error: --limit expects an integer\n")
                            return
                        j += 1
                    j += 1
                events = self._tool_list_events(run_id=run_id, since=since, limit=limit)["events"]
                for ev in events:
                    payload = self._compact(ev.get("payload"), 200)
                    self.write(f"{ev['seq']}  {ev['type']}  run={ev.get('run_id') or '-'}  {payload}\n")
                if not events:
                    self.write("(no events)\n")
                return
            try:
                if cmd == "/show":
                    self._print_run_brief(self._tool_get_run(run_id)["run"])
                elif cmd == "/findings":
                    for f in self._tool_get_findings(run_id)["findings"]:
                        self.write(
                            f"{f['id']}  [{f.get('classification') or f.get('kind')}]  "
                            f"{f.get('file')}:{f.get('line')}  {f.get('title')}  "
                            f"fn={f.get('function') or '-'} field={f.get('field_name') or '-'} {f.get('cwe') or ''}\n"
                        )
                elif cmd == "/clusters":
                    for c in self._tool_get_clusters(run_id)["clusters"]:
                        self.write(
                            f"{c['id']}  [{c.get('classification')}]  score={c.get('score')}  "
                            f"findings={','.join(c.get('finding_ids') or [])}  fields={c.get('fields')}\n"
                            f"    {c.get('rationale')}\n"
                        )
                elif cmd == "/pocs":
                    for p in self._tool_get_pocs(run_id)["pocs"]:
                        self.write(
                            f"{p['id']}  cluster={p['cluster_id']}  status={p['status']}  "
                            f"validated={p.get('validated')}  rc={p.get('returncode')}\n"
                        )
                elif cmd == "/chains":
                    chains = self._tool_get_chains(run_id)["chains"]
                    if not chains:
                        self.write("(no chains)\n")
                    for c in chains:
                        self.write(f"{c['id']}  clusters={c['cluster_ids']}  status={c.get('status')}\n")
                elif cmd == "/exploit":
                    exploit = self._tool_get_exploit(run_id)["exploit"]
                    if not exploit:
                        self.write("(no exploit artefact yet)\n")
                        return
                    self.write(f"exploit status: {exploit.get('status')}\n")
                    for g in exploit.get("gates", []):
                        mark = {"passed": "+", "failed": "x", "pending": "-"}.get(g["status"], "-")
                        self.write(f"  [{mark}] {g['id']}: {g['status']}\n")
                        if g.get("evidence"):
                            self.write(f"      evidence: {g['evidence']}\n")
                    for iv in exploit.get("interventions", []):
                        self.write(f"  intervention ({iv.get('actor')}): {iv.get('note')}\n")
            except Exception as exc:
                self.write(f"error: {exc}\n")
            return

        self.write(f"unknown command: {cmd} (try /help)\n")

    # ------------------------------------------------------------- REPL loop
    def run_repl(self) -> int:
        prov = self.resolved or {}
        self.write("vr-harness chat\n")
        self.write(
            f"provider={prov.get('provider') or '-'} model={prov.get('model') or '-'} "
            f"cwd={self.cwd} auto_approve={'on' if self.auto_approve else 'off'}\n"
        )
        if self.client is None:
            self.write(
                f"warning: {self.provider_error}\n"
                "Natural-language chat needs a provider credential; local /commands and !shell work now.\n"
            )
        self.write("Type /help for commands, /exit to quit. Streaming responses and tool calls appear live.\n\n")
        while not self.exit_requested:
            try:
                line = self.input_func()
            except EOFError:
                self.write("\n")
                break
            except KeyboardInterrupt:
                self.write("\n")
                continue
            if line is None:
                break
            # Allow backslash continuation for multi-line input.
            while str(line).endswith("\\"):
                line = str(line)[:-1]
                try:
                    nxt = self.input_func()
                except EOFError:
                    break
                line = line + "\n" + str(nxt)
            self.process_line(str(line))
        return 0


def run_repl_with_prompt(session: ChatSession) -> int:
    """REPL variant that prints a `you> ` prompt before each line."""
    prov = session.resolved or {}
    session.write("vr-harness chat\n")
    session.write(
        f"provider={prov.get('provider') or '-'} model={prov.get('model') or '-'} "
        f"cwd={session.cwd} auto_approve={'on' if session.auto_approve else 'off'}\n"
    )
    if session.client is None:
        session.write(
            f"warning: {session.provider_error}\n"
            "Natural-language chat needs a provider credential; local /commands and !shell work now.\n"
        )
    session.write("Type /help for commands, /exit to quit.\n\n")
    while not session.exit_requested:
        session.write("you> ")
        try:
            line = input()
        except EOFError:
            session.write("\n")
            break
        except KeyboardInterrupt:
            session.write("\n")
            continue
        while line.endswith("\\"):
            line = line[:-1]
            try:
                nxt = input("...> ")
            except EOFError:
                break
            line = line + "\n" + nxt
        session.process_line(line)
    return 0
