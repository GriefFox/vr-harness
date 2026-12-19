"""Run report generation (Markdown/JSON/SARIF) and portable run bundle export."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

from . import __version__
from .store import Store
from .util import now_iso


def _load_run(store: Store, run_id: str) -> dict[str, Any]:
    run = store.get_run(run_id)
    if not run:
        raise ValueError(f"run not found: {run_id}")
    return run


def _artefacts(store: Store, run_id: str, kind: str) -> list[dict[str, Any]]:
    return [a["data"] for a in store.list_artefacts(run_id, kind=kind)]


def build_report_data(store: Store, run_id: str) -> dict[str, Any]:
    run = _load_run(store, run_id)
    findings = _artefacts(store, run_id, "finding")
    clusters = _artefacts(store, run_id, "cluster")
    pocs = _artefacts(store, run_id, "poc")
    chains = _artefacts(store, run_id, "chain")
    exploit_art = store.get_artefact(run_id, "exploit")
    exploit = exploit_art["data"] if exploit_art else None
    fuzz_art = store.get_artefact(run_id, "fuzz")
    fuzz = fuzz_art["data"] if fuzz_art else None
    graph_art = store.get_artefact(run_id, "graph")
    recon_art = store.get_artefact(run_id, "recon")
    slices_art = store.get_artefact(run_id, "slices")
    triage_art = store.get_artefact(run_id, "triage")
    audits = store.list_audits(run_id)
    events = store.list_events(since=0, run_id=run_id, limit=10000)
    cls_counts: dict[str, int] = {}
    for c in clusters:
        label = str(c.get("classification") or "unknown")
        cls_counts[label] = cls_counts.get(label, 0) + 1
    recon_data = recon_art["data"] if recon_art else None
    recon_summary = None
    if isinstance(recon_data, dict):
        recon_summary = {
            "components": len(recon_data.get("components") or []),
            "entries": len(recon_data.get("entries") or []),
            "slices": len(recon_data.get("slices") or []),
            "top_slices": (recon_data.get("slices") or [])[:20],
        }
    return {
        "schema": "vr-harness-report/1",
        "tool": {"name": "vr-harness", "version": __version__},
        "generated_at": now_iso(),
        "run": {
            "id": run["id"],
            "target": run["target"],
            "status": run["status"],
            "current_stage": run.get("current_stage"),
            "stages": run.get("stages") or [],
            "notes": run.get("notes") or "",
            "created_at": run.get("created_at"),
            "updated_at": run.get("updated_at"),
            "config_summary": {
                "provider": (run.get("config") or {}).get("provider"),
                "model": (run.get("config") or {}).get("model"),
                "checkpoints": (run.get("config") or {}).get("checkpoints"),
            },
        },
        "summary": {
            "findings": len(findings),
            "clusters": len(clusters),
            "classifications": cls_counts,
            "pocs": len(pocs),
            "fuzz_crashes": sum(1 for p in pocs if p.get("harness_mode") == "fuzz"),
            "chains": len(chains),
            "gates": {
                g.get("id"): g.get("status")
                for g in ((exploit or {}).get("gates") or [])
            },
            "audits": len(audits),
            "events": len(events),
        },
        "graph": graph_art["data"] if graph_art else None,
        "recon": recon_summary,
        "slices": slices_art["data"] if slices_art else None,
        "triage": triage_art["data"] if triage_art else None,
        "findings": findings,
        "clusters": clusters,
        "pocs": pocs,
        "chains": chains,
        "exploit": exploit,
        "fuzz": fuzz,
    }


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return text.strip()


def render_markdown(data: dict[str, Any]) -> str:
    run = data["run"]
    summary = data["summary"]
    lines: list[str] = []
    lines.append(f"# vr-harness report — {run['id']}")
    lines.append("")
    lines.append(f"- **Target:** `{run['target']}`")
    lines.append(f"- **Status:** `{run['status']}`")
    lines.append(f"- **Created:** {run.get('created_at')}")
    lines.append(f"- **Updated:** {run.get('updated_at')}")
    lines.append(f"- **Generated:** {data['generated_at']}")
    lines.append(f"- **Tool:** vr-harness {data['tool']['version']}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Findings | {summary['findings']} |")
    lines.append(f"| Clusters | {summary['clusters']} |")
    lines.append(f"| Classifications | {_md_cell(json.dumps(summary['classifications'], sort_keys=True))} |")
    lines.append(f"| PoCs | {summary['pocs']} |")
    lines.append(f"| Chains | {summary['chains']} |")
    lines.append(f"| Audits | {summary['audits']} |")
    lines.append("")
    if data.get("graph"):
        g = data["graph"]
        lines.append("## Graph")
        lines.append("")
        lines.append(
            f"{g.get('files', 0)} files · {g.get('functions', 0)} functions · "
            f"{g.get('types', 0)} types · {g.get('edges', 0)} edges "
            f"({g.get('synthetic_edges', 0)} synthetic)"
        )
        parsers = g.get("parsers")
        if parsers:
            lines.append(f"\nParsers: `{json.dumps(parsers, sort_keys=True)}`")
        lines.append("")
    if data.get("recon"):
        r = data["recon"]
        lines.append("## Recon")
        lines.append("")
        lines.append(
            f"{r.get('components', 0)} components · {r.get('entries', 0)} entries · "
            f"{r.get('slices', 0)} slices"
        )
        if r.get("top_slices"):
            lines.append("")
            lines.append("Top slices:")
            for s in r["top_slices"][:10]:
                lines.append(
                    f"- `{s.get('id')}` {s.get('entry')} ({s.get('entry_file')}) score={s.get('score')} "
                    f"functions={s.get('function_count')}"
                )
        lines.append("")
    lines.append("## Stages")
    lines.append("")
    lines.append("| Stage | Status | Summary | Error |")
    lines.append("| --- | --- | --- | --- |")
    for stage in run.get("stages") or []:
        sm = stage.get("summary")
        lines.append(
            f"| {stage.get('name')} | {stage.get('status')} | "
            f"{_md_cell(json.dumps(sm, sort_keys=True) if sm else '')} | {_md_cell(stage.get('error'))} |"
        )
    lines.append("")
    lines.append("## Clusters")
    lines.append("")
    if not data["clusters"]:
        lines.append("No clusters.")
        lines.append("")
    for c in data["clusters"]:
        lines.append(
            f"### {c.get('id')} · {c.get('classification')} · score {c.get('score')}"
        )
        lines.append("")
        lines.append(f"- **Rationale:** {c.get('rationale') or ''}")
        if c.get("fields"):
            lines.append(f"- **Fields:** {', '.join(str(x) for x in c['fields'])}")
        if c.get("functions"):
            lines.append(f"- **Functions:** {', '.join(str(x) for x in c['functions'])}")
        if c.get("entries"):
            lines.append(f"- **Entries:** {', '.join(str(x) for x in c['entries'])}")
        if c.get("files"):
            lines.append(f"- **Files:** {', '.join(str(x) for x in c['files'])}")
        lines.append(f"- **Findings:** {', '.join(str(x) for x in (c.get('finding_ids') or []))}")
        lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not data["findings"]:
        lines.append("No findings.")
        lines.append("")
    else:
        lines.append("| ID | Cluster | Class | Lens | CWE | Location | Title | Field | Sink |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for f in data["findings"]:
            loc = f"{f.get('file', '')}:{f.get('line', '')}"
            lines.append(
                f"| {_md_cell(f.get('id'))} | {_md_cell(f.get('cluster_id'))} | "
                f"{_md_cell(f.get('classification'))} | {_md_cell(f.get('lens'))} | "
                f"{_md_cell(f.get('cwe'))} | {_md_cell(loc)} | {_md_cell(f.get('title'))} | "
                f"{_md_cell(f.get('field_name'))} | {_md_cell(f.get('sink'))} |"
            )
        lines.append("")
    lines.append("## PoCs")
    lines.append("")
    if not data["pocs"]:
        lines.append("No PoCs.")
        lines.append("")
    for p in data["pocs"]:
        m = p.get("measurement") or {}
        lines.append(
            f"- **{p.get('id')}** ({p.get('cluster_id')}) — `{p.get('status')}` "
            f"mode={p.get('harness_mode') or '-'} matched={m.get('matched')!r} "
            f"rc={p.get('returncode')}"
        )
        if p.get("command"):
            lines.append(f"  - command: `{p.get('command')}`")
        if p.get("harness_path"):
            lines.append(f"  - harness: `{p.get('harness_path')}`")
        if p.get("note"):
            lines.append(f"  - note: {p.get('note')}")
    lines.append("")
    lines.append("## Chains")
    lines.append("")
    if not data["chains"]:
        lines.append("No chains.")
        lines.append("")
    for c in data["chains"]:
        lines.append(
            f"### {c.get('id')} · {c.get('strategy') or 'chain'} · {', '.join(c.get('cluster_ids') or [])}"
        )
        lines.append("")
        if c.get("verification_status") or c.get("status"):
            lines.append(f"- verification status: `{c.get('verification_status') or c.get('status')}`")
        for step in c.get("composition") or []:
            lines.append(f"- {step}")
        for cmp_item in c.get("effect_comparison") or []:
            lines.append(
                f"  - phase {cmp_item.get('phase')} matched={cmp_item.get('matched')}: "
                f"{cmp_item.get('delta')} ({cmp_item.get('evidence')})"
            )
        lines.append("")
    lines.append("## Exploit")
    lines.append("")
    exploit = data.get("exploit")
    if not exploit:
        lines.append("No exploit artefact.")
        lines.append("")
    else:
        sm = exploit.get("state_machine") or {}
        lines.append(
            f"Status: **{exploit.get('status')}**"
            + (f" · state `{sm.get('current_state')}` (terminal={sm.get('terminal')})" if sm else "")
        )
        if exploit.get("leak_analysis"):
            lines.append(f"Parsed leak/address candidates: {len(exploit.get('leak_analysis') or [])}")
        if exploit.get("payload_phase_configs"):
            lines.append(f"Structured payload phase configs: {len(exploit.get('payload_phase_configs') or [])} chain(s)")
        lines.append("")
        lines.append("| Gate | Status | Evidence | Updated by |")
        lines.append("| --- | --- | --- | --- |")
        for gate in exploit.get("gates") or []:
            lines.append(
                f"| {_md_cell(gate.get('title') or gate.get('id'))} | {gate.get('status')} | "
                f"{_md_cell(gate.get('evidence'))} | {_md_cell(gate.get('updated_by'))} |"
            )
        lines.append("")
        interventions = exploit.get("interventions") or []
        if interventions:
            lines.append("Interventions:")
            for item in interventions:
                lines.append(f"- [{item.get('at')}] {item.get('actor')}: {item.get('note')}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_sarif(data: dict[str, Any]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in data.get("findings") or []:
        rule_id = str(f.get("cwe") or f.get("lens") or "vr-harness-finding")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": str(f.get("lens") or "finding"),
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                "properties": {"tags": [str(f.get("lens") or "")]},
            }
        cls = str(f.get("classification") or "")
        level = "error" if cls == "real" else ("note" if cls == "noise" else "warning")
        message = str(f.get("title") or "finding")
        if f.get("evidence"):
            message += f" — {f.get('evidence')}"
        if f.get("cluster_id"):
            message += f" [cluster {f.get('cluster_id')} {cls}]"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "properties": {
                "id": f.get("id"),
                "cluster_id": f.get("cluster_id"),
                "classification": f.get("classification"),
                "lens": f.get("lens"),
                "kind": f.get("kind"),
                "cwe": f.get("cwe"),
                "function": f.get("function"),
                "field_name": f.get("field_name"),
                "sink": f.get("sink"),
                "confidence": f.get("confidence"),
                "reachable": f.get("reachable"),
            },
        }
        file_val = f.get("file")
        if file_val:
            region: dict[str, Any] = {}
            try:
                if f.get("line"):
                    region["startLine"] = int(f.get("line"))
            except (TypeError, ValueError):
                pass
            physical: dict[str, Any] = {
                "artifactLocation": {"uri": str(file_val)},
            }
            if region:
                physical["region"] = region
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vr-harness",
                        "version": data["tool"]["version"],
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": data["run"]["id"]},
                "results": results,
                "properties": {
                    "target": data["run"]["target"],
                    "status": data["run"]["status"],
                    "generated_at": data["generated_at"],
                },
            }
        ],
    }


def render_report(store: Store, run_id: str, fmt: str = "md") -> str:
    normalized = (fmt or "md").strip().lower()
    data = build_report_data(store, run_id)
    if normalized in ("md", "markdown"):
        return render_markdown(data)
    if normalized == "json":
        return json.dumps(data, indent=2, default=str) + "\n"
    if normalized == "sarif":
        return json.dumps(render_sarif(data), indent=2, default=str) + "\n"
    raise ValueError(f"unsupported report format: {fmt} (expected md, json, or sarif)")


def build_bundle_bytes(store: Store, run_id: str, *, include_graph: bool = False) -> bytes:
    run = _load_run(store, run_id)
    data = build_report_data(store, run_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.md", render_markdown(data))
        zf.writestr("report.json", json.dumps(data, indent=2, default=str))
        zf.writestr(
            "artefacts.json",
            json.dumps(
                [
                    {
                        "id": a["id"],
                        "kind": a["kind"],
                        "stage": a["stage"],
                        "created_at": a.get("created_at"),
                        "data": a["data"],
                    }
                    for a in store.list_artefacts(run_id)
                ],
                indent=2,
                default=str,
            ),
        )
        zf.writestr(
            "audit.json",
            json.dumps(store.list_audits(run_id), indent=2, default=str),
        )
        zf.writestr(
            "events.json",
            json.dumps(store.list_events(since=0, run_id=run_id, limit=10000), indent=2, default=str),
        )
        zf.writestr(
            "manifest.json",
            json.dumps(
                {
                    "schema": "vr-harness-bundle/1",
                    "created_at": now_iso(),
                    "run_id": run_id,
                    "target": run["target"],
                    "include_graph": bool(include_graph),
                },
                indent=2,
            ),
        )
        run_dir = store.run_dir(run_id)
        for path in sorted(run_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(run_dir)
            name = str(rel)
            if name in ("graph.db", "graph.db-wal", "graph.db-shm") and not include_graph:
                continue
            if name.startswith("pocs/") and "." not in path.name:
                # Skip compiled harness binaries in the bundle; keep sources/scripts.
                continue
            arcname = f"files/{name}"
            try:
                zf.write(path, arcname)
            except OSError:
                continue
    return buf.getvalue()


def export_bundle(
    store: Store,
    run_id: str,
    output_path: str | Path,
    *,
    include_graph: bool = False,
) -> dict[str, Any]:
    _load_run(store, run_id)
    out = Path(output_path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = build_bundle_bytes(store, run_id, include_graph=include_graph)
    out.write_bytes(payload)
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        entries = zf.namelist()
    return {
        "run_id": run_id,
        "path": str(out.resolve()),
        "bytes": len(payload),
        "entries": len(entries),
        "files": entries,
        "include_graph": bool(include_graph),
    }
