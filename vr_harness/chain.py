from __future__ import annotations

from itertools import combinations
from typing import Any

from .util import now_iso

WRITE_SINKS = {
    "memcpy",
    "memmove",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "snprintf",
    "Stream_Write",
    "write",
}
LEAK_LENSES = {"format_string", "info_leak", "out_of_bounds_read"}
WRITE_KINDS = {"field_sink", "tainted_sink", "unsafe_sink", "fixed_buffer_copy"}
ROLE_ORDER = {"leak": 0, "corrupt": 1, "write": 2, "source": 3, "latent": 4, "primitive": 5}


def _cluster_findings(
    cluster: dict[str, Any], findings_by_cluster: dict[str, list[dict[str, Any]]] | None
) -> list[dict[str, Any]]:
    if findings_by_cluster is None:
        return list(cluster.get("findings") or [])
    return findings_by_cluster.get(cluster["id"], [])


def _primitive_summary(
    cluster: dict[str, Any],
    findings_by_cluster: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    kinds = set(cluster.get("kinds") or [])
    lenses = set(cluster.get("lenses") or [])
    fields = list(cluster.get("fields") or [])
    functions = list(cluster.get("functions") or [])
    findings = _cluster_findings(cluster, findings_by_cluster)
    sinks = sorted({str(f.get("sink")) for f in findings if f.get("sink")})
    cwes = sorted({str(f.get("cwe")) for f in findings if f.get("cwe")})
    evidence: list[dict[str, Any]] = []
    for f in findings:
        evidence.append(
            {
                "id": f.get("id"),
                "kind": f.get("kind"),
                "lens": f.get("lens"),
                "cwe": f.get("cwe"),
                "title": f.get("title"),
                "file": f.get("file"),
                "line": f.get("line"),
                "function": f.get("function"),
                "field": f.get("field_name"),
                "field_expr": f.get("field_expr"),
                "sink": f.get("sink"),
                "evidence": f.get("evidence"),
            }
        )

    if kinds & {"format_string"} or lenses & LEAK_LENSES or "CWE-134" in cwes:
        primitive = "leak"
        role = "leak"
        description = "format/over-read disclosure primitive" + (
            f" via field {fields[0]}" if fields else ""
        )
    elif kinds & WRITE_KINDS or any(s in WRITE_SINKS for s in sinks):
        primitive = "write"
        role = "write"
        sink_txt = f" into {', '.join(sinks[:3])}" if sinks else ""
        description = (
            "attacker-influenced data used by a dangerous sink"
            + sink_txt
            + (f" via field {fields[0]}" if fields else "")
        )
    elif "field_source" in kinds:
        primitive = "source"
        role = "source"
        description = "attacker-controlled value stored for later use"
    elif "integer_overflow_alloc" in lenses or "CWE-190" in cwes:
        primitive = "corruption"
        role = "corrupt"
        description = "tainted length/size arithmetic feeding an allocation or copy"
    elif "pattern" in kinds:
        primitive = "latent-pattern"
        role = "latent"
        description = "validated pattern primitive"
    else:
        primitive = "primitive"
        role = "primitive"
        description = "validated finding cluster"
    return {
        "cluster_id": cluster["id"],
        "classification": cluster.get("classification"),
        "primitive": primitive,
        "role": role,
        "description": description,
        "kinds": sorted(kinds),
        "lenses": sorted(lenses),
        "fields": fields,
        "functions": functions,
        "files": list(cluster.get("files") or []),
        "entries": list(cluster.get("entries") or []),
        "sinks": sinks,
        "cwes": cwes,
        "finding_ids": list(cluster.get("finding_ids") or []),
        "evidence": evidence[:12],
    }


def _phase_action(summary: dict[str, Any], cluster: dict[str, Any]) -> tuple[str, str, str]:
    role = summary["role"]
    fields = summary.get("fields") or []
    funcs = summary.get("functions") or []
    sinks = summary.get("sinks") or []
    field_txt = ", ".join(fields) if fields else "the affected state"
    fn_txt = ", ".join(funcs[:3]) if funcs else "target entry"
    sink_txt = ", ".join(sinks[:3]) if sinks else "the sink"
    if role == "leak":
        return (
            f"Drive {fn_txt} with a disclosure payload to leak memory reachable through {field_txt}",
            f"Leak a pointer/address value from {field_txt} that can defeat ASLR/canaries",
            f"format/overread payload for {sink_txt}",
        )
    if role == "corrupt":
        return (
            f"Trigger the tainted size/length path in {fn_txt} so {field_txt} exceeds its allocation",
            f"Corrupt adjacent heap/stack state through attacker-controlled length around {field_txt}",
            f"oversized length/value for {field_txt}",
        )
    if role == "write":
        return (
            f"Drive {fn_txt} and place attacker-controlled bytes through {field_txt} into {sink_txt}",
            f"Write attacker-controlled bytes past the bounds of the buffer fed by {field_txt}",
            f"controlled data + oversized length for {sink_txt}",
        )
    if role == "source":
        return (
            f"Feed attacker input into {fn_txt} to populate {field_txt}",
            f"Retain attacker-controlled value in {field_txt} for a later sink",
            f"input bytes for {field_txt}",
        )
    return (
        f"Exercise {fn_txt} with the validated payload for {cluster['id']}",
        f"Reproduce the measured primitive for {cluster['id']}",
        f"evidence-derived payload for {fields[0] if fields else cluster['id']}",
    )


def build_chains(
    clusters: list[dict[str, Any]],
    pocs: list[dict[str, Any]],
    findings: list[dict[str, Any]] | None = None,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build payload-oriented composition plans from dynamically validated clusters."""
    confirmed_pocs = {p["cluster_id"]: p for p in pocs if p.get("status") == "confirmed"}
    validated = [c for c in clusters if c["id"] in confirmed_pocs]
    validated.sort(key=lambda c: c["id"])
    if len(validated) < 2:
        return []
    findings_by_cluster: dict[str, list[dict[str, Any]]] = {}
    for finding in findings or []:
        cid = finding.get("cluster_id")
        if cid:
            findings_by_cluster.setdefault(str(cid), []).append(finding)
    summaries = {c["id"]: _primitive_summary(c, findings_by_cluster) for c in validated}

    pairs = list(combinations(validated, 2))

    def pair_rank(pair: tuple[dict[str, Any], dict[str, Any]]) -> tuple[int, int, str, str]:
        a, b = summaries[pair[0]["id"]], summaries[pair[1]["id"]]
        roles = {a["role"], b["role"]}
        has_write = any(r in ("write", "corrupt") for r in roles)
        has_leak = "leak" in roles
        distinct = a["primitive"] != b["primitive"]
        if has_leak and has_write:
            combo = 0  # leak -> write is the canonical composition
        elif has_write and distinct:
            combo = 1
        elif distinct:
            combo = 2
        else:
            combo = 3
        shared_files = set(a["files"]) & set(b["files"])
        return (combo, len(shared_files), pair[0]["id"], pair[1]["id"])

    chains: list[dict[str, Any]] = []
    for idx, pair in enumerate(sorted(pairs, key=pair_rank)[:10], start=1):
        ordered = sorted(
            pair,
            key=lambda c: (
                ROLE_ORDER.get(summaries[c["id"]]["role"], 9),
                c["id"],
            ),
        )
        prims = [summaries[c["id"]] for c in ordered]
        roles = {p["role"] for p in prims}
        if "leak" in roles and roles & {"write", "corrupt"}:
            strategy = "leak-then-write"
        elif any(p["role"] in ("write", "corrupt") for p in prims) and len(roles) > 1:
            strategy = "corrupt-then-write"
        else:
            strategy = "sequential-primitives"
        chain_id = f"chain-{idx:03d}"
        phases: list[dict[str, Any]] = []
        for phase_no, (cluster, prim) in enumerate(zip(ordered, prims), start=1):
            action, expected, payload_hint = _phase_action(prim, cluster)
            poc = confirmed_pocs[cluster["id"]]
            phases.append(
                {
                    "phase": phase_no,
                    "cluster_id": cluster["id"],
                    "role": prim["role"],
                    "primitive": prim["primitive"],
                    "action": action,
                    "expected_effect": expected,
                    "payload_hint": payload_hint,
                    "fields": prim["fields"],
                    "functions": prim["functions"],
                    "files": prim["files"],
                    "entries": prim["entries"],
                    "sinks": prim["sinks"],
                    "cwes": prim["cwes"],
                    "evidence": prim["evidence"][:6],
                    "poc_id": poc["id"],
                    "poc_status": poc.get("status"),
                    "harness_path": poc.get("harness_path"),
                    "poc_function": (poc.get("measurement") or {}).get("function")
                    or poc.get("harness_function"),
                    "matched": (poc.get("measurement") or {}).get("matched"),
                }
            )
        preconditions = [
            f"cluster {ordered[0]['id']} validated by PoC {confirmed_pocs[ordered[0]['id']]['id']}",
            f"cluster {ordered[1]['id']} validated by PoC {confirmed_pocs[ordered[1]['id']]['id']}",
            "both primitives are reachable from the same target session/process",
        ]
        composition = [
            f"Phase {p['phase']} [{p['cluster_id']} · {p['role']}]: {p['action']} ({p['payload_hint']})"
            for p in phases
        ]
        if strategy == "leak-then-write":
            composition.append(
                "Use the phase-1 leaked value to compute addresses/offsets for the phase-2 write payload, then re-run both phases in one session."
            )
        elif strategy == "corrupt-then-write":
            composition.append(
                "Use the phase-1 corruption to reshape allocator/object state before invoking the phase-2 write primitive in the same process."
            )
        else:
            composition.append(
                "Run the primitives back-to-back in one session and verify their effects compose without losing state."
            )
        payload_plan = {
            "strategy": strategy,
            "phases": phases,
            "constraints": [
                "single target process/session for ordered phases",
                "preserve connection/session state between phases",
                "record raw input/output bytes and measured addresses for each phase",
            ],
            "checks": [
                f"reproduce {p['poc_id']} effect for {p['cluster_id']} under sanitizer" for p in phases
            ]
            + ["measure combined effect with both primitives in one run"],
            "lab_command_hooks": {
                "compose": "exploit.lab.compose_command (per-chain template: {chain_id} {cluster_ids} {poc_ids})",
                "execute": "exploit.lab.exec_command (per-chain template: {chain_id} {target} {run_dir})",
            },
        }
        chains.append(
            {
                "id": chain_id,
                "cluster_ids": [ordered[0]["id"], ordered[1]["id"]],
                "primitives": prims,
                "strategy": strategy,
                "preconditions": preconditions,
                "composition": composition,
                "phases": phases,
                "payload_plan": payload_plan,
                "status": "planned",
                "poc_ids": [
                    confirmed_pocs[ordered[0]["id"]]["id"],
                    confirmed_pocs[ordered[1]["id"]]["id"],
                ],
                "created_at": now_iso(),
            }
        )
    return chains
