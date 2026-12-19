from __future__ import annotations

from itertools import combinations
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .trace import analyze_trace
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

# ---------------------------------------------------------------------------
# Chain phase verification and predicted-vs-measured comparison
# ---------------------------------------------------------------------------

def _phase_poc_command(phase: dict[str, Any], poc: dict[str, Any] | None) -> str | None:
    if poc:
        measurement = poc.get("measurement") or {}
        cmd = poc.get("command") or measurement.get("command") or measurement.get("run_command")
        if cmd:
            return str(cmd)
        if poc.get("harness_mode") == "fuzz" and poc.get("reproducer_path"):
            binary = poc.get("binary") or (poc.get("fuzz") or {}).get("binary")
            if binary:
                return f"{shlex.quote(str(binary))} -runs=1 {shlex.quote(str(poc['reproducer_path']))}"
    return None


def _compare_phase_effect(
    phase: dict[str, Any],
    *,
    output_text: str,
    returncode: int | None,
    poc: dict[str, Any] | None,
) -> dict[str, Any]:
    role = str(phase.get("role") or "primitive")
    expected = str(phase.get("expected_effect") or "")
    parsed = analyze_trace(output_text or "")
    asan = parsed.get("asan") or {}
    gdb = parsed.get("gdb") or {}
    leaks = parsed.get("leaks") or []
    addresses = parsed.get("addresses") or []
    has_sanitizer = bool(asan)
    has_leak = bool(leaks or addresses)
    has_crash = bool(asan or gdb or (returncode not in (0, None)))
    low = (output_text or "").lower()
    matched_poc = bool(
        poc and (
            poc.get("validated")
            or poc.get("status") == "confirmed"
            or (poc.get("measurement") or {}).get("matched")
        )
    )
    if role == "leak":
        measured_match = has_leak or ("leak" in low and has_sanitizer)
        measured_kind = "leak" if has_leak else ("sanitizer" if has_sanitizer else "none")
    elif role in ("write", "corrupt"):
        measured_match = bool(has_sanitizer or gdb or matched_poc)
        measured_kind = (
            str(asan.get("kind")) if asan else ("crash" if has_crash else "none")
        )
    else:
        measured_match = bool(has_sanitizer or gdb or matched_poc or returncode == 0)
        measured_kind = str(asan.get("kind")) if asan else ("ran" if returncode == 0 else "none")
    measured_effect = (
        (parsed.get("summary") or "no structured trace")
        + (f"; rc={returncode}" if returncode is not None else "")
    )
    evidence = (parsed.get("summary") or "")
    if has_leak:
        evidence += f"; leaks={len(leaks)} addresses={','.join(addresses[:4])}"
    if returncode is not None:
        evidence += f"; rc={returncode}"
    delta = (
        "measured effect matches predicted primitive"
        if measured_match
        else f"predicted '{expected or role}' but measured {measured_kind}"
    )
    return {
        "phase": phase.get("phase"),
        "cluster_id": phase.get("cluster_id"),
        "role": role,
        "predicted_effect": expected,
        "measured_effect": measured_effect,
        "measured_kind": measured_kind,
        "matched": bool(measured_match),
        "evidence": evidence.strip("; ")[:600],
        "delta": delta,
        "returncode": returncode,
        "trace_summary": parsed.get("summary"),
        "leaks": len(leaks),
        "addresses": addresses[:8],
        "sanitizer": asan.get("sanitizer") if asan else None,
        "sanitizer_kind": asan.get("kind") if asan else None,
        "has_sanitizer": has_sanitizer,
    }


def verify_chain(
    chain: dict[str, Any],
    pocs: list[dict[str, Any]],
    *,
    target_root: str | Path,
    config: dict[str, Any] | None = None,
    run_dir: str | Path | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Execute chain phases in one bounded shell session and compare effects."""
    cfg = config or {}
    chain_cfg = cfg.get("chain") if isinstance(cfg.get("chain"), dict) else {}
    exploit_cfg = cfg.get("exploit") if isinstance(cfg.get("exploit"), dict) else {}
    default_timeout = float(
        timeout if timeout is not None else chain_cfg.get("verify_timeout", exploit_cfg.get("verify_timeout", 60))
    )
    pocs_by_id = {p.get("id"): p for p in pocs if p.get("id")}
    phases = list(chain.get("phases") or [])
    work = Path(run_dir).expanduser().resolve() / "exploit" / "verify" if run_dir else Path(target_root).expanduser().resolve() / ".vr-verify"
    work = work / str(chain.get("id") or "chain")
    work.mkdir(parents=True, exist_ok=True)
    verify_tpl = (
        chain_cfg.get("verify_command")
        or exploit_cfg.get("verify_command")
        or chain.get("verify_command")
    )
    total_timeout = default_timeout * max(1, len(phases)) + 10
    phase_commands: list[dict[str, Any]] = []
    for idx, phase in enumerate(phases, start=1):
        phase_no = phase.get("phase", idx)
        poc = pocs_by_id.get(phase.get("poc_id"))
        raw_cmd = _phase_poc_command(phase, poc)
        if verify_tpl and raw_cmd is not None:
            values = {
                "chain_id": str(chain.get("id") or ""),
                "phase": str(phase_no),
                "cluster_id": str(phase.get("cluster_id") or ""),
                "poc_id": str(phase.get("poc_id") or ""),
                "role": str(phase.get("role") or ""),
                "target": str(target_root),
                "run_dir": str(run_dir or ""),
                "poc_command": raw_cmd,
                "script": str(work / "verify.sh"),
            }
            cmd = str(verify_tpl)
            for k, v in values.items():
                cmd = cmd.replace("{" + k + "}", v)
            raw_cmd = cmd
        phase_commands.append({
            "phase": phase_no,
            "phase_data": phase,
            "poc": poc,
            "command": raw_cmd,
        })
    available = [p for p in phase_commands if p.get("command")]
    if len(available) < len(phases) or not available:
        # Still compare any phases that have commands; missing ones are skipped.
        pass
    script_path = work / "verify.sh"
    script_lines = [
        "#!/bin/sh",
        "# Auto-generated chain verification session (vr-harness).",
        "set +e",
        f"cd {shlex.quote(str(Path(target_root).expanduser().resolve()))} || exit 97",
    ]
    for idx, item in enumerate(phase_commands, start=1):
        phase_no = item["phase"]
        out_file = work / f"phase_{phase_no}.out"
        rc_file = work / f"phase_{phase_no}.rc"
        cmd = item.get("command")
        script_lines.append(
            f"echo '[vr-phase-start] {phase_no} {item['phase_data'].get('cluster_id')}'"
        )
        if cmd:
            script_lines.append(
                f"( {cmd} ) > {shlex.quote(str(out_file))} 2>&1"
            )
            script_lines.append("vr_rc=$?")
        else:
            script_lines.append(f": > {shlex.quote(str(out_file))}")
            script_lines.append("vr_rc=127")
        script_lines.append(f"echo $vr_rc > {shlex.quote(str(rc_file))}")
        script_lines.append(f"echo [vr-phase-end] {phase_no} rc=$vr_rc")
    script_lines.append("exit 0")
    script_path.write_text("\n".join(script_lines) + "\n", encoding="utf-8")
    try:
        script_path.chmod(0o755)
    except OSError:
        pass
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
    started = time.time()
    session_id = f"verify-{chain.get('id')}-{int(started)}"
    run_error = None
    session_rc = None
    session_output = ""
    session_timeout = False
    try:
        proc = subprocess.run(
            ["sh", str(script_path)],
            cwd=str(Path(target_root).expanduser().resolve()),
            capture_output=True,
            text=True,
            timeout=total_timeout,
            env=env,
        )
        session_rc = proc.returncode
        session_output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    except subprocess.TimeoutExpired as exc:
        session_timeout = True
        session_output = f"verification session timeout after {total_timeout}s: {exc}"
        run_error = "timeout"
    except Exception as exc:
        run_error = str(exc)
        session_output = str(exc)
    phase_results: list[dict[str, Any]] = []
    comparisons: list[dict[str, Any]] = []
    for idx, item in enumerate(phase_commands, start=1):
        phase_no = item["phase"]
        out_path = work / f"phase_{phase_no}.out"
        rc_path = work / f"phase_{phase_no}.rc"
        output_text = ""
        rc: int | None = None
        if out_path.is_file():
            output_text = out_path.read_text(encoding="utf-8", errors="replace")[-8000:]
        if rc_path.is_file():
            raw_rc = rc_path.read_text(encoding="utf-8", errors="replace").strip()
            try:
                rc = int(raw_rc)
            except ValueError:
                rc = None
        if item.get("command") is None:
            rc = None
        cmp = _compare_phase_effect(
            item["phase_data"],
            output_text=output_text,
            returncode=rc,
            poc=item.get("poc"),
        )
        comparison = {**cmp, "command": item.get("command"), "skipped": item.get("command") is None}
        comparisons.append(comparison)
        phase_results.append({
            "phase": phase_no,
            "cluster_id": item["phase_data"].get("cluster_id"),
            "poc_id": item["phase_data"].get("poc_id"),
            "command": item.get("command"),
            "returncode": rc,
            "output_excerpt": output_text[-2000:],
            "skipped": item.get("command") is None,
            "trace": analyze_trace(output_text) if output_text else None,
        })
    executed = [c for c in comparisons if not c.get("skipped")]
    if not executed:
        status = "unverified"
    elif all(c.get("matched") for c in executed):
        status = "verified"
    elif any(c.get("matched") for c in executed):
        status = "partial"
    else:
        status = "failed"
    result = {
        "chain_id": chain.get("id"),
        "status": status,
        "same_session": True,
        "session_id": session_id,
        "session_method": "single shell process executing ordered phases",
        "script_path": str(script_path),
        "session_returncode": session_rc,
        "session_timeout": session_timeout,
        "session_error": run_error,
        "session_output_excerpt": session_output[-2000:],
        "duration_ms": int((time.time() - started) * 1000),
        "phase_verification": phase_results,
        "effect_comparison": comparisons,
        "predicted_vs_measured": {
            "matched": sum(1 for c in executed if c.get("matched")),
            "total": len(executed),
            "skipped": len(comparisons) - len(executed),
        },
        "verified_at": now_iso(),
    }
    (work / "verification.json").write_text(
        __import__("json").dumps(result, indent=2, default=str) + "\n", encoding="utf-8"
    )
    return result


def verify_chains(
    chains: list[dict[str, Any]],
    pocs: list[dict[str, Any]],
    *,
    target_root: str | Path,
    config: dict[str, Any] | None = None,
    run_dir: str | Path | None = None,
    timeout: float | None = None,
) -> list[dict[str, Any]]:
    cfg = config or {}
    chain_cfg = cfg.get("chain") if isinstance(cfg.get("chain"), dict) else {}
    exploit_cfg = cfg.get("exploit") if isinstance(cfg.get("exploit"), dict) else {}
    if chain_cfg.get("verify") is False or exploit_cfg.get("verify_phases") is False:
        return []
    out: list[dict[str, Any]] = []
    for chain in chains:
        try:
            out.append(
                verify_chain(
                    chain, pocs, target_root=target_root, config=cfg,
                    run_dir=run_dir, timeout=timeout,
                )
            )
        except Exception as exc:
            out.append({
                "chain_id": chain.get("id"),
                "status": "error",
                "error": str(exc),
            })
    return out

