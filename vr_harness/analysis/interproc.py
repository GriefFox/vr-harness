"""Interprocedural taint propagation across the call graph (worklist dataflow).

Pre-parses each function once into lightweight line operations, then runs a
worklist fixed point:
- entry-function parameters are tainted sources;
- tainted caller arguments taint matching callee parameters;
- tainted return expressions taint call results;
- tainted struct-field stores make that field tainted at later sinks.
"""
from __future__ import annotations

import re
from collections import deque
from typing import Any

RETURN_RE = re.compile(r"^\s*return\s+(.+?);")


def _first_path(
    idents: tuple[str, ...] | list[str],
    fields: tuple[str, ...] | list[str],
    tainted: dict[str, str],
    field_taint: dict[str, str],
) -> str | None:
    for ident in idents:
        if ident in tainted:
            return tainted[ident]
    for field in fields:
        if field in field_taint:
            return field_taint[field]
    return None


def compute_interprocedural_taint(
    graph: Any,
    slice_obj: dict[str, Any],
    sources: set[str],
    functions: list[dict[str, Any]],
) -> dict[str, Any]:
    from . import (
        FIELD_ACCESS_RE,
        FUNC_CALL_RE,
        ITER_ASSIGN_RE,
        KEYWORDS,
        _call_args,
        _identifiers,
        _lhs_info,
    )
    from ..graph import strip_c

    slice_ids = {fn["id"] for fn in functions}
    by_id = {fn["id"]: fn for fn in functions}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for fn in functions:
        by_name.setdefault(fn["name"], []).append(fn)

    def targets_for(fn: dict[str, Any], callee: str) -> list[dict[str, Any]]:
        matches = by_name.get(callee, [])
        if not matches:
            return []
        same_file = [m for m in matches if m["file"] == fn["file"]]
        return same_file or matches

    # ------------------------------------------------------- parse once
    parsed: dict[int, dict[str, Any]] = {}
    callers_of: dict[int, set[int]] = {fid: set() for fid in slice_ids}
    field_users: dict[str, set[int]] = {}
    for fn in functions:
        fid = fn["id"]
        stripped = strip_c(fn["body"])
        lines = stripped.splitlines()
        start_line = int(fn.get("body_start_line", fn.get("start_line", 1) + 1))
        ops: list[dict[str, Any]] = []
        referenced_fields: set[str] = set()

        for idx, line in enumerate(lines):
            lineno = start_line + idx
            source_calls: list[tuple[str, tuple[str, ...]]] = []
            for m in FUNC_CALL_RE.finditer(line):
                name = m.group(1)
                if name in KEYWORDS:
                    continue
                if name in sources:
                    args = _call_args(line, m.end(1))
                    idents: list[str] = []
                    for arg in args:
                        idents.extend(_identifiers(arg))
                    source_calls.append((name, tuple(idents)))

            assignments: list[dict[str, Any]] = []
            for am in ITER_ASSIGN_RE.finditer(line):
                lhs = am.group("lhs").strip()
                rhs = am.group("rhs").strip()
                base = _lhs_info(lhs)
                rhs_idents = tuple(_identifiers(rhs))
                rhs_fields = tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(rhs))
                op: dict[str, Any] = {
                    "var": base["var"],
                    "field": base["field"],
                    "rhs_idents": rhs_idents,
                    "rhs_fields": rhs_fields,
                    "source_name": source_calls[0][0] if source_calls else None,
                }
                if base["field"]:
                    referenced_fields.add(base["field"])
                referenced_fields.update(rhs_fields)
                assignments.append(op)

            return_op = None
            rm = RETURN_RE.match(line)
            if rm:
                expr = rm.group(1)
                return_op = {
                    "idents": tuple(_identifiers(expr)),
                    "fields": tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(expr)),
                    "calls": tuple(
                        cm.group(1)
                        for cm in FUNC_CALL_RE.finditer(expr)
                        if cm.group(1) not in KEYWORDS
                    ),
                    "line": lineno,
                }
                referenced_fields.update(return_op["fields"])

            call_props: list[dict[str, Any]] = []
            call_results: list[dict[str, Any]] = []
            for cm in FUNC_CALL_RE.finditer(line):
                callee = cm.group(1)
                if callee in KEYWORDS:
                    continue
                targets = targets_for(fn, callee)
                if not targets:
                    continue
                args = _call_args(line, cm.end(1))
                arg_infos = []
                for arg in args:
                    a_idents = tuple(_identifiers(arg))
                    a_fields = tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(arg))
                    referenced_fields.update(a_fields)
                    arg_infos.append((a_idents, a_fields))
                for target in targets:
                    tid = target["id"]
                    callers_of.setdefault(tid, set()).add(fid)
                    tparams = target.get("params") or []
                    for ai, (a_idents, a_fields) in enumerate(arg_infos):
                        if ai >= len(tparams):
                            break
                        call_props.append(
                            {
                                "target_id": tid,
                                "target_name": target["name"],
                                "param": tparams[ai],
                                "idents": a_idents,
                                "fields": a_fields,
                                "line": lineno,
                            }
                        )
                for am in ITER_ASSIGN_RE.finditer(line):
                    rhs = am.group("rhs")
                    if callee not in rhs:
                        continue
                    base = _lhs_info(am.group("lhs").strip())
                    if base["field"]:
                        referenced_fields.add(base["field"])
                    call_results.append(
                        {
                            "target_ids": tuple(t["id"] for t in targets),
                            "target_name": targets[0]["name"],
                            "var": base["var"],
                            "field": base["field"],
                            "line": lineno,
                        }
                    )

            ops.append(
                {
                    "line": lineno,
                    "source_calls": source_calls,
                    "assignments": assignments,
                    "return": return_op,
                    "call_props": call_props,
                    "call_results": call_results,
                }
            )
        parsed[fid] = {"ops": ops, "name": fn["name"]}
        for field in referenced_fields:
            field_users.setdefault(field, set()).add(fid)

    # ----------------------------------------------------- fixed point
    param_taint: dict[int, set[str]] = {fid: set() for fid in slice_ids}
    param_paths: dict[int, dict[str, str]] = {fid: {} for fid in slice_ids}
    return_taint: set[int] = set()
    return_paths: dict[int, str] = {}
    field_taint: dict[str, str] = {}
    var_paths_final: dict[int, dict[str, str]] = {fid: {} for fid in slice_ids}

    root_ids: list[int] = []
    entry_id = slice_obj.get("entry_id")
    if isinstance(entry_id, int) and entry_id in by_id:
        root_ids = [entry_id]
    if not root_ids and slice_obj.get("entry"):
        root_ids = [fn["id"] for fn in functions if fn["name"] == slice_obj["entry"]]
    if not root_ids and functions:
        incoming: set[int] = set()
        rows = graph.conn.execute("SELECT caller_id, callee_id FROM edges").fetchall()
        for r in rows:
            if r["caller_id"] in slice_ids and r["callee_id"] in slice_ids:
                incoming.add(r["callee_id"])
        roots = [fn["id"] for fn in functions if fn["id"] not in incoming]
        root_ids = roots or [functions[0]["id"]]
    for rid in root_ids:
        fn = by_id[rid]
        for pname in fn.get("params") or []:
            if pname not in param_taint[rid]:
                param_taint[rid].add(pname)
                param_paths[rid][pname] = (
                    f"entry {fn['name']} parameter {pname} ({fn['file']}:{fn['start_line']})"
                )

    worklist: deque[int] = deque(sorted(slice_ids))
    in_queue: set[int] = set(slice_ids)
    simulations = 0
    max_simulations = max(1000, len(functions) * 25)
    iterations = 0

    def enqueue(fid: int) -> None:
        if fid in slice_ids and fid not in in_queue:
            in_queue.add(fid)
            worklist.append(fid)

    while worklist and simulations < max_simulations:
        fid = worklist.popleft()
        in_queue.discard(fid)
        simulations += 1
        fn = by_id[fid]
        tainted: dict[str, str] = {}
        for pname in sorted(param_taint.get(fid, set())):
            tainted[pname] = param_paths.get(fid, {}).get(pname, f"{fn['name']}:{pname}")
        dirty: set[int] = set()
        for op_line in parsed[fid]["ops"]:
            lineno = op_line["line"]
            for call_name, arg_idents in op_line["source_calls"]:
                for ident in arg_idents:
                    if ident not in tainted:
                        tainted[ident] = f"{fn['name']}:{lineno} source {call_name}()"
            for op in op_line["assignments"]:
                path = _first_path(op["rhs_idents"], op["rhs_fields"], tainted, field_taint)
                if path is None and op.get("source_name"):
                    path = f"{fn['name']}:{lineno} source {op['source_name']}()"
                if path is not None:
                    var = op["var"]
                    if var not in tainted:
                        tainted[var] = path + f" -> {fn['name']}:{lineno} {var}"
                    field = op["field"]
                    if field and field not in field_taint:
                        field_taint[field] = (
                            path + f" -> {fn['name']}:{lineno} field {field}"
                        )
                        for user in field_users.get(field, ()):
                            dirty.add(user)
            ret = op_line.get("return")
            if ret is not None and fid not in return_taint:
                path = _first_path(ret["idents"], ret["fields"], tainted, field_taint)
                if path is None:
                    for callee in ret["calls"]:
                        for target in targets_for(fn, callee):
                            if target["id"] in return_taint:
                                path = return_paths.get(target["id"])
                                break
                        if path:
                            break
                if path:
                    return_taint.add(fid)
                    return_paths[fid] = path + f" -> return {fn['name']}:{ret['line']}"
                    for caller in callers_of.get(fid, ()):
                        dirty.add(caller)
            for prop in op_line["call_props"]:
                path = _first_path(prop["idents"], prop["fields"], tainted, field_taint)
                if path is not None:
                    tid = prop["target_id"]
                    pname = prop["param"]
                    if pname not in param_taint[tid]:
                        param_taint[tid].add(pname)
                        param_paths[tid][pname] = (
                            path
                            + f" -> {prop['target_name']}({pname}) at {fn['name']}:{prop['line']}"
                        )
                        dirty.add(tid)
            for result in op_line["call_results"]:
                ret_target = next(
                    (tid for tid in result["target_ids"] if tid in return_taint), None
                )
                if ret_target is None:
                    continue
                base_path = return_paths.get(ret_target, "")
                var = result["var"]
                path = base_path + f" -> {fn['name']}:{result['line']} {var}"
                if var not in tainted:
                    tainted[var] = path
                field = result["field"]
                if field and field not in field_taint:
                    field_taint[field] = (
                        base_path + f" -> {fn['name']}:{result['line']} field {field}"
                    )
                    for user in field_users.get(field, ()):
                        dirty.add(user)
        var_paths_final[fid] = tainted
        for d in sorted(dirty):
            enqueue(d)
        if not dirty:
            iterations += 1

    return {
        "param_taint": param_taint,
        "param_paths": param_paths,
        "return_taint": return_taint,
        "return_paths": return_paths,
        "field_taint": set(field_taint.keys()),
        "field_paths": field_taint,
        "var_paths": var_paths_final,
        "simulations": simulations,
        "iterations": iterations,
    }
