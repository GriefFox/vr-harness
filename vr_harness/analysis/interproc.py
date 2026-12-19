"""Interprocedural taint propagation across the call graph (worklist dataflow).

Pre-parses each function once into lightweight operations, then runs a
worklist fixed point:
- entry-function parameters are tainted sources;
- tainted caller arguments taint matching callee parameters;
- tainted return expressions taint call results;
- tainted struct/array-field stores make that field tainted at later sinks;
- simple aliases/points-to assignments propagate taint with branch/path
  conditions and refinements attached to operations;
- parameter-frees are propagated across calls so callers can be checked for
  use-after-free / double-free.
"""
from __future__ import annotations

import re
from collections import deque
from typing import Any

from .dataflow import (
    alias_groups,
    expand_with_aliases,
    extract_branch_context,
    iter_assignments,
    iter_call_sites,
    lifetime_events,
)

RETURN_RE = re.compile(r"^\s*return\s+(.+?);", re.DOTALL)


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
    from . import FIELD_ACCESS_RE, FIELD_CHAIN_RE, KEYWORDS, _identifiers, _lhs_info
    from ..graph import strip_c

    slice_ids = {fn["id"] for fn in functions}
    by_id = {fn["id"]: fn for fn in functions}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for fn in functions:
        by_name.setdefault(fn["name"], []).append(fn)
        qual = fn.get("qualname")
        if qual and qual != fn["name"]:
            by_name.setdefault(qual, []).append(fn)
            by_name.setdefault(str(qual).split("::")[-1], []).append(fn)

    synthetic_edges: dict[tuple[int, str], set[int]] = {}
    try:
        rows = graph.conn.execute(
            "SELECT caller_id, callee_id, via FROM edges WHERE kind='synthetic'"
        ).fetchall()
        for r in rows:
            if r["caller_id"] in slice_ids and r["callee_id"] in slice_ids:
                synthetic_edges.setdefault((r["caller_id"], str(r["via"] or "")), set()).add(
                    r["callee_id"]
                )
    except Exception:
        pass

    def targets_for(fn: dict[str, Any], callee: str) -> list[dict[str, Any]]:
        matches = by_name.get(callee, [])
        if not matches:
            targets = [
                by_id[tid]
                for tid in synthetic_edges.get((fn["id"], callee), set())
                if tid in by_id
            ]
            if targets:
                return targets
            return []
        if "::" in callee:
            exact = [m for m in matches if m.get("qualname") == callee]
            if exact:
                return exact
        same_file = [m for m in matches if m["file"] == fn["file"]]
        return same_file or matches

    # ------------------------------------------------------- parse once
    parsed: dict[int, dict[str, Any]] = {}
    callers_of: dict[int, set[int]] = {fid: set() for fid in slice_ids}
    field_users: dict[str, set[int]] = {}
    aliases_by_func: dict[int, dict[str, set[str]]] = {}
    lifetime_by_func: dict[int, dict[str, Any]] = {}
    field_allocs: dict[str, dict[str, Any]] = {}
    field_frees: dict[str, dict[str, Any]] = {}
    field_uses: dict[str, list[int]] = {}
    param_freed: dict[int, set[str]] = {fid: set() for fid in slice_ids}
    function_calls: dict[int, list[dict[str, Any]]] = {}

    for fn in functions:
        fid = fn["id"]
        stripped = strip_c(fn["body"])
        start_line = int(fn.get("body_start_line", fn.get("start_line", 1) + 1))
        branch = extract_branch_context(fn)
        cond_lines = branch["conditions_by_line"]
        refine_lines = branch["refinements_by_line"]
        aliases = alias_groups(fn)
        aliases_by_func[fid] = aliases
        lt = lifetime_events(fn)
        lifetime_by_func[fid] = lt
        for field, info in lt.get("field_allocs", {}).items():
            field_allocs.setdefault(field, info)
        for field, info in lt.get("field_frees", {}).items():
            field_frees.setdefault(field, info)
        for field, lines in lt.get("field_uses", {}).items():
            field_uses.setdefault(field, []).extend(lines)
        params = set(fn.get("params") or [])
        for free_ev in lt.get("frees", []):
            target = str(free_ev.get("target") or "").strip()
            if target in params:
                param_freed[fid].add(target)

        calls = iter_call_sites(stripped, start_line)
        assigns = iter_assignments(stripped, start_line)
        function_calls[fid] = calls
        ops_by_line: dict[int, dict[str, Any]] = {}
        referenced_fields: set[str] = set()

        def get_op(lineno: int) -> dict[str, Any]:
            op = ops_by_line.get(lineno)
            if op is None:
                op = {
                    "line": lineno,
                    "conditions": cond_lines.get(lineno, []),
                    "refinements": refine_lines.get(lineno, {}),
                    "source_calls": [],
                    "assignments": [],
                    "return": None,
                    "call_props": [],
                    "call_results": [],
                }
                ops_by_line[lineno] = op
            return op

        for call in calls:
            name = call["name"]
            if name in KEYWORDS:
                continue
            lineno = call["line"]
            args = call["args"]
            if name in sources:
                idents: list[str] = []
                for arg in args:
                    idents.extend(_identifiers(arg))
                get_op(lineno)["source_calls"].append((name, tuple(idents)))
            targets = targets_for(fn, name)
            if targets:
                arg_infos = []
                for arg in args:
                    a_idents = tuple(_identifiers(arg))
                    a_fields = tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(arg))
                    a_fields += tuple(
                        re.split(r"->|\.", fm.group(1))[-1].strip()
                        for fm in FIELD_CHAIN_RE.finditer(arg)
                    )
                    referenced_fields.update(a_fields)
                    arg_infos.append((a_idents, a_fields))
                for target in targets:
                    tid = target["id"]
                    callers_of.setdefault(tid, set()).add(fid)
                    tparams = target.get("params") or []
                    for ai, (a_idents, a_fields) in enumerate(arg_infos):
                        if ai >= len(tparams):
                            break
                        get_op(lineno)["call_props"].append(
                            {
                                "target_id": tid,
                                "target_name": target["name"],
                                "param": tparams[ai],
                                "idents": a_idents,
                                "fields": a_fields,
                                "line": lineno,
                                "conditions": cond_lines.get(lineno, []),
                            }
                        )

        for a in assigns:
            lhs = a["lhs"]
            rhs = a["rhs"]
            base = _lhs_info(lhs)
            rhs_idents = tuple(_identifiers(rhs))
            rhs_fields = tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(rhs))
            rhs_fields += tuple(
                re.split(r"->|\.", fm.group(1))[-1].strip()
                for fm in FIELD_CHAIN_RE.finditer(rhs)
            )
            array_indices = [
                m.group(1) for m in re.finditer(r"\[\s*([^\]]+)\s*\]", lhs + " " + rhs)
            ]
            call_in_rhs = [
                cm.group(1)
                for cm in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", rhs)
                if cm.group(1) not in KEYWORDS
            ]
            source_name = None
            if any(n in sources for n in call_in_rhs):
                source_name = next(n for n in call_in_rhs if n in sources)
            op = {
                "var": base["var"],
                "field": base["field"],
                "field_expr": base.get("field_expr"),
                "container": base.get("container"),
                "array_index": base.get("array_index") or (array_indices[0] if array_indices else None),
                "line": a["line"],
                "rhs_idents": rhs_idents,
                "rhs_fields": rhs_fields,
                "source_name": source_name,
                "conditions": cond_lines.get(a["line"], []),
                "refinements": refine_lines.get(a["line"], {}),
            }
            if base["field"]:
                referenced_fields.add(base["field"])
            referenced_fields.update(rhs_fields)
            get_op(a["line"])["assignments"].append(op)
            # Call results assigned from calls (possibly multi-line calls).
            for call in calls:
                if a["line"] <= call["line"] <= a["end_line"] and call["name"] in rhs:
                    targets = targets_for(fn, call["name"])
                    if not targets:
                        continue
                    get_op(call["line"])["call_results"].append(
                        {
                            "target_ids": tuple(t["id"] for t in targets),
                            "target_name": targets[0]["name"],
                            "var": base["var"],
                            "field": base["field"],
                            "field_expr": base.get("field_expr"),
                            "line": call["line"],
                            "conditions": cond_lines.get(call["line"], []),
                        }
                    )

        # Return statements (single- or multi-line tail).
        for m in re.finditer(r"\breturn\s+([^;]+);", stripped):
            expr = m.group(1).strip()
            lineno = start_line + stripped[: m.start()].count("\n")
            ret = {
                "idents": tuple(_identifiers(expr)),
                "fields": tuple(fm.group(3) for fm in FIELD_ACCESS_RE.finditer(expr))
                + tuple(
                    re.split(r"->|\.", fm.group(1))[-1].strip()
                    for fm in FIELD_CHAIN_RE.finditer(expr)
                ),
                "calls": tuple(
                    cm.group(1)
                    for cm in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", expr)
                    if cm.group(1) not in KEYWORDS
                ),
                "line": lineno,
                "conditions": cond_lines.get(lineno, []),
            }
            referenced_fields.update(ret["fields"])
            get_op(lineno)["return"] = ret

        parsed[fid] = {
            "ops": [ops_by_line[k] for k in sorted(ops_by_line)],
            "name": fn["name"],
            "aliases": aliases,
            "conditions": cond_lines,
            "refinements": refine_lines,
        }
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
        aliases = parsed[fid]["aliases"]
        tainted: dict[str, str] = {}
        for pname in sorted(param_taint.get(fid, set())):
            tainted[pname] = param_paths.get(fid, {}).get(pname, f"{fn['name']}:{pname}")
        dirty: set[int] = set()
        for op_line in parsed[fid]["ops"]:
            lineno = op_line["line"]
            op_cond_txt = ""
            if op_line.get("conditions"):
                op_cond_txt = " when " + " && ".join(str(c) for c in op_line["conditions"])
            for call_name, arg_idents in op_line["source_calls"]:
                for ident in arg_idents:
                    if ident not in tainted:
                        tainted[ident] = f"{fn['name']}:{lineno} source {call_name}()"
            for op in op_line["assignments"]:
                rhs_idents = expand_with_aliases(op["rhs_idents"], aliases)
                path = _first_path(rhs_idents, op["rhs_fields"], tainted, field_taint)
                if path is None and op.get("source_name"):
                    path = f"{fn['name']}:{lineno} source {op['source_name']}()"
                if path is not None:
                    var = op["var"]
                    for target_var in expand_with_aliases([var], aliases):
                        if target_var not in tainted:
                            tainted[target_var] = path + f" -> {fn['name']}:{lineno} {target_var}"
                            dirty.add(fid)
                    field = op["field"]
                    if field and field not in field_taint:
                        field_taint[field] = (
                            path + f" -> {fn['name']}:{lineno} field {field}" + op_cond_txt
                        )
                        for user in field_users.get(field, ()):
                            dirty.add(user)
            ret = op_line.get("return")
            if ret is not None and fid not in return_taint:
                path = _first_path(
                    expand_with_aliases(ret["idents"], aliases),
                    ret["fields"],
                    tainted,
                    field_taint,
                )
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
                prop_idents = expand_with_aliases(prop["idents"], aliases)
                path = _first_path(prop_idents, prop["fields"], tainted, field_taint)
                if path is not None:
                    tid = prop["target_id"]
                    pname = prop["param"]
                    if pname not in param_taint[tid]:
                        param_taint[tid].add(pname)
                        cond_txt = ""
                        pconds = prop.get("conditions") or []
                        if pconds:
                            cond_txt = " when " + " && ".join(str(c) for c in pconds)
                        param_paths[tid][pname] = (
                            path
                            + f" -> {prop['target_name']}({pname}) at {fn['name']}:{prop['line']}"
                            + cond_txt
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
                for target_var in expand_with_aliases([var], aliases):
                    path = base_path + f" -> {fn['name']}:{result['line']} {target_var}"
                    if target_var not in tainted:
                        tainted[target_var] = path
                        dirty.add(fid)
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

    # ------------------------------------------- interprocedural free flow
    indirect_frees: dict[int, list[dict[str, Any]]] = {fid: [] for fid in slice_ids}
    for _ in range(4):
        changed = False
        for fn in functions:
            fid = fn["id"]
            fn_params = fn.get("params") or []
            for call in function_calls.get(fid, []):
                targets = targets_for(fn, call["name"])
                if not targets:
                    continue
                args = call.get("args") or []
                for target in targets:
                    tparams = target.get("params") or []
                    for ai, arg in enumerate(args):
                        if ai >= len(tparams):
                            break
                        if tparams[ai] in param_freed.get(target["id"], set()):
                            arg_clean = arg.strip().lstrip("&").strip()
                            simple = re.match(
                                r"^([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)$", arg_clean
                            )
                            if simple:
                                var = simple.group(1)
                                free_rec = {
                                    "line": call["line"],
                                    "target": var,
                                    "callee": target["name"],
                                    "param": tparams[ai],
                                }
                                if not any(
                                    existing.get("line") == free_rec["line"]
                                    and existing.get("target") == free_rec["target"]
                                    and existing.get("callee") == free_rec["callee"]
                                    for existing in indirect_frees[fid]
                                ):
                                    indirect_frees[fid].append(free_rec)
                                if var in fn_params and var not in param_freed[fid]:
                                    param_freed[fid].add(var)
                                    changed = True
        if not changed:
            break

    return {
        "param_taint": param_taint,
        "param_paths": param_paths,
        "return_taint": return_taint,
        "return_paths": return_paths,
        "field_taint": set(field_taint.keys()),
        "field_paths": field_taint,
        "var_paths": var_paths_final,
        "aliases": aliases_by_func,
        "lifetimes": lifetime_by_func,
        "field_allocs": field_allocs,
        "field_frees": field_frees,
        "field_uses": field_uses,
        "param_freed": param_freed,
        "indirect_frees": indirect_frees,
        "simulations": simulations,
        "iterations": iterations,
    }
