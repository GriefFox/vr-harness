from __future__ import annotations

import re
from typing import Any

from ..graph import GraphDB, strip_c
from .dataflow import (
    ARRAY_ACCESS_RE,
    FIELD_CHAIN_RE,
    alias_groups,
    conditions_contradictory,
    expand_with_aliases,
    extract_branch_context,
    iter_assignments,
    iter_call_sites,
    lifetime_events,
)
from .vocab import DEFAULT_VOCAB, build_vocab, merge_vocab, normalize_vocab

FUNC_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")
FIELD_ACCESS_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)")
ASSIGN_RE = re.compile(
    r"(?<![=!<>+\-*/%&|^])=(?!=)"
)
KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "default", "return", "break",
    "continue", "goto", "sizeof", "do", "const", "volatile", "static", "unsigned",
    "signed", "long", "short", "int", "char", "void", "float", "double", "struct",
    "union", "enum", "typedef", "NULL", "true", "false", "new", "delete", "template",
    "typename", "class", "namespace", "using", "public", "private", "protected",
}
UNSAFE_CWE = {
    "strcpy": "CWE-120",
    "strcat": "CWE-120",
    "sprintf": "CWE-120",
    "vsprintf": "CWE-120",
    "gets": "CWE-120",
    "scanf": "CWE-120",
    "sscanf": "CWE-120",
    "snprintf": "CWE-120",
    "strncpy": "CWE-120",
    "copy": "CWE-120",
    "copy_n": "CWE-120",
}
LIFETIME_CWE = {
    "use_after_free": "CWE-416",
    "field_use_after_free": "CWE-416",
    "double_free": "CWE-415",
}


def _balanced_args(text: str, open_paren: int) -> str:
    depth = 0
    for i in range(open_paren, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : i]
    return text[open_paren + 1 :]


def _call_args(stripped_line: str, name_end: int) -> list[str]:
    # name_end is index right after the call name; find '(' then matching ')'.
    open_paren = stripped_line.find("(", name_end)
    if open_paren < 0:
        return []
    args_text = _balanced_args(stripped_line, open_paren)
    if not args_text.strip():
        return []
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in args_text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def _identifiers(expr: str) -> list[str]:
    return [
        i
        for i in IDENT_RE.findall(expr)
        if i not in KEYWORDS and not i.isdigit()
    ]


def _fields_in(expr: str) -> list[str]:
    fields: list[str] = []
    for m in FIELD_CHAIN_RE.finditer(expr):
        final = re.split(r"->|\.", m.group(1))[-1].strip()
        if final and final not in fields:
            fields.append(final)
    for m in FIELD_ACCESS_RE.finditer(expr):
        if m.group(3) not in fields:
            fields.append(m.group(3))
    return fields


def _array_indices(expr: str) -> list[str]:
    return [m.group(2).strip() for m in ARRAY_ACCESS_RE.finditer(expr)]


def _expr_taint_path(
    expr: str,
    tainted: dict[str, Any] | set[str],
    field_taint: dict[str, str] | None,
    aliases: dict[str, set[str]] | None,
) -> tuple[str | None, list[str]]:
    aliases = aliases or {}
    hits: list[str] = []
    for ident in _identifiers(expr):
        for expanded in expand_with_aliases([ident], aliases):
            if expanded in tainted:
                hits.append(ident)
                if isinstance(tainted, dict):
                    return tainted.get(expanded), hits
                return expanded, hits
            if ("->" in expanded or "." in expanded) and field_taint:
                field_alias = re.split(r"->|\.", expanded)[-1].strip()
                if field_alias in field_taint:
                    hits.append(ident)
                    return field_taint[field_alias], hits
    for field in _fields_in(expr):
        if field_taint and field in field_taint:
            hits.append(field)
            return field_taint[field], hits
        if field in tainted:  # type: ignore[operator]
            hits.append(field)
            if isinstance(tainted, dict):
                return tainted.get(field), hits
            return field, hits
    for idx_expr in _array_indices(expr):
        for ident in _identifiers(idx_expr):
            if ident in tainted:
                hits.append(ident)
                if isinstance(tainted, dict):
                    return tainted.get(ident), hits
                return ident, hits
    return None, hits


def _local_arrays(body_stripped: str) -> dict[str, int | None]:
    arrays: dict[str, int | None] = {}
    for m in re.finditer(
        r"\b(?:char|unsigned\s+char|signed\s+char|uint8_t|int8_t|wchar_t|int|short|long|uint\w+|int\w+)\s+"
        r"([A-Za-z_]\w*)\s*\[\s*([^\]]*?)\s*\]",
        body_stripped,
    ):
        size_txt = m.group(2).strip()
        arrays[m.group(1)] = int(size_txt) if size_txt.isdigit() else None
    return arrays


def _make_finding(
    *,
    slice_id: str,
    entry: str,
    lens: str,
    kind: str,
    title: str,
    cwe: str,
    fn: dict[str, Any],
    line: int,
    evidence: str,
    field_name: str | None = None,
    field_expr: str | None = None,
    sink: str | None = None,
    confidence: float = 0.5,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "slice_id": slice_id,
        "entry": entry,
        "lens": lens,
        "kind": kind,
        "title": title,
        "cwe": cwe,
        "file": fn["file"],
        "function": fn["name"],
        "function_id": fn["id"],
        "line": line,
        "field_name": field_name,
        "field_expr": field_expr,
        "sink": sink,
        "evidence": evidence.strip()[:400],
        "reachable": True,
        "confidence": confidence,
        "details": details or {},
    }


def _scan_lines_with_taint(
    fn: dict[str, Any],
    sources: set[str],
    initial_tainted: set[str] | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Event-based taint scan with multi-line calls, aliases and branch guards."""
    body = fn["body"]
    stripped_body = strip_c(body)
    orig_lines = body.splitlines()
    strip_lines = stripped_body.splitlines()
    start_line = fn.get("body_start_line", fn.get("start_line", 1) + 1)
    if initial_tainted is None:
        tainted: set[str] = set(fn.get("params") or [])
    else:
        tainted = set(initial_tainted)
    aliases = alias_groups(fn)
    branch = extract_branch_context(fn)
    cond_lines = branch.get("conditions_by_line") or {}
    refine_lines = branch.get("refinements_by_line") or {}
    calls = iter_call_sites(stripped_body, start_line)
    assigns = iter_assignments(stripped_body, start_line)
    calls_by_line: dict[int, list[dict[str, Any]]] = {}
    for c in calls:
        calls_by_line.setdefault(c["line"], []).append(c)
    assigns_by_line: dict[int, list[dict[str, Any]]] = {}
    for a in assigns:
        assigns_by_line.setdefault(a["line"], []).append(a)
    events: list[dict[str, Any]] = []

    def taint_name(name: str) -> None:
        for expanded in expand_with_aliases([name], aliases):
            tainted.add(expanded)

    line_numbers = sorted(
        set(range(start_line, start_line + len(strip_lines)))
        | set(calls_by_line)
        | set(assigns_by_line)
    )
    for lineno in line_numbers:
        idx = lineno - start_line
        if 0 <= idx < len(orig_lines):
            orig = orig_lines[idx]
        elif 0 <= idx < len(strip_lines):
            orig = strip_lines[idx]
        else:
            orig = ""
        conditions = cond_lines.get(lineno, [])

        # Source calls taint their argument identifiers (multi-line aware).
        source_hits: list[str] = []
        for call in calls_by_line.get(lineno, []):
            if call["name"] in sources:
                source_hits.append(call["name"])
                for arg in call["args"]:
                    for ident in _identifiers(arg):
                        taint_name(ident)
        seen_lhs: set[str] = set()
        for a in assigns_by_line.get(lineno, []):
            lhs = a["lhs"]
            rhs = a["rhs"]
            base = _lhs_info(lhs)
            if source_hits:
                taint_name(base["var"])
                if base["field"]:
                    taint_name(base["field"])
                events.append(
                    {
                        "line": lineno,
                        "orig": orig,
                        "lhs": lhs,
                        "rhs": rhs,
                        "var": base["var"],
                        "field": base["field"],
                        "field_expr": base["field_expr"],
                        "container": base.get("container"),
                        "array_index": base.get("array_index"),
                        "tainted": True,
                        "reason": "source_call:" + ",".join(source_hits),
                        "conditions": conditions,
                        "refinements": refine_lines.get(lineno, {}),
                        "tainted_snapshot": set(tainted),
                    }
                )
                seen_lhs.add(lhs)
                continue
            path, hits = _expr_taint_path(rhs, tainted, None, aliases)
            is_tainted = path is not None
            if is_tainted:
                taint_name(base["var"])
                if base["field"]:
                    taint_name(base["field"])
            events.append(
                {
                    "line": lineno,
                    "orig": orig,
                    "lhs": lhs,
                    "rhs": rhs,
                    "var": base["var"],
                    "field": base["field"],
                    "field_expr": base["field_expr"],
                    "container": base.get("container"),
                    "array_index": base.get("array_index"),
                    "tainted": is_tainted,
                    "reason": "assignment" if is_tainted else "untainted",
                    "rhs_fields": _fields_in(rhs),
                    "rhs_array_indices": _array_indices(rhs),
                    "conditions": conditions,
                    "refinements": refine_lines.get(lineno, {}),
                    "tainted_snapshot": set(tainted),
                }
            )
            # Replay source calls that are part of a multi-line assignment rhs.
            if not is_tainted:
                for call in calls_by_line.get(lineno, []):
                    if call["name"] in sources and call["name"] in rhs:
                        taint_name(base["var"])
                        events[-1]["tainted"] = True
                        events[-1]["reason"] = "source_call:" + call["name"]
                        if base["field"]:
                            taint_name(base["field"])
                        break
    return events, tainted


ITER_ASSIGN_RE = re.compile(
    r"(?P<lhs>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])?)\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(?P<rhs>[^;]+)"
)


def _lhs_info(lhs: str) -> dict[str, Any]:
    lhs = lhs.strip()
    array_match = re.search(r"\[\s*([^\]]+?)\s*\]", lhs)
    array_index = array_match.group(1).strip() if array_match else None
    cleaned = re.sub(r"\s*\[[^\]]*\]", "", lhs).strip()
    # Chained struct/object field expression, e.g. s->u.buf.
    chain = FIELD_CHAIN_RE.search(cleaned)
    if chain:
        expr = chain.group(1)
        parts = re.split(r"->|\.", expr)
        container = parts[0].strip()
        field = parts[-1].strip()
        full_expr = lhs if not array_index else f"{expr}[{array_index}]"
        return {
            "var": container,
            "container": container,
            "field": field,
            "field_expr": full_expr,
            "array_index": array_index,
        }
    m = re.search(r"([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)", cleaned)
    if m:
        return {
            "var": m.group(1),
            "container": m.group(1),
            "field": m.group(3),
            "field_expr": m.group(0),
            "array_index": array_index,
        }
    m = re.match(r"([A-Za-z_]\w*)", cleaned)
    var = m.group(1) if m else cleaned
    return {
        "var": var,
        "container": None,
        "field": None,
        "field_expr": None,
        "array_index": array_index,
    }


def analyze_slice(
    graph: GraphDB,
    slice_obj: dict[str, Any],
    vocab: dict[str, Any],
    start_index: int = 1,
) -> list[dict[str, Any]]:
    """Run taint, unsafe-sink, format-string, integer-overflow and pattern lenses."""
    norm = normalize_vocab(merge_vocab(normalize_vocab(DEFAULT_VOCAB), vocab))
    sources = set(norm["sources"])
    sinks = set(norm["sinks"])
    rules = norm["rules"]
    slice_id = slice_obj["id"]
    entry = slice_obj["entry"]

    functions = []
    for fid in slice_obj.get("function_ids", []):
        fn = graph.get_function(fid)
        if fn:
            functions.append(fn)

    from .interproc import compute_interprocedural_taint

    interproc = compute_interprocedural_taint(graph, slice_obj, sources, functions)

    def _expr_path(fn_id: int, expr: str) -> str | None:
        paths = interproc.get("var_paths", {}).get(fn_id, {})
        for ident in _identifiers(expr):
            if ident in paths:
                return paths[ident]
        for fm in FIELD_ACCESS_RE.finditer(expr):
            field = fm.group(3)
            if field in interproc.get("field_paths", {}):
                return interproc["field_paths"][field]
        return None

    findings: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    branch_by_fn: dict[int, dict[str, Any]] = {}
    for fn in functions:
        branch_by_fn[fn["id"]] = extract_branch_context(fn)

    def add(finding: dict[str, Any]) -> None:
        fn_id = finding.get("function_id")
        branch = branch_by_fn.get(fn_id) or {}
        line = finding.get("line")
        conditions = (branch.get("conditions_by_line") or {}).get(line, [])
        if conditions and conditions_contradictory(conditions):
            return
        details = finding.setdefault("details", {})
        if conditions:
            details.setdefault("path_conditions", list(conditions))
        refinements = (branch.get("refinements_by_line") or {}).get(line)
        if refinements:
            details.setdefault("branch_refinements", refinements)
        if finding.get("field_name"):
            details.setdefault(
                "field_sensitivity",
                {
                    "field": finding.get("field_name"),
                    "field_expr": finding.get("field_expr"),
                    "container": _lhs_info(str(finding.get("field_expr") or "")).get("container"),
                    "array_index": _lhs_info(str(finding.get("field_expr") or "")).get("array_index"),
                },
            )
        key = (
            finding["lens"],
            finding["function_id"],
            finding["line"],
            finding.get("field_name"),
            finding.get("sink"),
            finding["title"],
        )
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)

    # Pass 1: collect field source findings and globally tainted field names.
    field_sources: dict[str, dict[str, Any]] = {}
    per_func_events: dict[int, list[dict[str, Any]]] = {}
    per_func_tainted: dict[int, set[str]] = {}
    for fn in functions:
        initial_params = set(interproc["param_taint"].get(fn["id"], set()))
        events, tainted = _scan_lines_with_taint(
            fn, sources, initial_tainted=initial_params
        )
        per_func_events[fn["id"]] = events
        per_func_tainted[fn["id"]] = tainted
        for ev in events:
            if ev.get("field") and ev.get("tainted"):
                field = ev["field"]
                if field not in field_sources:
                    field_sources[field] = {
                        "field": field,
                        "field_expr": ev["field_expr"],
                        "function_id": fn["id"],
                        "line": ev["line"],
                    }
                taint_path = interproc.get("field_paths", {}).get(field) or _expr_path(
                    fn["id"], ev.get("rhs", "")
                )
                details: dict[str, Any] = {"rhs": ev["rhs"], "reason": ev["reason"]}
                if taint_path:
                    details["taint_path"] = taint_path
                add(
                    _make_finding(
                        slice_id=slice_id,
                        entry=entry,
                        lens="field_source",
                        kind="field_source",
                        title=f"attacker-controlled value stored in {ev['field_expr']}",
                        cwe="CWE-20",
                        fn=fn,
                        line=ev["line"],
                        evidence=ev["orig"],
                        field_name=field,
                        field_expr=ev["field_expr"],
                        confidence=0.55,
                        details=details,
                    )
                )

    global_tainted_fields = set(field_sources.keys())

    # Pass 2: sink-oriented lenses using local taint and global field taint.
    for fn in functions:
        events = per_func_events.get(fn["id"], [])
        stripped_body = strip_c(fn["body"])
        arrays = _local_arrays(stripped_body)
        orig_lines = fn["body"].splitlines()
        strip_lines = stripped_body.splitlines()
        start_line = fn.get("body_start_line", fn.get("start_line", 1) + 1)
        tainted_now: set[str] = set(interproc["param_taint"].get(fn["id"], set()))
        aliases = alias_groups(fn)
        calls_by_line: dict[int, list[dict[str, Any]]] = {}
        for call in iter_call_sites(stripped_body, start_line):
            calls_by_line.setdefault(call["line"], []).append(call)
        branch = branch_by_fn.get(fn["id"]) or {}

        def taint_now(name: str) -> None:
            for expanded in expand_with_aliases([name], aliases):
                tainted_now.add(expanded)

        # Replay taint along lines so field/tainted_sink uses line-local taint.
        events_by_line: dict[int, list[dict[str, Any]]] = {}
        for ev in events:
            events_by_line.setdefault(ev["line"], []).append(ev)

        for idx, line in enumerate(strip_lines):
            lineno = start_line + idx
            orig = orig_lines[idx] if idx < len(orig_lines) else line
            for ev in events_by_line.get(lineno, []):
                if ev.get("tainted"):
                    taint_now(ev["var"])
                    if ev.get("field"):
                        taint_now(ev["field"])

            # Replay source-call taint for this line (multi-line aware).
            for call in calls_by_line.get(lineno, []):
                if call["name"] in sources:
                    for arg in call["args"]:
                        for ident in _identifiers(arg):
                            taint_now(ident)

            for call in calls_by_line.get(lineno, []):
                name = call["name"]
                if name in KEYWORDS:
                    continue
                args = call["args"]
                arg_text = ", ".join(args)

                # Format string lens (uses original line to check literals).
                if name in ("printf", "fprintf", "sprintf", "snprintf", "vprintf", "syslog"):
                    fmt_index = 1 if name in ("fprintf", "sprintf", "snprintf", "syslog") else 0
                    if fmt_index < len(args):
                        arg = args[fmt_index].strip()
                        if arg and not arg.startswith('"') and _identifiers(arg):
                            add(
                                _make_finding(
                                    slice_id=slice_id,
                                    entry=entry,
                                    lens="format_string",
                                    kind="tainted_sink",
                                    title=f"non-literal format string passed to {name}()",
                                    cwe="CWE-134",
                                    fn=fn,
                                    line=lineno,
                                    evidence=orig,
                                    sink=name,
                                    confidence=0.5,
                                    details={"format_arg": arg},
                                )
                            )

                # Integer overflow in allocation size.
                if name in ("malloc", "calloc", "realloc") and args:
                    size_idx = len(args) - 1
                    size_expr = args[size_idx]
                    if ("*" in size_expr or "+" in size_expr) and _identifiers(size_expr):
                        ids = _identifiers(size_expr)
                        tainted_ids = [i for i in ids if i in tainted_now or i in global_tainted_fields]
                        if tainted_ids:
                            add(
                                _make_finding(
                                    slice_id=slice_id,
                                    entry=entry,
                                    lens="integer_overflow_alloc",
                                    kind="tainted_sink",
                                    title=f"tainted value in {name}() size computation",
                                    cwe="CWE-190",
                                    fn=fn,
                                    line=lineno,
                                    evidence=orig,
                                    sink=name,
                                    confidence=0.5,
                                    details={"size_expr": size_expr, "tainted": tainted_ids},
                                )
                            )

                # Unsafe API lens (recall-oriented, fires even without taint).
                if name in UNSAFE_CWE:
                    add(
                        _make_finding(
                            slice_id=slice_id,
                            entry=entry,
                            lens="unsafe_sink",
                            kind="unsafe_sink",
                            title=f"unsafe call to {name}()",
                            cwe=UNSAFE_CWE[name],
                            fn=fn,
                            line=lineno,
                            evidence=orig,
                            sink=name,
                            confidence=0.4,
                            details={"args": args},
                        )
                    )

                if name not in sinks and name not in UNSAFE_CWE:
                    continue

                # Field access inside sink arguments (chained/array-aware).
                for em in FIELD_CHAIN_RE.finditer(arg_text):
                    field_expr = re.sub(r"\s+", "", em.group(1))
                    field = re.split(r"->|\.", field_expr)[-1].strip()
                    if field in global_tainted_fields or field in tainted_now:
                        fdetails: dict[str, Any] = {"args": args, "taint_source": "field"}
                        field_path = interproc.get("field_paths", {}).get(field)
                        if field_path:
                            fdetails["taint_path"] = field_path
                        lhs_info = _lhs_info(field_expr)
                        if lhs_info.get("container"):
                            fdetails["container"] = lhs_info.get("container")
                        if lhs_info.get("array_index"):
                            fdetails["array_index"] = lhs_info.get("array_index")
                        add(
                            _make_finding(
                                slice_id=slice_id,
                                entry=entry,
                                lens="field_sink",
                                kind="field_sink",
                                title=f"field {field_expr} used in {name}()",
                                cwe="CWE-120" if name in ("memcpy", "memmove", "strcpy", "strcat", "sprintf", "Stream_Write", "copy", "copy_n") else "CWE-20",
                                fn=fn,
                                line=lineno,
                                evidence=orig,
                                field_name=field,
                                field_expr=field_expr,
                                sink=name,
                                confidence=0.55,
                                details=fdetails,
                            )
                        )

                # Identifier / array-index / alias arguments tainted.
                if args:
                    for arg in args:
                        arg_ids = _identifiers(arg)
                        tainted_ids: list[str] = []
                        for ident in arg_ids:
                            for expanded in expand_with_aliases([ident], aliases):
                                if expanded in tainted_now and ident not in tainted_ids:
                                    tainted_ids.append(ident)
                        _, arr_hits = _expr_taint_path(arg, tainted_now, None, aliases)
                        for hit in arr_hits:
                            if hit not in tainted_ids:
                                tainted_ids.append(hit)
                        if tainted_ids:
                            tdetails: dict[str, Any] = {"args": args, "tainted": tainted_ids}
                            if aliases and any(len(aliases.get(t, ())) > 1 for t in tainted_ids):
                                tdetails["aliases"] = {
                                    t: sorted(aliases.get(t, set())) for t in tainted_ids if aliases.get(t)
                                }
                            indices = _array_indices(arg)
                            if indices:
                                tdetails["array_indices"] = indices
                            tpath = None
                            for tid in tainted_ids:
                                tpath = interproc.get("var_paths", {}).get(fn["id"], {}).get(tid)
                                if tpath:
                                    break
                            if not tpath:
                                tpath = _expr_path(fn["id"], arg)
                            if tpath:
                                tdetails["taint_path"] = tpath
                            add(
                                _make_finding(
                                    slice_id=slice_id,
                                    entry=entry,
                                    lens="tainted_sink",
                                    kind="tainted_sink",
                                    title=f"tainted value passed to {name}()",
                                    cwe="CWE-120" if name in ("memcpy", "memmove", "strcpy", "strcat", "sprintf", "Stream_Write", "copy", "copy_n") else "CWE-20",
                                    fn=fn,
                                    line=lineno,
                                    evidence=orig,
                                    sink=name,
                                    confidence=0.5,
                                    details=tdetails,
                                )
                            )
                            break
                    # Fixed local buffer as copy destination.
                    if name in ("memcpy", "memmove", "strcpy", "strcat", "sprintf") and args:
                        dest = args[0].strip().lstrip("&").strip()
                        base = re.match(r"([A-Za-z_]\w*)", dest)
                        if base and base.group(1) in arrays:
                            size = arrays.get(base.group(1))
                            add(
                                _make_finding(
                                    slice_id=slice_id,
                                    entry=entry,
                                    lens="fixed_buffer_copy",
                                    kind="fixed_buffer_copy",
                                    title=f"{name}() into fixed local buffer {base.group(1)}",
                                    cwe="CWE-120",
                                    fn=fn,
                                    line=lineno,
                                    evidence=orig,
                                    sink=name,
                                    confidence=0.45,
                                    details={"array": base.group(1), "size": size},
                                )
                            )

        # Heap/object lifetime lens (local UAF/double-free + interproc frees).
        extra_frees = interproc.get("indirect_frees", {}).get(fn["id"]) or []
        lt = lifetime_events(fn, extra_frees=extra_frees)
        for lev in lt.get("events") or []:
            kind = lev.get("kind") or "use_after_free"
            line_no = int(lev.get("line") or fn.get("start_line") or 1)
            add(
                _make_finding(
                    slice_id=slice_id,
                    entry=entry,
                    lens="lifetime",
                    kind=kind,
                    title=f"{kind.replace('_', ' ')} of {lev.get('target')}",
                    cwe=LIFETIME_CWE.get(kind, "CWE-416"),
                    fn=fn,
                    line=line_no,
                    evidence=lev.get("evidence") or "",
                    sink=lev.get("use") or lev.get("call"),
                    confidence=0.55,
                    details={
                        "lifetime_event": lev,
                        "heap_object_tracking": True,
                    },
                )
            )

        # Pattern / CVE / CWE rule lens.
        for rule in rules:
            match_count = 0
            for pattern in rule.get("patterns", []):
                for m in re.finditer(pattern, stripped_body, re.MULTILINE):
                    if match_count >= 5:
                        break
                    match_count += 1
                    line = start_line + stripped_body[: m.start()].count("\n")
                    orig_line = (
                        orig_lines[line - start_line]
                        if 0 <= line - start_line < len(orig_lines)
                        else m.group(0)
                    )
                    details = {
                        "rule_id": rule["id"],
                        "matched": m.group(0)[:120],
                        "pack": rule.get("pack") or "",
                        "cve": rule.get("cve") or "",
                        "tags": rule.get("tags") or [],
                    }
                    add(
                        _make_finding(
                            slice_id=slice_id,
                            entry=entry,
                            lens="pattern",
                            kind="pattern",
                            title=rule["title"],
                            cwe=rule.get("cwe", ""),
                            fn=fn,
                            line=line,
                            evidence=orig_line,
                            confidence=float(rule.get("confidence", 0.35)),
                            details=details,
                        )
                    )

    findings.sort(key=lambda f: (f["file"], f["line"], f["lens"], f["title"]))
    for i, finding in enumerate(findings, start=start_index):
        finding["id"] = f"f-{i:03d}"
    return findings


__all__ = ["analyze_slice", "build_vocab", "merge_vocab", "normalize_vocab", "DEFAULT_VOCAB"]
