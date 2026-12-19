from __future__ import annotations

import re
from typing import Any

from ..graph import GraphDB, strip_c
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
    "union", "enum", "typedef", "NULL", "true", "false",
}
UNSAFE_CWE = {
    "strcpy": "CWE-120",
    "strcat": "CWE-120",
    "sprintf": "CWE-120",
    "vsprintf": "CWE-120",
    "gets": "CWE-120",
    "scanf": "CWE-120",
    "sscanf": "CWE-120",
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
    """Line-by-line heuristic taint scan.

    Returns (assignment_events, tainted_vars). Each assignment event records
    lhs, rhs, line, tainted, field info, and taint snapshot.
    """
    body = fn["body"]
    stripped_body = strip_c(body)
    orig_lines = body.splitlines()
    strip_lines = stripped_body.splitlines()
    start_line = fn.get("body_start_line", fn.get("start_line", 1) + 1)
    if initial_tainted is None:
        tainted: set[str] = set(fn.get("params") or [])
    else:
        tainted = set(initial_tainted)
    events: list[dict[str, Any]] = []

    for idx, line in enumerate(strip_lines):
        orig = orig_lines[idx] if idx < len(orig_lines) else line
        lineno = start_line + idx

        # Source calls taint their argument identifiers.
        source_hits: list[str] = []
        for m in FUNC_CALL_RE.finditer(line):
            name = m.group(1)
            if name in sources:
                source_hits.append(name)
                args = _call_args(line, m.end(1))
                for arg in args:
                    for ident in _identifiers(arg):
                        tainted.add(ident)
                # Also taint direct assignment target on this line.
        if source_hits:
            for ident in _identifiers(line):
                if ident in ("=",):
                    continue
            # taint lhs if line is assignment from source call
            for m in ITER_ASSIGN_RE.finditer(line):
                lhs = m.group("lhs").strip()
                base = _lhs_info(lhs)
                tainted.add(base["var"])
                events.append(
                    {
                        "line": lineno,
                        "orig": orig,
                        "lhs": lhs,
                        "rhs": m.group("rhs"),
                        "var": base["var"],
                        "field": base["field"],
                        "field_expr": base["field_expr"],
                        "tainted": True,
                        "reason": "source_call:" + ",".join(source_hits),
                        "tainted_snapshot": set(tainted),
                    }
                )

        for m in ITER_ASSIGN_RE.finditer(line):
            lhs = m.group("lhs").strip()
            rhs = m.group("rhs").strip()
            # Skip duplicates already emitted by a source call on this line.
            if source_hits and any(e["line"] == lineno and e["lhs"] == lhs for e in events):
                continue
            ids = _identifiers(rhs)
            field_accesses = [
                fm.group(3)
                for fm in FIELD_ACCESS_RE.finditer(rhs)
            ]
            is_tainted = any(i in tainted for i in ids)
            # Fields known tainted in the same function are tracked via tainted set too.
            base = _lhs_info(lhs)
            if is_tainted:
                tainted.add(base["var"])
            events.append(
                {
                    "line": lineno,
                    "orig": orig,
                    "lhs": lhs,
                    "rhs": rhs,
                    "var": base["var"],
                    "field": base["field"],
                    "field_expr": base["field_expr"],
                    "tainted": is_tainted,
                    "reason": "assignment" if is_tainted else "untainted",
                    "rhs_fields": field_accesses,
                    "tainted_snapshot": set(tainted),
                }
            )
            # Taint fields assigned through a field access.
            if base["field"] and is_tainted:
                tainted.add(base["field"])
    return events, tainted


ITER_ASSIGN_RE = re.compile(
    r"(?P<lhs>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])?)\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(?P<rhs>[^;]+)"
)


def _lhs_info(lhs: str) -> dict[str, Any]:
    lhs = lhs.strip()
    m = re.search(r"([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)$", lhs)
    if m:
        return {
            "var": m.group(1),
            "field": m.group(3),
            "field_expr": lhs,
        }
    m = re.match(r"([A-Za-z_]\w*)", lhs)
    var = m.group(1) if m else lhs
    return {"var": var, "field": None, "field_expr": None}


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

    def add(finding: dict[str, Any]) -> None:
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
        arrays = _local_arrays(strip_c(fn["body"]))
        orig_lines = fn["body"].splitlines()
        strip_lines = strip_c(fn["body"]).splitlines()
        start_line = fn.get("body_start_line", fn.get("start_line", 1) + 1)
        tainted_now: set[str] = set(interproc["param_taint"].get(fn["id"], set()))

        # Replay taint along lines so field/tainted_sink uses line-local taint.
        events_by_line: dict[int, list[dict[str, Any]]] = {}
        for ev in events:
            events_by_line.setdefault(ev["line"], []).append(ev)

        for idx, line in enumerate(strip_lines):
            lineno = start_line + idx
            orig = orig_lines[idx] if idx < len(orig_lines) else line
            for ev in events_by_line.get(lineno, []):
                if ev.get("tainted"):
                    tainted_now.add(ev["var"])
                    if ev.get("field"):
                        tainted_now.add(ev["field"])

            # Replay source-call taint for this line.
            for sm in FUNC_CALL_RE.finditer(line):
                if sm.group(1) in sources:
                    for arg in _call_args(line, sm.end(1)):
                        tainted_now.update(_identifiers(arg))

            for m in FUNC_CALL_RE.finditer(line):
                name = m.group(1)
                if name in KEYWORDS:
                    continue
                args = _call_args(line, m.end(1))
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

                # Field access inside sink arguments.
                for em in FIELD_ACCESS_RE.finditer(arg_text):
                    field_expr = f"{em.group(1)}{em.group(2)}{em.group(3)}"
                    field = em.group(3)
                    if field in global_tainted_fields or field in tainted_now:
                        fdetails: dict[str, Any] = {"args": args, "taint_source": "field"}
                        field_path = interproc.get("field_paths", {}).get(field)
                        if field_path:
                            fdetails["taint_path"] = field_path
                        add(
                            _make_finding(
                                slice_id=slice_id,
                                entry=entry,
                                lens="field_sink",
                                kind="field_sink",
                                title=f"field {field_expr} used in {name}()",
                                cwe="CWE-120" if name in ("memcpy", "memmove", "strcpy", "strcat", "sprintf", "Stream_Write") else "CWE-20",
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

                # Identifier arguments tainted.
                if args:
                    for arg in args:
                        arg_ids = _identifiers(arg)
                        tainted_ids = [i for i in arg_ids if i in tainted_now]
                        if tainted_ids:
                            tdetails: dict[str, Any] = {"args": args, "tainted": tainted_ids}
                            tpath = None
                            for tid in tainted_ids:
                                tpath = interproc.get("var_paths", {}).get(fn["id"], {}).get(tid)
                                if tpath:
                                    break
                            if not tpath:
                                tpath = _expr_path(fn["id"], arg)
                            if tpath:
                                tdetails["taint_path"] = tpath
                            # word-boundary check to avoid tainting keywords
                            add(
                                _make_finding(
                                    slice_id=slice_id,
                                    entry=entry,
                                    lens="tainted_sink",
                                    kind="tainted_sink",
                                    title=f"tainted value passed to {name}()",
                                    cwe="CWE-120" if name in ("memcpy", "memmove", "strcpy", "strcat", "sprintf", "Stream_Write") else "CWE-20",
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

        # Pattern / CVE / CWE rule lens.
        stripped_body = strip_c(fn["body"])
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
                            details={"rule_id": rule["id"], "matched": m.group(0)[:120]},
                        )
                    )

    findings.sort(key=lambda f: (f["file"], f["line"], f["lens"], f["title"]))
    for i, finding in enumerate(findings, start=start_index):
        finding["id"] = f"f-{i:03d}"
    return findings


__all__ = ["analyze_slice", "build_vocab", "merge_vocab", "normalize_vocab", "DEFAULT_VOCAB"]
