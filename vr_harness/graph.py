from __future__ import annotations

import bisect
import json
import os
import re
import sqlite3
from collections import deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

CONTROL_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "return",
    "else",
    "do",
    "sizeof",
    "case",
    "goto",
    "break",
    "continue",
    "default",
    "typedef",
    "struct",
    "union",
    "enum",
}

HEADER_FORBIDDEN_RE = re.compile(
    r"\b(if|for|while|switch|return|else|do|sizeof|typedef|case|goto)\b"
)
FUNC_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^;{}]*?)\)\s*\{", re.DOTALL)
CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
TYPE_RE = re.compile(
    r"(?P<typedef>\btypedef\s+)?\b(?P<kind>struct|union|enum)\s*(?P<tag>[A-Za-z_]\w*)?\s*\{"
)
FP_FIELD_RE = re.compile(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\(")
FP_ASSIGN_FIELD_RE = re.compile(
    r"([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)\s*=\s*&?\s*([A-Za-z_]\w*)"
)
FP_ASSIGN_VAR_RE = re.compile(
    r"(?<![A-Za-z0-9_>.]) ([A-Za-z_]\w*)\s*=\s*&?\s*([A-Za-z_]\w*)\s*;".replace(" ", "")
)
FIELD_CALL_RE = re.compile(r"(?:->|\.)\s*([A-Za-z_]\w*)\s*\(")
PARAM_NAME_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$")
PARAM_FP_RE = re.compile(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)")


def strip_c(text: str) -> str:
    """Blank out comments and string/char literal contents, preserving offsets."""
    out = list(text)
    i = 0
    n = len(text)
    state = "code"
    while i < n:
        c = text[i]
        if state == "code":
            if c == "/" and i + 1 < n and text[i + 1] == "/":
                out[i] = out[i + 1] = " "
                state = "line"
                i += 2
                continue
            if c == "/" and i + 1 < n and text[i + 1] == "*":
                out[i] = out[i + 1] = " "
                state = "block"
                i += 2
                continue
            if c == '"':
                out[i] = " "
                state = "string"
                i += 1
                continue
            if c == "'":
                out[i] = " "
                state = "char"
                i += 1
                continue
            i += 1
        elif state == "line":
            if c == "\n":
                state = "code"
            else:
                out[i] = " "
            i += 1
        elif state == "block":
            if c == "*" and i + 1 < n and text[i + 1] == "/":
                out[i] = out[i + 1] = " "
                state = "code"
                i += 2
                continue
            if c != "\n":
                out[i] = " "
            i += 1
        else:  # string / char
            quote = '"' if state == "string" else "'"
            if c == "\\" and i + 1 < n:
                out[i] = " "
                if text[i + 1] != "\n":
                    out[i + 1] = " "
                i += 2
                continue
            if c == quote:
                state = "code"
            if c != "\n":
                out[i] = " "
            i += 1
    return "".join(out)


def find_matching(text: str, open_pos: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def component_for_file(path: str) -> str:
    p = Path(path)
    parts = list(p.with_suffix("").parts)
    return "/".join(parts) if parts else str(p)


def parse_param_names(params: str) -> list[str]:
    params = params.strip()
    if not params or params == "void":
        return []
    # Split top-level commas (respect parentheses).
    chunks: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in params:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            chunks.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        chunks.append("".join(cur))
    names = []
    for chunk in chunks:
        c = chunk.strip()
        if not c or c == "void" or c == "...":
            continue
        m = PARAM_FP_RE.search(c)
        if m:
            names.append(m.group(1))
            continue
        # Remove array suffix for name extraction.
        c2 = re.sub(r"\[[^\]]*\]\s*$", "", c).strip()
        m = PARAM_NAME_RE.search(c2)
        if m:
            names.append(m.group(1))
    return names


def _header_start(stripped: str, name_start: int) -> tuple[int, str]:
    delimiters = [stripped.rfind(ch, 0, name_start) for ch in ";}{"]
    start = max(delimiters) + 1
    header = stripped[start:name_start]
    # Drop preprocessor directives and any leading junk before a blank line.
    lines = header.splitlines(keepends=True)
    kept: list[str] = []
    for line in lines:
        if line.lstrip().startswith("#"):
            kept = []
        else:
            kept.append(line)
    header = "".join(kept)
    # Strip comments' blank lines okay. Determine actual offset by trimming.
    stripped_header = header.strip()
    if stripped_header:
        start = start + header.find(stripped_header)
    return start, stripped_header


def parse_c_file(path: Path, root: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    stripped = strip_c(raw)
    rel = str(path.relative_to(root)).replace("\\", "/")
    newlines = [i for i, ch in enumerate(stripped) if ch == "\n"]

    def line_of(offset: int) -> int:
        return bisect.bisect_right(newlines, offset) + 1

    functions: list[dict[str, Any]] = []
    seen_ranges: set[tuple[int, int]] = set()
    consumed_until = -1

    for m in FUNC_RE.finditer(stripped):
        name = m.group(1)
        if name in CONTROL_KEYWORDS:
            continue
        name_pos = m.start(1)
        if name_pos < consumed_until:
            continue
        params = m.group(2)
        header_start, header = _header_start(stripped, name_pos)
        if not header or "=" in header or HEADER_FORBIDDEN_RE.search(header):
            continue
        if header.strip() in CONTROL_KEYWORDS:
            continue
        # Reject if header looks like part of an expression/call.
        if re.search(r"[\w)\]]\s*=\s*$", header):
            continue
        open_brace = m.end() - 1
        close_brace = find_matching(stripped, open_brace)
        if close_brace < 0:
            continue
        key = (open_brace, close_brace)
        if key in seen_ranges:
            continue
        seen_ranges.add(key)
        consumed_until = close_brace + 1

        body = raw[open_brace + 1 : close_brace]
        body_stripped = stripped[open_brace + 1 : close_brace]
        start_line = line_of(header_start)
        if start_line == line_of(name_pos) and "\n" in header.strip():
            # Header began on a previous line; header_start already covers it.
            pass
        end_line = line_of(close_brace)
        is_static = bool(re.search(r"\bstatic\b", header))
        signature = re.sub(
            r"\s+", " ", (header + " " + name + "(" + params + ")")
        ).strip()
        functions.append(
            {
                "name": name,
                "file": rel,
                "start_line": start_line,
                "end_line": end_line,
                "header": header.strip(),
                "signature": signature,
                "is_static": is_static,
                "params": parse_param_names(params),
                "body": body,
                "body_start_line": line_of(open_brace + 1),
                "body_offset": open_brace + 1,
                "body_stripped": body_stripped,
                "parser": "lexical",
            }
        )

    # Types.
    types: list[dict[str, Any]] = []
    for m in TYPE_RE.finditer(stripped):
        kind = m.group("kind")
        tag = m.group("tag")
        open_brace = stripped.find("{", m.start())
        close_brace = find_matching(stripped, open_brace)
        if close_brace < 0:
            continue
        alias = None
        after = stripped[close_brace + 1 : close_brace + 160]
        am = re.match(r"\s*([A-Za-z_]\w*)\s*;", after)
        if m.group("typedef") and am:
            alias = am.group(1)
        elif am and not tag:
            alias = am.group(1)
        name = alias or tag
        if not name:
            continue
        fields: list[dict[str, Any]] = []
        if kind != "enum":
            body = stripped[open_brace + 1 : close_brace]
            base_line = line_of(open_brace + 1)
            offset = 0
            for part in body.split(";"):
                part_offset = offset
                offset += len(part) + 1
                p = part.strip()
                if not p:
                    continue
                fp = FP_FIELD_RE.search(p)
                if fp:
                    fields.append(
                        {
                            "name": fp.group(1),
                            "type": re.sub(r"\s+", " ", p),
                            "is_function_pointer": True,
                            "line": base_line + body[:part_offset].count("\n"),
                        }
                    )
                    continue
                fm = re.search(r"([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*$", p)
                if fm:
                    fields.append(
                        {
                            "name": fm.group(1),
                            "type": re.sub(r"\s+", " ", p[: fm.start(1)]).strip() or p,
                            "array": fm.group(2),
                            "is_function_pointer": False,
                            "line": base_line + body[:part_offset].count("\n"),
                        }
                    )
        types.append(
            {
                "name": name,
                "tag": tag,
                "kind": kind,
                "file": rel,
                "line": line_of(m.start()),
                "fields": fields,
            }
        )

    return {
        "path": rel,
        "raw": raw,
        "stripped": stripped,
        "newlines": newlines,
        "functions": functions,
        "types": types,
        "lines": raw.count("\n") + (0 if raw.endswith("\n") else 1),
        "parser": "lexical",
    }


def _merge_lexical_missing(clang_parsed: dict[str, Any], lexical: dict[str, Any]) -> tuple[int, int]:
    """Keep functions/types that clang omitted due to preprocessor branches/stubs."""
    existing = clang_parsed.setdefault("functions", [])
    spans = [(fn["start_line"], fn["end_line"]) for fn in existing]
    keys = {(fn["name"], fn["start_line"]) for fn in existing}
    funcs_added = 0
    for fn in lexical.get("functions") or []:
        key = (fn["name"], fn["start_line"])
        if key in keys:
            continue
        s, e = fn["start_line"], fn["end_line"]
        if any(not (e < es or s > ee) for es, ee in spans):
            continue
        item = dict(fn)
        item["parser"] = "lexical"
        existing.append(item)
        spans.append((s, e))
        keys.add(key)
        funcs_added += 1
    existing.sort(key=lambda f: (f["start_line"], f["name"]))
    types = clang_parsed.setdefault("types", [])
    seen_types = {t.get("name") for t in types}
    types_added = 0
    for t in lexical.get("types") or []:
        if t.get("name") in seen_types:
            continue
        types.append(dict(t))
        seen_types.add(t.get("name"))
        types_added += 1
    if funcs_added:
        clang_parsed["lexical_functions_merged"] = funcs_added
    if types_added:
        clang_parsed["lexical_types_merged"] = types_added
    return funcs_added, types_added


_PARSE_WORKER_STATE: dict[str, Any] = {}


def _init_parse_worker(
    root_str: str,
    config: dict[str, Any] | None,
    compile_cmds: dict[str, dict[str, Any]] | None,
    use_clang: bool,
) -> None:
    _PARSE_WORKER_STATE.clear()
    _PARSE_WORKER_STATE.update(
        {
            "root": Path(root_str),
            "config": config,
            "compile_cmds": compile_cmds,
            "use_clang": use_clang,
        }
    )


def _parse_one_for_index(
    path: Path,
    root: Path,
    config: dict[str, Any] | None,
    compile_cmds: dict[str, dict[str, Any]] | None,
    use_clang: bool,
) -> dict[str, Any]:
    try:
        parsed = None
        if use_clang:
            try:
                from . import clang_frontend

                parsed = clang_frontend.parse_file_with_clang(
                    path, root, config, compile_commands=compile_cmds
                )
            except Exception:
                parsed = None
        if parsed is None:
            parsed = parse_c_file(path, root)
        elif parsed.get("parser") == "clang":
            # Preserve functions/types hidden by preprocessor guards or
            # synthesized config stubs using the cheap lexical pass.
            try:
                lexical = parse_c_file(path, root)
                _merge_lexical_missing(parsed, lexical)
            except Exception:
                pass
        return parsed
    except Exception as exc:  # keep indexing robust
        return {
            "path": str(path.relative_to(root)).replace("\\", "/"),
            "raw": "",
            "stripped": "",
            "newlines": [],
            "functions": [],
            "types": [],
            "lines": 0,
            "error": str(exc),
            "parser": "lexical",
        }


def _parse_worker(path_str: str) -> dict[str, Any]:
    state = _PARSE_WORKER_STATE
    return _parse_one_for_index(
        Path(path_str),
        state["root"],
        state["config"],
        state["compile_cmds"],
        state["use_clang"],
    )


def index_codebase(root: str | Path, config: dict[str, Any] | None = None) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"target directory does not exist: {root}")
    graph_cfg = (config or {}).get("graph", {}) if isinstance(config, dict) else {}
    parser_mode = str(graph_cfg.get("parser") or "auto").lower()
    if parser_mode not in ("auto", "clang", "lexical"):
        raise ValueError(f"unknown graph.parser: {parser_mode} (expected auto, clang or lexical)")
    clang_mod = None
    if parser_mode != "lexical":
        try:
            from . import clang_frontend

            if clang_frontend.clang_available():
                clang_mod = clang_frontend
            elif parser_mode == "clang":
                raise RuntimeError("graph.parser=clang requested but `clang` was not found on PATH")
        except ImportError:
            if parser_mode == "clang":
                raise RuntimeError("graph.parser=clang requested but clang frontend is unavailable")

    skip_dirs = {".git", "build", "CMakeFiles", "node_modules", "__pycache__", ".venv"}
    source_paths = [
        path
        for path in sorted(root.rglob("*"))
        if path.is_file()
        and path.suffix in (".c", ".h")
        and not any(part in skip_dirs for part in path.relative_to(root).parts)
    ]
    try:
        jobs = int(graph_cfg.get("jobs") or 0)
    except (TypeError, ValueError):
        jobs = 0
    if jobs <= 0:
        jobs = min(8, os.cpu_count() or 1)
    use_clang = clang_mod is not None
    if not use_clang:
        jobs = 1
    compile_cmds = None
    compile_meta: dict[str, Any] | None = None
    if clang_mod is not None:
        try:
            prepared = clang_mod.prepare_compile_commands(root, source_paths=source_paths, config=config)
            compile_cmds = prepared["mapping"]
            compile_meta = prepared["meta"]
        except Exception as exc:
            compile_cmds = {}
            compile_meta = {"origin": "none", "error": str(exc)}
    preparsed: dict[Path, dict[str, Any]] = {}
    clang_probe: dict[str, Any] | None = None

    def parse_one(path: Path) -> dict[str, Any]:
        if path in preparsed:
            return preparsed[path]
        return _parse_one_for_index(path, root, config, compile_cmds, use_clang and clang_mod is not None)

    # Without compile_commands.json, many real-world trees fail clang fast on
    # missing generated headers. Probe a spread of files before paying clang
    # startup cost for the whole tree; explicit parser=clang always probes all.
    has_explicit_compile_commands = bool((compile_meta or {}).get("explicit_entries"))
    if (
        use_clang
        and parser_mode == "auto"
        and not has_explicit_compile_commands
        and len(source_paths) > 25
    ):
        probe_count = min(12, len(source_paths))
        probe_indices = sorted(
            {round(i * (len(source_paths) - 1) / max(1, probe_count - 1)) for i in range(probe_count)}
        )
        probe_paths = [source_paths[i] for i in probe_indices]
        ok = 0
        for ppath in probe_paths:
            parsed = parse_one(ppath)
            preparsed[ppath] = parsed
            if parsed.get("parser") == "clang":
                ok += 1
        clang_probe = {"probed": len(probe_paths), "clang_ok": ok}
        if ok < max(2, len(probe_paths) // 4):
            use_clang = False
            jobs = 1
            clang_probe["fallback"] = "lexical"

    files: list[dict[str, Any]] = []
    parser_counts = {"clang": 0, "lexical": 0}
    used_processes = False
    if (
        use_clang
        and clang_mod is not None
        and jobs > 1
        and len(source_paths) >= 32
    ):
        # libclang traversal is Python/ctypes heavy and GIL-bound across
        # threads; use processes for substantial clang-indexed trees.
        try:
            import multiprocessing as mp

            methods = mp.get_all_start_methods()
            method = "fork" if "fork" in methods else methods[0]
            ctx = mp.get_context(method)
            pending_paths = [path for path in source_paths if path not in preparsed]
            parsed_by_path: dict[Path, dict[str, Any]] = {}
            if pending_paths:
                with ProcessPoolExecutor(
                    max_workers=jobs,
                    mp_context=ctx,
                    initializer=_init_parse_worker,
                    initargs=(str(root), config, compile_cmds, True),
                ) as pool:
                    for path, parsed in zip(
                        pending_paths,
                        pool.map(_parse_worker, [str(p) for p in pending_paths], chunksize=1),
                    ):
                        parsed_by_path[path] = parsed
            for path in source_paths:
                parsed = preparsed.get(path) or parsed_by_path[path]
                files.append(parsed)
                pname = parsed.get("parser", "lexical")
                parser_counts[pname] = parser_counts.get(pname, 0) + 1
            used_processes = True
        except Exception:
            files = []
            parser_counts = {"clang": 0, "lexical": 0}
    if not used_processes:
        if jobs > 1 and len(source_paths) > 1:
            with ThreadPoolExecutor(max_workers=jobs) as pool:
                for parsed in pool.map(parse_one, source_paths):
                    files.append(parsed)
                    pname = parsed.get("parser", "lexical")
                    parser_counts[pname] = parser_counts.get(pname, 0) + 1
        else:
            for path in source_paths:
                parsed = parse_one(path)
                files.append(parsed)
                pname = parsed.get("parser", "lexical")
                parser_counts[pname] = parser_counts.get(pname, 0) + 1

    # Assign ids.
    all_funcs: list[dict[str, Any]] = []
    for f in files:
        for fn in f["functions"]:
            all_funcs.append(fn)
    all_funcs.sort(key=lambda x: (x["file"], x["start_line"], x["name"]))
    for idx, fn in enumerate(all_funcs, start=1):
        fn["id"] = idx

    funcs_by_file: dict[str, list[dict[str, Any]]] = {}
    for fn in all_funcs:
        funcs_by_file.setdefault(fn["file"], []).append(fn)
    funcs_by_name: dict[str, list[dict[str, Any]]] = {}
    for fn in all_funcs:
        funcs_by_name.setdefault(fn["name"], []).append(fn)

    calls: list[dict[str, Any]] = []
    field_calls: list[dict[str, Any]] = []
    fp_assignments: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[int, int, str]] = set()

    def add_edge(caller_id: int, callee_id: int, kind: str, line: int, via: str | None = None) -> None:
        if caller_id == callee_id and (caller_id, callee_id, kind) in edge_keys:
            return
        key = (caller_id, callee_id, kind)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(
            {
                "caller_id": caller_id,
                "callee_id": callee_id,
                "kind": kind,
                "line": line,
                "via": via,
            }
        )

    # Collect calls and assignments per function.
    for f in files:
        stripped = f["stripped"]
        newlines = f["newlines"]

        def line_at(offset: int) -> int:
            return bisect.bisect_right(newlines, offset) + 1

        for fn in funcs_by_file.get(f["path"], []):
            if fn.get("parser") == "clang":
                for rec in fn.get("calls") or []:
                    callee = rec.get("callee")
                    if not callee or callee in CONTROL_KEYWORDS:
                        continue
                    calls.append(
                        {"function_id": fn["id"], "callee": callee, "line": int(rec.get("line") or fn["start_line"])}
                    )
                for rec in fn.get("field_calls") or []:
                    field = rec.get("field")
                    if field:
                        field_calls.append(
                            {"function_id": fn["id"], "field": field, "line": int(rec.get("line") or fn["start_line"])}
                        )
                for rec in fn.get("fp_assignments") or []:
                    target = rec.get("target")
                    name = rec.get("name")
                    if not target or not name:
                        continue
                    fp_assignments.append(
                        {
                            "function_id": fn["id"],
                            "is_field": bool(rec.get("is_field")),
                            "name": name,
                            "target": target,
                            "line": int(rec.get("line") or fn["start_line"]),
                        }
                    )
                continue
            body_global_offset = fn.get("body_offset")
            if body_global_offset is None:
                continue
            body_global_start = body_global_offset
            body_stripped = fn["body_stripped"]
            for cm in CALL_RE.finditer(body_stripped):
                callee = cm.group(1)
                if callee in CONTROL_KEYWORDS:
                    continue
                # Check whether preceded by . or -> (indirect field call).
                before = body_stripped[: cm.start()].rstrip()
                line = line_at(body_global_start + cm.start())
                if before.endswith("->") or before.endswith("."):
                    field_calls.append(
                        {"function_id": fn["id"], "field": callee, "line": line}
                    )
                else:
                    calls.append(
                        {"function_id": fn["id"], "callee": callee, "line": line}
                    )
            for am in FP_ASSIGN_FIELD_RE.finditer(body_stripped):
                target = am.group(4)
                if target in CONTROL_KEYWORDS:
                    continue
                fp_assignments.append(
                    {
                        "function_id": fn["id"],
                        "is_field": True,
                        "name": am.group(3),
                        "target": target,
                        "line": line_at(body_global_start + am.start()),
                    }
                )
            for am in FP_ASSIGN_VAR_RE.finditer(body_stripped):
                lhs, rhs = am.group(1), am.group(2)
                if lhs in CONTROL_KEYWORDS or rhs in CONTROL_KEYWORDS:
                    continue
                if rhs in funcs_by_name:
                    fp_assignments.append(
                        {
                            "function_id": fn["id"],
                            "is_field": False,
                            "name": lhs,
                            "target": rhs,
                            "line": line_at(body_global_start + am.start()),
                        }
                    )

    # Resolve direct calls.
    for call in calls:
        matches = funcs_by_name.get(call["callee"], [])
        if not matches:
            continue
        caller = next((fn for fn in all_funcs if fn["id"] == call["function_id"]), None)
        caller_file = caller["file"] if caller else None
        same_file = [m for m in matches if m["file"] == caller_file]
        targets = same_file or matches
        for t in targets:
            add_edge(call["function_id"], t["id"], "direct", call["line"], via=call["callee"])

    # Resolve function pointer assignments and indirect calls.
    field_targets: dict[str, set[str]] = {}
    var_targets: dict[str, set[str]] = {}
    for a in fp_assignments:
        if a["target"] not in funcs_by_name:
            continue
        if a["is_field"]:
            field_targets.setdefault(a["name"], set()).add(a["target"])
        else:
            var_targets.setdefault(a["name"], set()).add(a["target"])
    for fc in field_calls:
        for target_name in field_targets.get(fc["field"], set()):
            for t in funcs_by_name.get(target_name, []):
                add_edge(fc["function_id"], t["id"], "synthetic", fc["line"], via=fc["field"])
    # Variable-based function pointer calls appear as regular call rows.
    for call in calls:
        if call["callee"] in funcs_by_name:
            continue
        for target_name in var_targets.get(call["callee"], set()):
            for t in funcs_by_name.get(target_name, []):
                add_edge(call["function_id"], t["id"], "synthetic", call["line"], via=call["callee"])

    return {
        "root": str(root),
        "files": files,
        "functions": all_funcs,
        "types": [t for f in files for t in f["types"]],
        "calls": calls,
        "field_calls": field_calls,
        "fp_assignments": fp_assignments,
        "edges": edges,
        "parser_counts": parser_counts,
        "parser_jobs": jobs,
        "clang_probe": clang_probe,
        "compile_commands": compile_meta,
        "lexical_functions_merged": sum(
            int(f.get("lexical_functions_merged") or 0) for f in files
        ),
        "lexical_types_merged": sum(int(f.get("lexical_types_merged") or 0) for f in files),
    }


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    component TEXT NOT NULL,
    lines INTEGER NOT NULL,
    sha TEXT
);
CREATE TABLE IF NOT EXISTS functions (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    file TEXT NOT NULL,
    component TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    header TEXT,
    signature TEXT,
    is_static INTEGER NOT NULL,
    params_json TEXT NOT NULL,
    body TEXT NOT NULL,
    body_start_line INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(name);
CREATE INDEX IF NOT EXISTS idx_functions_file ON functions(file);
CREATE TABLE IF NOT EXISTS types (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    tag TEXT,
    kind TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER,
    fields_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS edges (
    caller_id INTEGER NOT NULL,
    callee_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    line INTEGER,
    via TEXT,
    PRIMARY KEY (caller_id, callee_id, kind)
);
CREATE INDEX IF NOT EXISTS idx_edges_caller ON edges(caller_id);
CREATE INDEX IF NOT EXISTS idx_edges_callee ON edges(callee_id);
CREATE TABLE IF NOT EXISTS calls (
    function_id INTEGER NOT NULL,
    callee TEXT NOT NULL,
    line INTEGER
);
CREATE TABLE IF NOT EXISTS fp_assignments (
    function_id INTEGER,
    is_field INTEGER NOT NULL,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    line INTEGER
);
"""


class GraphDB:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    @classmethod
    def build(
        cls,
        target_dir: str | Path,
        db_path: str | Path,
        config: dict[str, Any] | None = None,
    ) -> "GraphDB":
        indexed = index_codebase(target_dir, config=config)
        db = cls(db_path)
        with db.conn:
            db.conn.execute("DELETE FROM meta")
            db.conn.execute("DELETE FROM files")
            db.conn.execute("DELETE FROM functions")
            db.conn.execute("DELETE FROM types")
            db.conn.execute("DELETE FROM edges")
            db.conn.execute("DELETE FROM calls")
            db.conn.execute("DELETE FROM fp_assignments")
            db.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('root', ?)",
                (indexed["root"],),
            )
            db.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('parser_counts', ?)",
                (json.dumps(indexed.get("parser_counts") or {}),),
            )
            db.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('parser_jobs', ?)",
                (str(indexed.get("parser_jobs") or 1),),
            )
            if indexed.get("clang_probe"):
                db.conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('clang_probe', ?)",
                    (json.dumps(indexed["clang_probe"]),),
                )
            if indexed.get("compile_commands"):
                db.conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('compile_commands', ?)",
                    (json.dumps(indexed["compile_commands"]),),
                )
            for key in ("lexical_functions_merged", "lexical_types_merged"):
                if indexed.get(key):
                    db.conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        (key, str(int(indexed[key]))),
                    )
            for f in indexed["files"]:
                db.conn.execute(
                    "INSERT INTO files (path, component, lines, sha) VALUES (?, ?, ?, ?)",
                    (
                        f["path"],
                        component_for_file(f["path"]),
                        f["lines"],
                        f.get("error"),
                    ),
                )
            for fn in indexed["functions"]:
                db.conn.execute(
                    "INSERT INTO functions (id, name, file, component, start_line, end_line, header, signature, is_static, params_json, body, body_start_line)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        fn["id"],
                        fn["name"],
                        fn["file"],
                        component_for_file(fn["file"]),
                        fn["start_line"],
                        fn["end_line"],
                        fn["header"],
                        fn["signature"],
                        1 if fn["is_static"] else 0,
                        json.dumps(fn["params"]),
                        fn["body"],
                        fn["body_start_line"],
                    ),
                )
            for t in indexed["types"]:
                db.conn.execute(
                    "INSERT INTO types (name, tag, kind, file, line, fields_json) VALUES (?, ?, ?, ?, ?, ?)",
                    (t["name"], t["tag"], t["kind"], t["file"], t["line"], json.dumps(t["fields"])),
                )
            for e in indexed["edges"]:
                db.conn.execute(
                    "INSERT OR IGNORE INTO edges (caller_id, callee_id, kind, line, via) VALUES (?, ?, ?, ?, ?)",
                    (e["caller_id"], e["callee_id"], e["kind"], e["line"], e["via"]),
                )
            for c in indexed["calls"]:
                db.conn.execute(
                    "INSERT INTO calls (function_id, callee, line) VALUES (?, ?, ?)",
                    (c["function_id"], c["callee"], c["line"]),
                )
            for a in indexed["fp_assignments"]:
                db.conn.execute(
                    "INSERT INTO fp_assignments (function_id, is_field, name, target, line) VALUES (?, ?, ?, ?, ?)",
                    (a["function_id"], 1 if a["is_field"] else 0, a["name"], a["target"], a["line"]),
                )
        return db

    def root(self) -> str:
        row = self.conn.execute("SELECT value FROM meta WHERE key='root'").fetchone()
        return row["value"] if row else ""

    def stats(self) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "root": self.root(),
            "files": self.conn.execute("SELECT COUNT(*) AS c FROM files").fetchone()["c"],
            "functions": self.conn.execute("SELECT COUNT(*) AS c FROM functions").fetchone()["c"],
            "types": self.conn.execute("SELECT COUNT(*) AS c FROM types").fetchone()["c"],
            "edges": self.conn.execute("SELECT COUNT(*) AS c FROM edges").fetchone()["c"],
            "direct_edges": self.conn.execute(
                "SELECT COUNT(*) AS c FROM edges WHERE kind='direct'"
            ).fetchone()["c"],
            "synthetic_edges": self.conn.execute(
                "SELECT COUNT(*) AS c FROM edges WHERE kind='synthetic'"
            ).fetchone()["c"],
        }
        row = self.conn.execute("SELECT value FROM meta WHERE key='parser_counts'").fetchone()
        if row:
            try:
                stats["parsers"] = json.loads(row["value"])
            except Exception:
                pass
        row = self.conn.execute("SELECT value FROM meta WHERE key='parser_jobs'").fetchone()
        if row:
            try:
                stats["parser_jobs"] = int(row["value"])
            except Exception:
                pass
        row = self.conn.execute("SELECT value FROM meta WHERE key='clang_probe'").fetchone()
        if row:
            try:
                stats["clang_probe"] = json.loads(row["value"])
            except Exception:
                pass
        row = self.conn.execute("SELECT value FROM meta WHERE key='compile_commands'").fetchone()
        if row:
            try:
                stats["compile_commands"] = json.loads(row["value"])
            except Exception:
                pass
        for key in ("lexical_functions_merged", "lexical_types_merged"):
            row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            if row:
                try:
                    stats[key] = int(row["value"])
                except Exception:
                    pass
        return stats

    def _func_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "file": row["file"],
            "component": row["component"],
            "start_line": row["start_line"],
            "end_line": row["end_line"],
            "header": row["header"],
            "signature": row["signature"],
            "is_static": bool(row["is_static"]),
            "params": json.loads(row["params_json"]),
            "body": row["body"],
            "body_start_line": row["body_start_line"],
        }

    def functions(self, name: str | None = None, file: str | None = None) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if name is not None:
            clauses.append("name = ?")
            params.append(name)
        if file is not None:
            clauses.append("file = ?")
            params.append(file)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            "SELECT * FROM functions" + where + " ORDER BY file, start_line, name", params
        ).fetchall()
        return [self._func_row(r) for r in rows]

    def all_functions(self) -> list[dict[str, Any]]:
        return self.functions()

    def function_summaries(self) -> list[dict[str, Any]]:
        """Lightweight function metadata without bodies/params (for recon)."""
        rows = self.conn.execute(
            "SELECT id, name, file, component, start_line, end_line, header, signature, is_static"
            " FROM functions ORDER BY file, start_line, name"
        ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "file": row["file"],
                "component": row["component"],
                "start_line": row["start_line"],
                "end_line": row["end_line"],
                "header": row["header"],
                "signature": row["signature"],
                "is_static": bool(row["is_static"]),
                "params": [],
                "body": "",
            }
            for row in rows
        ]

    def get_function(self, function_id: int) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM functions WHERE id=?", (function_id,)).fetchone()
        return self._func_row(row) if row else None

    def resolve(self, query: str) -> dict[str, Any]:
        q = query.strip()
        functions = self.conn.execute(
            "SELECT * FROM functions WHERE name = ? OR signature LIKE ? ORDER BY file, start_line LIMIT 50",
            (q, f"%{q}%"),
        ).fetchall()
        files = self.conn.execute(
            "SELECT path, component, lines FROM files WHERE path LIKE ? ORDER BY path LIMIT 50",
            (f"%{q}%",),
        ).fetchall()
        return {
            "query": q,
            "functions": [self._func_row(r) for r in functions],
            "files": [dict(r) for r in files],
        }

    def callers(self, function_id: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT f.* , e.kind AS edge_kind, e.line AS edge_line, e.via AS edge_via"
            " FROM edges e JOIN functions f ON f.id = e.caller_id"
            " WHERE e.callee_id = ? ORDER BY f.file, f.start_line",
            (function_id,),
        ).fetchall()
        out = []
        for r in rows:
            d = self._func_row(r)
            d["edge_kind"] = r["edge_kind"]
            d["edge_line"] = r["edge_line"]
            d["edge_via"] = r["edge_via"]
            out.append(d)
        return out

    def callees(self, function_id: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT f.*, e.kind AS edge_kind, e.line AS edge_line, e.via AS edge_via"
            " FROM edges e JOIN functions f ON f.id = e.callee_id"
            " WHERE e.caller_id = ? ORDER BY f.file, f.start_line",
            (function_id,),
        ).fetchall()
        out = []
        for r in rows:
            d = self._func_row(r)
            d["edge_kind"] = r["edge_kind"]
            d["edge_line"] = r["edge_line"]
            d["edge_via"] = r["edge_via"]
            out.append(d)
        return out

    def reachable(self, entry_name: str) -> dict[str, Any]:
        starts = self.functions(name=entry_name)
        if not starts:
            # Try unique suffix match.
            rows = self.conn.execute(
                "SELECT * FROM functions WHERE name LIKE ? OR signature LIKE ? LIMIT 20",
                (f"%{entry_name}%", f"%{entry_name}%"),
            ).fetchall()
            starts = [self._func_row(r) for r in rows]
        if not starts:
            return {"entry": entry_name, "functions": [], "files": [], "edges": []}
        seen_ids: set[int] = set()
        func_by_id: dict[int, dict[str, Any]] = {}
        queue: deque[int] = deque()
        for s in starts:
            if s["id"] not in seen_ids:
                seen_ids.add(s["id"])
                func_by_id[s["id"]] = s
                queue.append(s["id"])
        traversal_edges: list[dict[str, Any]] = []
        while queue:
            cur = queue.popleft()
            rows = self.conn.execute(
                "SELECT callee_id, kind, line, via FROM edges WHERE caller_id=? ORDER BY callee_id",
                (cur,),
            ).fetchall()
            for r in rows:
                cid = r["callee_id"]
                if cid in seen_ids:
                    continue
                fn = self.get_function(cid)
                if not fn:
                    continue
                seen_ids.add(cid)
                func_by_id[cid] = fn
                queue.append(cid)
                traversal_edges.append(
                    {
                        "caller_id": cur,
                        "callee_id": cid,
                        "kind": r["kind"],
                        "line": r["line"],
                        "via": r["via"],
                    }
                )
        funcs = sorted(func_by_id.values(), key=lambda f: (f["file"], f["start_line"], f["name"]))
        files = sorted({f["file"] for f in funcs})
        return {
            "entry": entry_name,
            "functions": funcs,
            "files": files,
            "edges": traversal_edges,
        }

    def list_types(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM types ORDER BY file, line").fetchall()
        return [
            {
                "id": r["id"],
                "name": r["name"],
                "tag": r["tag"],
                "kind": r["kind"],
                "file": r["file"],
                "line": r["line"],
                "fields": json.loads(r["fields_json"]),
            }
            for r in rows
        ]
