from __future__ import annotations

import bisect
import gzip
import hashlib
import json
import os
import re
import sqlite3
import time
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

C_SUFFIXES = (".c", ".h")
CPP_SUFFIXES = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".C", ".H", ".CPP", ".CC")
SOURCE_SUFFIXES = C_SUFFIXES + CPP_SUFFIXES


def is_cpp_path(path: str | Path) -> bool:
    return Path(str(path)).suffix in CPP_SUFFIXES


def language_for_path(path: str | Path) -> str:
    return "cpp" if is_cpp_path(path) else "c"


HEADER_FORBIDDEN_RE = re.compile(
    r"\b(if|for|while|switch|return|else|do|sizeof|typedef|case|goto)\b"
)
FUNC_RE = re.compile(
    r"\b(?P<name>(?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)\s*\(([^;{}]*?)\)\s*(?:const\s*)?\{",
    re.DOTALL,
)
CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
TYPE_RE = re.compile(
    r"(?P<typedef>\btypedef\s+)?\b(?P<kind>struct|union|enum|class)\s*(?P<tag>[A-Za-z_]\w*)?\s*\{"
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
    # Split top-level commas (respect parentheses and C++ template brackets).
    chunks: list[str] = []
    depth = 0
    angle = 0
    cur: list[str] = []
    for ch in params:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        if ch == "," and depth == 0 and angle == 0:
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
        # Strip C++ default arguments before extracting the parameter name.
        c = re.sub(r"\s*=\s*[^,]+$", "", c).strip()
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
        name = m.group("name")
        base_name = name.split("::")[-1].lstrip("~")
        if base_name in CONTROL_KEYWORDS or name in CONTROL_KEYWORDS:
            continue
        name_pos = m.start("name")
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
        is_template = bool(re.search(r"\btemplate\s*<", header))
        signature = re.sub(
            r"\s+", " ", (header + " " + name + "(" + params + ")")
        ).strip()
        functions.append(
            {
                "name": base_name if "::" not in name else base_name,
                "qualname": name,
                "file": rel,
                "language": language_for_path(path),
                "start_line": start_line,
                "end_line": end_line,
                "header": header.strip(),
                "signature": signature,
                "is_static": is_static,
                "is_template": is_template,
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
        "language": language_for_path(path),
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
    seen_tags = {str(t.get("name", "")).split("::")[-1] for t in types}
    types_added = 0
    for t in lexical.get("types") or []:
        if t.get("name") in seen_types or t.get("name") in seen_tags:
            continue
        types.append(dict(t))
        seen_types.add(t.get("name"))
        seen_tags.add(str(t.get("name", "")).split("::")[-1])
        types_added += 1
    if funcs_added:
        clang_parsed["lexical_functions_merged"] = funcs_added
    if types_added:
        clang_parsed["lexical_types_merged"] = types_added
    return funcs_added, types_added


def _parse_cache_settings(config: dict[str, Any] | None) -> tuple[Path | None, bool]:
    graph_cfg = (config or {}).get("graph", {}) if isinstance(config, dict) else {}
    if not bool(graph_cfg.get("cache_parsed", True)):
        return None, False
    explicit = graph_cfg.get("cache_dir")
    if explicit:
        p = Path(str(explicit)).expanduser()
        return p, True
    try:
        from .config import resolve_data_dir

        data_dir = resolve_data_dir(config or {})
    except Exception:
        data_dir = Path(os.environ.get("VR_HARNESS_DATA_DIR") or (Path.home() / ".local/share/vr-harness"))
    return Path(data_dir).expanduser() / "graph_cache" / "parsed_files", True


def _file_meta(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError:
        raw = b""
    try:
        stat = path.stat()
        mtime = stat.st_mtime
        size = stat.st_size
    except OSError:
        mtime = None
        size = None
    return {
        "sha": hashlib.sha256(raw).hexdigest(),
        "mtime": mtime,
        "size": size,
        "language": language_for_path(path),
    }


def _parse_cache_key(
    path: Path,
    root: Path,
    config: dict[str, Any] | None,
    compile_cmds: dict[str, dict[str, Any]] | None,
    meta: dict[str, Any],
) -> str:
    graph_cfg = (config or {}).get("graph", {}) if isinstance(config, dict) else {}
    entry = (compile_cmds or {}).get(str(path.resolve()))
    fingerprint = {
        "sha": meta.get("sha"),
        "backend": graph_cfg.get("clang_backend") or "auto",
        "parser": graph_cfg.get("parser") or "auto",
        "args": graph_cfg.get("clang_args") or [],
        "include_dirs": graph_cfg.get("include_dirs") or [],
        "defines": graph_cfg.get("defines") or [],
        "entry": json.dumps(entry, sort_keys=True) if entry else None,
        "rel": str(path.relative_to(root)).replace("\\", "/"),
    }
    return hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode("utf-8")).hexdigest()[:32]


def _parse_cache_load(cache_dir: Path, key: str) -> dict[str, Any] | None:
    path = cache_dir / f"{key}.json.gz"
    if not path.is_file():
        return None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _parse_cache_save(cache_dir: Path, key: str, parsed: dict[str, Any]) -> None:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        path = cache_dir / f"{key}.json.gz"
        tmp = path.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(parsed, fh, default=str)
        os.replace(tmp, path)
    except Exception:
        pass


_PARSE_WORKER_STATE: dict[str, Any] = {}


def _init_parse_worker(
    root_str: str,
    config: dict[str, Any] | None,
    compile_cmds: dict[str, dict[str, Any]] | None,
    use_clang: bool,
    cache_dir: str | None = None,
    cache_enabled: bool = False,
) -> None:
    _PARSE_WORKER_STATE.clear()
    _PARSE_WORKER_STATE.update(
        {
            "root": Path(root_str),
            "config": config,
            "compile_cmds": compile_cmds,
            "use_clang": use_clang,
            "cache_dir": Path(cache_dir) if cache_dir else None,
            "cache_enabled": cache_enabled,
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


def _parse_file_cached(
    path: Path,
    root: Path,
    config: dict[str, Any] | None,
    compile_cmds: dict[str, dict[str, Any]] | None,
    use_clang: bool,
    cache_dir: Path | None,
    cache_enabled: bool,
) -> dict[str, Any]:
    meta = _file_meta(path)
    if cache_enabled and cache_dir is not None:
        key = _parse_cache_key(path, root, config, compile_cmds, meta)
        cached = _parse_cache_load(cache_dir, key)
        if cached is not None:
            cached["cache_hit"] = True
            cached.update(meta)
            return cached
    parsed = _parse_one_for_index(path, root, config, compile_cmds, use_clang)
    parsed.update(meta)
    if cache_enabled and cache_dir is not None:
        key = _parse_cache_key(path, root, config, compile_cmds, meta)
        _parse_cache_save(cache_dir, key, parsed)
    parsed["cache_hit"] = False
    return parsed


def _parse_worker(path_str: str) -> dict[str, Any]:
    state = _PARSE_WORKER_STATE
    return _parse_file_cached(
        Path(path_str),
        state["root"],
        state["config"],
        state["compile_cmds"],
        state["use_clang"],
        state.get("cache_dir"),
        bool(state.get("cache_enabled")),
    )


def index_codebase(root: str | Path, config: dict[str, Any] | None = None) -> dict[str, Any]:
    build_started = time.time()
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
        and path.suffix in SOURCE_SUFFIXES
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
    cache_dir, cache_enabled = _parse_cache_settings(config)

    def parse_one(path: Path) -> dict[str, Any]:
        if path in preparsed:
            return preparsed[path]
        return _parse_file_cached(
            path,
            root,
            config,
            compile_cmds,
            use_clang and clang_mod is not None,
            cache_dir,
            cache_enabled,
        )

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
                    initargs=(
                        str(root),
                        config,
                        compile_cmds,
                        True,
                        str(cache_dir) if cache_dir is not None else None,
                        cache_enabled,
                    ),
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
    callers_by_id = {fn["id"]: fn for fn in all_funcs}
    for call in calls:
        matches = funcs_by_name.get(call["callee"], [])
        if not matches:
            continue
        caller = callers_by_id.get(call["function_id"])
        caller_file = caller["file"] if caller else None
        same_file = [m for m in matches if m["file"] == caller_file]
        targets = same_file or matches
        for t in targets:
            add_edge(call["function_id"], t["id"], "direct", call["line"], via=call["callee"])
    # C++ method calls parsed lexically appear as field calls; resolve methods
    # by name to the indexed method definitions.
    for fc in field_calls:
        matches = funcs_by_name.get(fc["field"], [])
        if not matches:
            continue
        caller = callers_by_id.get(fc["function_id"])
        caller_file = caller["file"] if caller else None
        same_file = [m for m in matches if m["file"] == caller_file]
        for t in same_file or matches:
            add_edge(fc["function_id"], t["id"], "direct", fc["line"], via=fc["field"])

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

    # Callback / function-pointer target propagation beyond simple assignments:
    # - function values passed as arguments bind to callee parameters;
    # - parameters copied into locals/fields/arrays propagate those targets;
    # - calls through a parameter/local/field get synthetic edges to targets.
    def _iter_body_calls(stripped_body: str, body_start: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in CALL_RE.finditer(stripped_body):
            callee = m.group(1)
            if callee in CONTROL_KEYWORDS:
                continue
            open_paren = stripped_body.find("(", m.end(1))
            if open_paren < 0:
                continue
            depth = 0
            close_paren = -1
            for i in range(open_paren, len(stripped_body)):
                ch = stripped_body[i]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_paren = i
                        break
            if close_paren < 0:
                continue
            args_text = stripped_body[open_paren + 1 : close_paren]
            args: list[str] = []
            depth = 0
            angle = 0
            cur: list[str] = []
            for ch in args_text:
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth = max(0, depth - 1)
                elif ch == "<":
                    angle += 1
                elif ch == ">":
                    angle = max(0, angle - 1)
                if ch == "," and depth == 0 and angle == 0:
                    args.append("".join(cur).strip())
                    cur = []
                else:
                    cur.append(ch)
            if cur and "".join(cur).strip():
                args.append("".join(cur).strip())
            line_no = body_start + stripped_body[: m.start(1)].count("\n")
            out.append({"callee": callee, "args": args, "line": line_no})
        return out

    def _targets_for_caller(caller_file: str, callee_name: str) -> list[dict[str, Any]]:
        matches = funcs_by_name.get(callee_name, [])
        if not matches:
            return []
        same = [m for m in matches if m["file"] == caller_file]
        return same or matches

    callback_bindings: dict[tuple[int, str], set[str]] = {}
    for fn in all_funcs:
        stripped_body = strip_c(fn.get("body") or "")
        body_start = int(fn.get("body_start_line") or fn.get("start_line") or 1)
        fn_calls = _iter_body_calls(stripped_body, body_start)
        file_targets: dict[str, set[str]] = {}
        # Array-element / pointer-array assignments: handlers[i] = foo;
        for am in re.finditer(
            r"\b([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=\s*&?\s*([A-Za-z_]\w*)\s*;",
            stripped_body,
        ):
            base, rhs = am.group(1), am.group(2)
            if rhs in funcs_by_name:
                file_targets.setdefault(base, set()).add(rhs)
        # Struct field assignments from local/param function pointers.
        for am in re.finditer(
            r"\b[A-Za-z_]\w*\s*(?:->|\.)\s*([A-Za-z_]\w*)\s*=\s*&?\s*([A-Za-z_]\w*)\s*;",
            stripped_body,
        ):
            field_name, rhs = am.group(1), am.group(2)
            if rhs in funcs_by_name:
                file_targets.setdefault(field_name, set()).add(rhs)
        for call in fn_calls:
            caller_file = fn["file"]
            callee_name = call["callee"]
            # Direct call targets: bind callback arguments to callee parameters.
            for target_def in _targets_for_caller(caller_file, callee_name):
                tparams = target_def.get("params") or []
                for ai, arg in enumerate(call["args"]):
                    if ai >= len(tparams):
                        break
                    arg_clean = re.sub(r"^\([^)]*\)\s*", "", arg.strip()).lstrip("&").strip()
                    idents = re.findall(r"\b([A-Za-z_]\w*)\b", arg_clean)
                    arg_targets: set[str] = set()
                    for ident in idents:
                        if ident in funcs_by_name:
                            arg_targets.add(ident)
                        arg_targets.update(file_targets.get(ident, set()))
                        arg_targets.update(var_targets.get(ident, set()))
                        arg_targets.update(callback_bindings.get((fn["id"], ident), set()))
                    if arg_targets:
                        pname = tparams[ai]
                        key = (target_def["id"], pname)
                        callback_bindings.setdefault(key, set()).update(arg_targets)
            # Indirect calls through callback variables/fields/params.
            indirect_targets: set[str] = set()
            indirect_targets.update(callback_bindings.get((fn["id"], callee_name), set()))
            indirect_targets.update(file_targets.get(callee_name, set()))
            indirect_targets.update(var_targets.get(callee_name, set()))
            indirect_targets.update(field_targets.get(callee_name, set()))
            if callee_name in funcs_by_name:
                indirect_targets = set()
            for target_name in indirect_targets:
                for t in funcs_by_name.get(target_name, []):
                    add_edge(fn["id"], t["id"], "synthetic", call["line"], via=callee_name)

    # Propagate callback bindings through assignments (local/param/field copying)
    # and further argument passing for a few fixed-point rounds.
    for _ in range(4):
        changed = False
        for fn in all_funcs:
            stripped_body = strip_c(fn.get("body") or "")
            body_start = int(fn.get("body_start_line") or fn.get("start_line") or 1)
            local_bindings: dict[tuple[int, str], set[str]] = {}
            for (bid, pname), targets in callback_bindings.items():
                if bid == fn["id"]:
                    local_bindings[(fn["id"], pname)] = set(targets)
            fn_calls = _iter_body_calls(stripped_body, body_start)
            # Direct assignment `lhs = rhs` and field assignment `x.f = rhs`.
            for am in re.finditer(
                r"\b([A-Za-z_]\w*)\s*(?:->|\.)?\s*([A-Za-z_]\w*)?\s*=\s*&?\s*([A-Za-z_]\w*)\s*;",
                stripped_body,
            ):
                lhs_base = am.group(1)
                rhs = am.group(3)
                rhs_targets = set()
                for ident in (rhs,):
                    rhs_targets.update(local_bindings.get((fn["id"], ident), set()))
                    rhs_targets.update(var_targets.get(ident, set()))
                    if ident in funcs_by_name:
                        rhs_targets.add(ident)
                if not rhs_targets:
                    continue
                key = (fn["id"], lhs_base)
                before = set(callback_bindings.get(key, set()))
                callback_bindings.setdefault(key, set()).update(rhs_targets)
                if callback_bindings[key] != before:
                    changed = True
            # Pass bound parameters/locals as arguments to direct callees.
            for call in fn_calls:
                for target_def in _targets_for_caller(fn["file"], call["callee"]):
                    tparams = target_def.get("params") or []
                    for ai, arg in enumerate(call["args"]):
                        if ai >= len(tparams):
                            break
                        arg_clean = re.sub(r"^\([^)]*\)\s*", "", arg.strip()).lstrip("&").strip()
                        idents = re.findall(r"\b([A-Za-z_]\w*)\b", arg_clean)
                        arg_targets: set[str] = set()
                        for ident in idents:
                            if ident in funcs_by_name:
                                arg_targets.add(ident)
                            arg_targets.update(callback_bindings.get((fn["id"], ident), set()))
                            arg_targets.update(var_targets.get(ident, set()))
                        if arg_targets:
                            key = (target_def["id"], tparams[ai])
                            before = set(callback_bindings.get(key, set()))
                            callback_bindings.setdefault(key, set()).update(arg_targets)
                            if callback_bindings[key] != before:
                                changed = True
            # Synthetic edges for calls through bound locals/params/fields.
            for call in fn_calls:
                callee_name = call["callee"]
                if callee_name in funcs_by_name:
                    continue
                targets = set(callback_bindings.get((fn["id"], callee_name), set()))
                targets.update(var_targets.get(callee_name, set()))
                targets.update(field_targets.get(callee_name, set()))
                for target_name in targets:
                    for t in funcs_by_name.get(target_name, []):
                        key = (fn["id"], t["id"], "synthetic")
                        if key not in edge_keys:
                            add_edge(fn["id"], t["id"], "synthetic", call["line"], via=callee_name)
                            changed = True
        if not changed:
            break

    languages: dict[str, int] = {}
    for f in files:
        lang = f.get("language") or language_for_path(f.get("path", ""))
        languages[lang] = languages.get(lang, 0) + 1
    cache_hits = sum(1 for f in files if f.get("cache_hit"))
    cache_misses = len(files) - cache_hits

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
        "languages": languages,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "build_ms": int((time.time() - build_started) * 1000),
    }


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    component TEXT NOT NULL,
    lines INTEGER NOT NULL,
    sha TEXT,
    mtime REAL,
    size INTEGER,
    language TEXT NOT NULL DEFAULT 'c'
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
    body_start_line INTEGER NOT NULL DEFAULT 1,
    qualname TEXT,
    is_template INTEGER NOT NULL DEFAULT 0,
    language TEXT NOT NULL DEFAULT 'c'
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
        self._migrate()
        self.conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after the initial schema on existing DBs."""
        migrations = {
            "files": {
                "mtime": "REAL",
                "size": "INTEGER",
                "language": "TEXT NOT NULL DEFAULT 'c'",
            },
            "functions": {
                "qualname": "TEXT",
                "is_template": "INTEGER NOT NULL DEFAULT 0",
                "language": "TEXT NOT NULL DEFAULT 'c'",
            },
        }
        for table, cols in migrations.items():
            existing = {
                row["name"]
                for row in self.conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for col, decl in cols.items():
                if col not in existing:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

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
            for key in ("lexical_functions_merged", "lexical_types_merged", "cache_hits", "cache_misses", "build_ms"):
                if indexed.get(key):
                    db.conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        (key, str(int(indexed[key]))),
                    )
            if indexed.get("languages"):
                db.conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('languages', ?)",
                    (json.dumps(indexed["languages"]),),
                )
            for f in indexed["files"]:
                db.conn.execute(
                    "INSERT INTO files (path, component, lines, sha, mtime, size, language) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        f["path"],
                        component_for_file(f["path"]),
                        f["lines"],
                        f.get("sha") or f.get("error"),
                        f.get("mtime"),
                        f.get("size"),
                        f.get("language") or language_for_path(f["path"]),
                    ),
                )
            for fn in indexed["functions"]:
                db.conn.execute(
                    "INSERT INTO functions (id, name, file, component, start_line, end_line, header, signature, is_static, params_json, body, body_start_line, qualname, is_template, language)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                        fn.get("qualname") or fn["name"],
                        1 if fn.get("is_template") else 0,
                        fn.get("language") or language_for_path(fn["file"]),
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
        for key in ("lexical_functions_merged", "lexical_types_merged", "cache_hits", "cache_misses", "build_ms"):
            row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            if row:
                try:
                    stats[key] = int(row["value"])
                except Exception:
                    pass
        row = self.conn.execute("SELECT value FROM meta WHERE key='languages'").fetchone()
        if row:
            try:
                stats["languages"] = json.loads(row["value"])
            except Exception:
                pass
        return stats

    def _func_row(self, row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        return {
            "id": row["id"],
            "name": row["name"],
            "qualname": (row["qualname"] if "qualname" in keys else None) or row["name"],
            "file": row["file"],
            "component": row["component"],
            "start_line": row["start_line"],
            "end_line": row["end_line"],
            "header": row["header"],
            "signature": row["signature"],
            "is_static": bool(row["is_static"]),
            "is_template": bool(row["is_template"]) if "is_template" in keys else False,
            "language": (row["language"] if "language" in keys else None) or language_for_path(row["file"]),
            "params": json.loads(row["params_json"]),
            "body": row["body"],
            "body_start_line": row["body_start_line"],
        }

    def functions(self, name: str | None = None, file: str | None = None) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if name is not None:
            clauses.append("(name = ? OR qualname = ?)")
            params.extend([name, name])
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
            "SELECT id, name, file, component, start_line, end_line, header, signature, is_static,"
            " qualname, is_template, language"
            " FROM functions ORDER BY file, start_line, name"
        ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "qualname": row["qualname"] or row["name"],
                "file": row["file"],
                "component": row["component"],
                "start_line": row["start_line"],
                "end_line": row["end_line"],
                "header": row["header"],
                "signature": row["signature"],
                "is_static": bool(row["is_static"]),
                "is_template": bool(row["is_template"]),
                "language": row["language"] or language_for_path(row["file"]),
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
            "SELECT * FROM functions WHERE name = ? OR qualname = ? OR qualname LIKE ? OR signature LIKE ?"
            " ORDER BY file, start_line LIMIT 50",
            (q, q, f"%{q}%", f"%{q}%"),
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
