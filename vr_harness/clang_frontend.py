"""Optional Clang AST frontend for the C code graph.

Uses `clang -Xclang -ast-dump=json -fsyntax-only` (or libclang when the
`clang.cindex` Python bindings are available) with flags extracted from
compile_commands.json, and falls back to the lexical parser in graph.py when
clang fails or is unavailable.

For bare source trees without a compile_commands.json, heuristic compile
commands are synthesized automatically from discovered include directories
(`include`, `inc`, ...), configured `graph.include_dirs` / `graph.defines`,
and lightweight stubs rendered from CMake `*.h.in` templates.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from .graph import find_matching, strip_c

SKIP_DIRS = {".git", "build", "CMakeFiles", "node_modules", "__pycache__", ".venv"}
INCLUDE_DIR_NAMES = {"include", "includes", "inc"}
_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|@([A-Za-z_][A-Za-z0-9_]*)@")
_INCLUDE_RE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE)
_MISSING_INCLUDE_RE = re.compile(r"['\"]([^'\"]+)['\"] file not found")


def clang_available() -> bool:
    return shutil.which("clang") is not None


def _graph_cfg(config: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(config, dict):
        return {}
    value = config.get("graph")
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if str(v)]
    if isinstance(value, str):
        return [value] if value else []
    return [str(value)]


def _resolve_under(root: Path, value: str | Path) -> Path:
    p = Path(str(value)).expanduser()
    if not p.is_absolute():
        p = root / p
    try:
        return p.resolve()
    except OSError:
        return p


# ---------------------------------------------------------------------------
# compile_commands.json discovery + heuristic generation
# ---------------------------------------------------------------------------


def _compile_command_search_paths(root: Path, config: dict[str, Any] | None) -> tuple[list[Path], bool]:
    graph_cfg = _graph_cfg(config)
    configured = _as_list(graph_cfg.get("compile_commands"))
    if configured:
        return [_resolve_under(root, item) for item in configured], True

    paths: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            return
        if resolved in seen or not resolved.is_file():
            return
        seen.add(resolved)
        paths.append(resolved)

    add(root / "compile_commands.json")
    add(root / "build" / "compile_commands.json")
    add(root / "out" / "compile_commands.json")
    add(root / ".build" / "compile_commands.json")
    for pattern in (
        "cmake-build-*/compile_commands.json",
        "build-*/compile_commands.json",
        "out-*/compile_commands.json",
    ):
        for candidate in sorted(root.glob(pattern)):
            add(candidate)
    return paths, False


def load_compile_commands_detailed(
    root: Path, config: dict[str, Any] | None = None
) -> tuple[dict[str, dict[str, Any]], list[Path]]:
    """Load and merge compile_commands.json entries from configured/default paths."""
    root = Path(root).expanduser().resolve()
    paths, _ = _compile_command_search_paths(root, config)
    mapping: dict[str, dict[str, Any]] = {}
    loaded: list[Path] = []
    for path in paths:
        try:
            entries = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(entries, list):
            continue
        before = len(mapping)
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            file_val = entry.get("file")
            if not file_val:
                continue
            base = Path(entry.get("directory") or root)
            p = Path(str(file_val))
            if not p.is_absolute():
                p = base / p
            try:
                mapping[str(p.resolve())] = entry
            except OSError:
                continue
        if len(mapping) > before or entries:
            loaded.append(path)
    return mapping, loaded


def load_compile_commands(root: Path, config: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    mapping, _ = load_compile_commands_detailed(Path(root), config)
    return mapping


def discover_include_dirs(root: Path, config: dict[str, Any] | None = None) -> list[Path]:
    """Heuristic include search roots for bare source trees."""
    graph_cfg = _graph_cfg(config)
    dirs: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path, must_exist: bool = True) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved in seen:
            return
        if must_exist and not resolved.is_dir():
            return
        seen.add(resolved)
        dirs.append(resolved)

    for item in _as_list(graph_cfg.get("include_dirs")):
        add(_resolve_under(root, item))

    discovered: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_dir() or path.name not in INCLUDE_DIR_NAMES:
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        discovered.append(path)
    discovered.sort(key=lambda p: (len(p.relative_to(root).parts), str(p)))
    for path in discovered:
        add(path)
    add(root)
    return dirs


def discover_defines(config: dict[str, Any] | None = None) -> list[str]:
    graph_cfg = _graph_cfg(config)
    defines: list[str] = []
    for item in _as_list(graph_cfg.get("defines")):
        if item.startswith(("-D", "-U")):
            defines.append(item)
        else:
            defines.append("-D" + item)
    return defines


def _find_header_templates(root: Path) -> list[tuple[Path, str]]:
    templates: list[tuple[Path, str]] = []
    for path in sorted(root.rglob("*.h.in")):
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "#cmakedefine" in text or _PLACEHOLDER_RE.search(text):
            templates.append((path, text))
    return templates


_version_macro_re = re.compile(r"(MAJOR|MINOR|REVISION|PATCH|BUILD)$")


def _render_stub_template(text: str) -> str | None:
    """Turn a CMake header template into a syntactically valid stub header."""
    out: list[str] = []
    counter = 0
    for raw_line in text.splitlines():
        line = raw_line
        m = re.match(r"\s*#\s*cmakedefine01\s+([A-Za-z_]\w*)", line)
        if m:
            out.append(f"#define {m.group(1)} 0")
            continue
        m = re.match(r"\s*#\s*cmakedefine\s+([A-Za-z_]\w*)", line)
        if m:
            out.append(f"/* #undef {m.group(1)} */")
            continue
        if re.match(r"^\s*#\s*include\b", line) and _PLACEHOLDER_RE.search(line):
            # Template includes an unknown generated/system header: skip it,
            # clang will simply fail for the source and lexical fallback runs.
            return None
        if re.fullmatch(r"\s*(?:\$\{[A-Za-z_]\w*\}|@[A-Za-z_]\w*@)\s*", line):
            counter += 1
            out.append(f"    VR_AUTO_PLACEHOLDER_{counter} = 0")
            continue

        def repl(match: re.Match[str]) -> str:
            name = match.group(1) or match.group(2)
            if _version_macro_re.search(name):
                return "0"
            if "VERSION" in name.upper():
                return "0.0.0"
            return "0"

        line = _PLACEHOLDER_RE.sub(repl, line)
        out.append(line)
    return "\n".join(out) + "\n"


def _choose_template(
    include_name: str,
    templates: list[tuple[Path, str]],
    root: Path,
) -> tuple[Path, str] | None:
    base = Path(include_name).name + ".in"
    candidates = [(p, t) for p, t in templates if p.name == base]
    if not candidates:
        return None
    parts = Path(include_name).parts
    parent_parts = set(parts[:-1])

    def score(item: tuple[Path, str]) -> int:
        path = item[0]
        rel_parts = path.relative_to(root).parts
        s = sum(1 for part in rel_parts[:-1] if part in parent_parts)
        if len(parts) > 1:
            head = parts[0]
            for ancestor in path.parents:
                if ancestor == root.parent:
                    break
                try:
                    if (ancestor / head).exists():
                        s += 3
                except OSError:
                    pass
                if ancestor == root:
                    break
        return s

    candidates.sort(key=score, reverse=True)
    return candidates[0]


def _stub_dir_for(root: Path, config: dict[str, Any] | None) -> Path:
    graph_cfg = _graph_cfg(config)
    explicit = graph_cfg.get("compile_stub_dir")
    if explicit:
        return _resolve_under(root, str(explicit))
    try:
        from .config import resolve_data_dir

        data_dir = resolve_data_dir(config or {})
    except Exception:
        data_dir = Path(os.environ.get("VR_HARNESS_DATA_DIR") or (Path.home() / ".local/share/vr-harness"))
    digest = hashlib.sha1(str(root).encode("utf-8")).hexdigest()[:12]
    return data_dir.expanduser() / "compile_stubs" / f"{root.name}-{digest}"


def _generate_stub_headers(
    root: Path,
    include_dirs: list[Path],
    source_paths: list[Path],
    config: dict[str, Any] | None,
) -> tuple[Path | None, int]:
    templates = _find_header_templates(root)
    if not templates:
        return None, 0
    header_index = _header_index(root)
    wanted: set[str] = set()
    for path in source_paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in _INCLUDE_RE.finditer(text):
            wanted.add(match.group(1))
    wrote = 0
    stub_dir: Path | None = None
    rendered_cache: dict[Path, str | None] = {}
    for include_name in sorted(wanted):
        inc_path = Path(include_name)
        if inc_path.is_absolute() or ".." in inc_path.parts or not include_name:
            continue
        if any((d / inc_path).is_file() for d in include_dirs):
            continue
        if _find_header_include_dir(include_name, root, header_index) is not None:
            continue
        template = _choose_template(include_name, templates, root)
        if template is None:
            continue
        tpath, ttext = template
        if tpath not in rendered_cache:
            rendered_cache[tpath] = _render_stub_template(ttext)
        rendered = rendered_cache[tpath]
        if rendered is None:
            continue
        if stub_dir is None:
            stub_dir = _stub_dir_for(root, config)
            stub_dir.mkdir(parents=True, exist_ok=True)
        dest = stub_dir / inc_path
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.is_file() or dest.read_text(encoding="utf-8", errors="replace") != rendered:
                dest.write_text(rendered, encoding="utf-8")
        except OSError:
            continue
        wrote += 1
    return stub_dir, wrote


def _synthetic_entry(
    root: Path,
    source: Path,
    include_dirs: list[Path],
    defines: list[str],
    stub_dir: Path | None,
) -> dict[str, Any]:
    args = ["clang"]
    for include_dir in include_dirs:
        args.extend(["-I", str(include_dir)])
    if stub_dir is not None:
        args.extend(["-I", str(stub_dir)])
    args.extend(defines)
    args.extend(["-c", str(source)])
    return {"directory": str(root), "file": str(source), "arguments": args}


def prepare_compile_commands(
    root: str | Path,
    source_paths: list[Path] | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Load explicit compile commands and synthesize coverage for remaining files."""
    root = Path(root).expanduser().resolve()
    graph_cfg = _graph_cfg(config)
    mapping, loaded_files = load_compile_commands_detailed(root, config)
    explicit_count = len(mapping)
    if source_paths is None:
        source_paths = [
            path
            for path in sorted(root.rglob("*"))
            if path.is_file()
            and path.suffix in (".c", ".h")
            and not any(part in SKIP_DIRS for part in path.relative_to(root).parts)
        ]
    include_dirs: list[Path] = []
    stub_dir: Path | None = None
    stub_headers = 0
    generated_count = 0
    auto = graph_cfg.get("auto_compile_commands", True)
    if auto and source_paths:
        include_dirs = discover_include_dirs(root, config)
        defines = discover_defines(config)
        stub_dir, stub_headers = _generate_stub_headers(root, include_dirs, source_paths, config)
        if stub_dir is not None:
            include_dirs = [*include_dirs, stub_dir]
        for source in source_paths:
            key = str(source.resolve())
            if key in mapping:
                continue
            mapping[key] = _synthetic_entry(root, source, include_dirs, defines, None)
            generated_count += 1
    if explicit_count and generated_count:
        origin = "hybrid"
    elif explicit_count:
        origin = "explicit"
    elif generated_count:
        origin = "generated"
    else:
        origin = "none"
    entries = [mapping[key] for key in sorted(mapping)]
    meta: dict[str, Any] = {
        "origin": origin,
        "loaded_files": [str(path) for path in loaded_files],
        "explicit_entries": explicit_count,
        "generated_entries": generated_count,
        "auto_compile_commands": bool(auto),
        "include_dirs": [str(path) for path in include_dirs if stub_dir is None or path != stub_dir],
        "stub_headers": stub_headers,
        "stub_dir": str(stub_dir) if stub_dir is not None else None,
        "backend": _backend_name(config),
    }
    return {"mapping": mapping, "entries": entries, "meta": meta}


# ---------------------------------------------------------------------------
# Missing include resolution (unique header suffix -> include root)
# ---------------------------------------------------------------------------

_HEADER_INDEX_LOCK = threading.Lock()
_HEADER_INDEX_CACHE: dict[str, dict[str, list[Path]]] = {}


def _header_index(root: Path) -> dict[str, list[Path]]:
    key = str(root)
    cached = _HEADER_INDEX_CACHE.get(key)
    if cached is not None:
        return cached
    index: dict[str, list[Path]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if not filename.endswith((".h", ".hpp", ".hh")):
                continue
            path = Path(dirpath) / filename
            index.setdefault(filename, []).append(path)
    with _HEADER_INDEX_LOCK:
        _HEADER_INDEX_CACHE.setdefault(key, index)
        return _HEADER_INDEX_CACHE[key]


def _find_header_include_dir(
    include_name: str, root: Path, header_index: dict[str, list[Path]] | None = None
) -> Path | None:
    index = header_index if header_index is not None else _header_index(root)
    parts = Path(include_name).parts
    if not parts or ".." in parts:
        return None
    matches = index.get(parts[-1], [])
    dirs: set[Path] = set()
    for path in matches:
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if tuple(rel_parts[-len(parts):]) != tuple(parts):
            continue
        include_dir = path.parents[len(parts) - 1]
        if (include_dir / Path(*parts)).is_file():
            dirs.add(include_dir)
    if len(dirs) == 1:
        return next(iter(dirs))
    return None


def _missing_includes_from_text(text: str) -> list[str]:
    found: list[str] = []
    for match in _MISSING_INCLUDE_RE.finditer(text):
        name = match.group(1)
        if name not in found:
            found.append(name)
    return found


# ---------------------------------------------------------------------------
# Clang frontend backends
# ---------------------------------------------------------------------------

_LIBCLANG_LOCK = threading.Lock()
_LIBCLANG_STATE: dict[str, Any] = {"checked": False, "module": None}
_LIBCLANG_TLS = threading.local()
_RESOURCE_DIR_CACHE: dict[str, str | None] = {}


def _clang_resource_dir(clang_bin: str | None = None) -> str | None:
    binary = clang_bin or shutil.which("clang") or "clang"
    if binary in _RESOURCE_DIR_CACHE:
        return _RESOURCE_DIR_CACHE[binary]
    result: str | None = None
    try:
        proc = subprocess.run(
            [binary, "-print-resource-dir"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            result = proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        result = None
    _RESOURCE_DIR_CACHE[binary] = result
    return result


def _libclang_module() -> Any | None:
    with _LIBCLANG_LOCK:
        if _LIBCLANG_STATE["checked"]:
            return _LIBCLANG_STATE["module"]
        module = None
        try:
            import clang.cindex as ci  # type: ignore

            ci.Index.create()
            module = ci
        except Exception:
            module = None
        _LIBCLANG_STATE["checked"] = True
        _LIBCLANG_STATE["module"] = module
        return module


def libclang_available() -> bool:
    return _libclang_module() is not None


def _libclang_index(ci: Any) -> Any:
    index = getattr(_LIBCLANG_TLS, "index", None)
    if index is None:
        index = ci.Index.create()
        _LIBCLANG_TLS.index = index
    return index


def _backend_name(config: dict[str, Any] | None) -> str:
    backend = str(_graph_cfg(config).get("clang_backend") or "auto").lower()
    if backend not in ("auto", "libclang", "cli"):
        backend = "auto"
    if backend == "cli":
        return "cli"
    if _libclang_module() is not None:
        return "libclang"
    return "cli"


def _compile_flags(entry: dict[str, Any], source: Path) -> tuple[list[str], Path]:
    directory = Path(entry.get("directory") or source.parent)
    if "arguments" in entry and isinstance(entry["arguments"], list):
        args = [str(a) for a in entry["arguments"]]
    else:
        args = shlex.split(str(entry.get("command") or ""))
    flags: list[str] = []
    i = 0
    with_value = {
        "-I",
        "-D",
        "-U",
        "-include",
        "-isystem",
        "-iquote",
        "-idirafter",
        "-imacros",
        "--sysroot",
        "-target",
        "-isysroot",
    }
    while i < len(args):
        a = args[i]
        if a in with_value and i + 1 < len(args):
            val = args[i + 1]
            if a in ("-I", "-isystem", "-iquote", "-idirafter", "-include", "--sysroot", "-isysroot"):
                p = Path(val)
                if not p.is_absolute():
                    val = str((directory / p).resolve())
            flags.extend([a, val])
            i += 2
            continue
        if a.startswith(("-I", "-D", "-U", "-std=", "-isystem", "-iquote", "-f", "-m")):
            flags.append(a)
        i += 1
    return flags, directory


def _line_index(raw: bytes) -> list[int]:
    return [i for i, b in enumerate(raw) if b == 10]


def _line_at(newlines: list[int], offset: int | None, fallback: int = 1) -> int:
    if offset is None:
        return fallback
    return bisect.bisect_left(newlines, offset) + 1


def _loc_file_and_offset(loc: Any, current_file: str | None) -> tuple[str | None, int | None, int | None]:
    if not isinstance(loc, dict):
        return current_file, None, None
    file_val = loc.get("file")
    offset = loc.get("offset")
    line = loc.get("line")
    if "expansionLoc" in loc and isinstance(loc["expansionLoc"], dict):
        exp = loc["expansionLoc"]
        file_val = exp.get("file") or file_val
        offset = exp.get("offset", offset)
        line = exp.get("line", line)
    elif "spellingLoc" in loc and isinstance(loc["spellingLoc"], dict):
        sp = loc["spellingLoc"]
        file_val = file_val or sp.get("file")
        offset = offset if offset is not None else sp.get("offset")
        line = line if line is not None else sp.get("line")
    if file_val:
        current_file = str(file_val)
    return current_file, offset, line


def _same_file(path_a: str | None, target: Path, cwd: Path) -> bool:
    if not path_a:
        return False
    p = Path(path_a)
    if not p.is_absolute():
        p = cwd / p
    try:
        return p.resolve() == target.resolve()
    except OSError:
        return False


def _unwrap(node: dict[str, Any]) -> dict[str, Any]:
    current = node
    wrappers = {
        "ImplicitCastExpr",
        "CStyleCastExpr",
        "ParenExpr",
        "ExprWithCleanups",
        "ConstantExpr",
        "MaterializeTemporaryExpr",
        "CXXBindTemporaryExpr",
        "DeclStmt",
    }
    seen = 0
    while isinstance(current, dict) and current.get("kind") in wrappers and seen < 20:
        inner = current.get("inner") or []
        if not inner:
            break
        current = inner[0]
        seen += 1
    return current


def _callee_of(call: dict[str, Any]) -> tuple[str, str] | None:
    inner = call.get("inner") or []
    if not inner:
        return None
    node = _unwrap(inner[0])
    seen = 0
    while isinstance(node, dict) and seen < 10:
        seen += 1
        kind = node.get("kind")
        if kind == "MemberExpr":
            name = node.get("name")
            return ("field", str(name)) if name else None
        if kind == "DeclRefExpr":
            ref = node.get("referencedDecl") or {}
            if not isinstance(ref, dict):
                return None
            rkind = ref.get("kind")
            name = ref.get("name")
            if not name:
                return None
            if rkind == "FunctionDecl":
                return ("direct", str(name))
            if rkind in ("VarDecl", "ParmVarDecl"):
                return ("var", str(name))
            return None
        if kind == "UnaryOperator":
            inner2 = node.get("inner") or []
            if inner2:
                node = _unwrap(inner2[0])
                continue
        if kind == "BinaryOperator":
            break
        return None
    return None


def _function_target_of(node: dict[str, Any]) -> str | None:
    node = _unwrap(node)
    if not isinstance(node, dict):
        return None
    if node.get("kind") == "UnaryOperator" and node.get("opcode") == "&":
        inner = node.get("inner") or []
        if inner:
            return _function_target_of(inner[0])
    if node.get("kind") == "DeclRefExpr":
        ref = node.get("referencedDecl") or {}
        if isinstance(ref, dict) and ref.get("kind") == "FunctionDecl" and ref.get("name"):
            return str(ref["name"])
    return None


def _assignment_of(node: dict[str, Any]) -> dict[str, Any] | None:
    if node.get("opcode") != "=":
        return None
    inner = node.get("inner") or []
    if len(inner) < 2:
        return None
    target = _function_target_of(inner[1])
    if not target:
        return None
    lhs = _unwrap(inner[0])
    if not isinstance(lhs, dict):
        return None
    if lhs.get("kind") == "MemberExpr" and lhs.get("name"):
        return {"is_field": True, "name": str(lhs["name"]), "target": target}
    if lhs.get("kind") == "DeclRefExpr":
        ref = lhs.get("referencedDecl") or {}
        if isinstance(ref, dict) and ref.get("kind") in ("VarDecl", "ParmVarDecl") and ref.get("name"):
            return {"is_field": False, "name": str(ref["name"]), "target": target}
    return None


def _extract_params(decl: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for child in decl.get("inner") or []:
        if not isinstance(child, dict):
            continue
        if child.get("kind") == "ParmVarDecl" and child.get("name"):
            names.append(str(child["name"]))
    return names


def _signature_from(decl: dict[str, Any], name: str) -> tuple[str, str]:
    qual = str((decl.get("type") or {}).get("qualType") or "")
    return _signature_from_qual(qual, name)


def _signature_from_qual(qual: str, name: str) -> tuple[str, str]:
    m = re.match(r"^(.*?)\s*\((.*)\)\s*$", qual)
    if m:
        ret = re.sub(r"\s+", " ", m.group(1)).strip() or "int"
        params = m.group(2).strip()
        return ret, f"{ret} {name}({params})"
    return qual or "int", f"{qual or 'int'} {name}()"


# --- libclang backend (fast, optional) -------------------------------------


def _libclang_is_target(
    ci: Any, cursor: Any, source_str: str, file_cache: dict[str, bool] | None = None
) -> bool:
    try:
        loc = cursor.location
        if not loc.file:
            return False
        file_str = str(loc.file)
    except Exception:
        return False
    if file_str == source_str:
        return True
    if file_cache is not None:
        cached = file_cache.get(file_str)
        if cached is not None:
            return cached
    try:
        result = os.path.realpath(file_str) == source_str
    except OSError:
        result = False
    if file_cache is not None:
        file_cache[file_str] = result
    return result


def _libclang_function_target(node: Any, ci: Any) -> str | None:
    try:
        ref = node.referenced
        if ref is not None and ref.kind == ci.CursorKind.FUNCTION_DECL and ref.spelling:
            return str(ref.spelling)
    except Exception:
        pass
    try:
        children = node.get_children()
    except Exception:
        return None
    for child in children:
        if child.kind == ci.CursorKind.TYPE_REF:
            continue
        target = _libclang_function_target(child, ci)
        if target:
            return target
    return None


def _libclang_parse(
    ci: Any,
    path: Path,
    root: Path,
    flags: list[str],
    extra_args: list[str],
    clang_bin: str | None = None,
) -> dict[str, Any] | None:
    source = path.resolve()
    source_str = str(source)
    args = [*flags, *extra_args, "-Wno-everything", "-fno-color-diagnostics"]
    if not any(str(a).startswith("-resource-dir") for a in args):
        resource_dir = _clang_resource_dir(clang_bin)
        if resource_dir:
            args.append(f"-resource-dir={resource_dir}")
    if path.suffix == ".h":
        args.extend(["-x", "c-header"])
    index = _libclang_index(ci)
    tu = None
    extra_includes: list[str] = []
    seen_includes: set[str] = set()
    for _ in range(4):
        try:
            tu = index.parse(source_str, args=list(args), options=0)
        except Exception:
            return None
        errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
        if not errors:
            break
        missing: list[str] = []
        stderr_like = "\n".join(str(d.spelling or "") for d in errors)
        for name in _missing_includes_from_text(stderr_like):
            if name not in seen_includes:
                missing.append(name)
        added = False
        for name in missing:
            seen_includes.add(name)
            include_dir = _find_header_include_dir(name, root)
            if include_dir is not None and str(include_dir) not in extra_includes:
                extra_includes.append(str(include_dir))
                args.extend(["-I", str(include_dir)])
                added = True
        if not added:
            return None
    if tu is None:
        return None
    if any(d.severity >= ci.Diagnostic.Error for d in tu.diagnostics):
        return None

    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines = raw_text.splitlines()
    if not lines and not raw_text:
        lines = []
    rel = str(path.relative_to(root)).replace("\\", "/")
    stripped = strip_c(raw_text)

    functions: list[dict[str, Any]] = []
    records: dict[str, dict[str, Any]] = {}
    aliases: dict[str, str] = {}
    kind_names = {
        ci.CursorKind.STRUCT_DECL: "struct",
        ci.CursorKind.UNION_DECL: "union",
        ci.CursorKind.ENUM_DECL: "enum",
    }

    def record_from_cursor(node: Any, tag: str, alias: str | None = None) -> dict[str, Any]:
        line_no = int(node.location.line or 1)
        fields: list[dict[str, Any]] = []
        if node.kind != ci.CursorKind.ENUM_DECL:
            for child in node.get_children():
                if child.kind != ci.CursorKind.FIELD_DECL or not child.spelling:
                    continue
                fqual = child.type.spelling or ""
                fields.append(
                    {
                        "name": str(child.spelling),
                        "type": fqual,
                        "array": "[" in fqual or None,
                        "is_function_pointer": bool(re.search(r"\(\s*\*", fqual)),
                        "line": int(child.location.line or line_no),
                    }
                )
        rec = {
            "name": alias or tag,
            "tag": tag,
            "kind": kind_names.get(node.kind, "struct"),
            "file": rel,
            "line": line_no,
            "fields": fields,
        }
        return rec

    try:
        top_children = list(tu.cursor.get_children())
    except Exception:
        return None
    target_file_cache: dict[str, bool] = {}

    for node in top_children:
        if not _libclang_is_target(ci, node, source_str, target_file_cache):
            continue
        kind = node.kind
        if kind == ci.CursorKind.FUNCTION_DECL:
            if not node.is_definition():
                continue
            name = node.spelling
            if not name:
                continue
            try:
                extent = node.extent
                start_line = int(extent.start.line or node.location.line or 1)
                end_line = int(extent.end.line or start_line)
            except Exception:
                continue
            if not lines:
                continue
            start_line = max(1, min(start_line, len(lines)))
            end_line = max(start_line, min(end_line, len(lines)))
            snippet_raw = "\n".join(lines[start_line - 1 : end_line])
            snippet_stripped = strip_c(snippet_raw)
            open_brace = snippet_stripped.find("{")
            if open_brace < 0:
                continue
            close_brace = find_matching(snippet_stripped, open_brace)
            if close_brace < 0:
                continue
            body = snippet_raw[open_brace + 1 : close_brace]
            body_stripped = snippet_stripped[open_brace + 1 : close_brace]
            body_start_line = start_line + snippet_raw[: open_brace + 1].count("\n")
            qual = node.type.spelling or ""
            ret_type, signature = _signature_from_qual(qual, str(name))
            params: list[str] = []
            for child in node.get_children():
                if child.kind == ci.CursorKind.PARM_DECL and child.spelling:
                    params.append(str(child.spelling))
            is_static = bool(
                re.search(r"\bstatic\b", snippet_raw[: max(1, snippet_raw.find(str(name)))] or "")
            )

            calls: list[dict[str, Any]] = []
            field_calls: list[dict[str, Any]] = []
            fp_assignments: list[dict[str, Any]] = []

            def add_assignment(lhs: Any, rhs: Any, line_no: int) -> None:
                target = _libclang_function_target(rhs, ci)
                if not target:
                    return
                try:
                    if lhs.kind == ci.CursorKind.MEMBER_REF_EXPR and lhs.spelling:
                        fp_assignments.append(
                            {
                                "is_field": True,
                                "name": str(lhs.spelling),
                                "target": target,
                                "line": line_no,
                            }
                        )
                    elif lhs.kind == ci.CursorKind.DECL_REF_EXPR and lhs.spelling:
                        fp_assignments.append(
                            {
                                "is_field": False,
                                "name": str(lhs.spelling),
                                "target": target,
                                "line": line_no,
                            }
                        )
                except Exception:
                    return

            def visit(node_: Any) -> None:
                try:
                    children = list(node_.get_children())
                except Exception:
                    return
                for child in children:
                    try:
                        ckind = child.kind
                        line_no = int(child.location.line or start_line)
                    except Exception:
                        continue
                    if ckind == ci.CursorKind.FUNCTION_DECL:
                        continue
                    if ckind == ci.CursorKind.CALL_EXPR:
                        ref = None
                        try:
                            ref = child.referenced
                        except Exception:
                            ref = None
                        if ref is not None and ref.kind == ci.CursorKind.FIELD_DECL:
                            fname = ref.spelling or child.spelling
                            if fname:
                                field_calls.append({"field": str(fname), "line": line_no})
                        elif ref is not None and ref.kind in (
                            ci.CursorKind.FUNCTION_DECL,
                            ci.CursorKind.VAR_DECL,
                            ci.CursorKind.PARM_DECL,
                        ):
                            cname = ref.spelling or child.spelling
                            if cname:
                                calls.append({"callee": str(cname), "line": line_no})
                        elif child.spelling:
                            calls.append({"callee": str(child.spelling), "line": line_no})
                    elif ckind == ci.CursorKind.BINARY_OPERATOR and child.spelling == "=":
                        try:
                            kids = list(child.get_children())
                        except Exception:
                            kids = []
                        if len(kids) >= 2:
                            add_assignment(kids[0], kids[1], line_no)
                    elif ckind == ci.CursorKind.VAR_DECL and child.spelling:
                        # `cb_t local = foo;` initializer assignment.
                        try:
                            expr_children = [
                                ch for ch in child.get_children() if ch.kind != ci.CursorKind.TYPE_REF
                            ]
                            if expr_children:
                                init = expr_children[0]
                                itype = init.type.spelling or ""
                                vtype = child.type.spelling or ""
                                if re.search(r"\(\s*\*", itype) or re.search(r"\(\s*\*", vtype):
                                    target = _libclang_function_target(init, ci)
                                    if target:
                                        fp_assignments.append(
                                            {
                                                "is_field": False,
                                                "name": str(child.spelling),
                                                "target": target,
                                                "line": line_no,
                                            }
                                        )
                        except Exception:
                            pass
                    visit(child)

            visit(node)
            functions.append(
                {
                    "name": str(name),
                    "file": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "header": ret_type,
                    "signature": signature,
                    "is_static": is_static,
                    "params": params,
                    "body": body,
                    "body_stripped": body_stripped,
                    "body_start_line": body_start_line,
                    "body_offset": 0,
                    "parser": "clang",
                    "calls": calls,
                    "field_calls": field_calls,
                    "fp_assignments": fp_assignments,
                }
            )
        elif kind in kind_names:
            try:
                is_def = node.is_definition()
            except Exception:
                is_def = False
            if not is_def:
                continue
            tag = node.spelling
            if not tag:
                continue
            records[str(tag)] = record_from_cursor(node, str(tag))
        elif kind == ci.CursorKind.TYPEDEF_DECL:
            alias_name = node.spelling
            if not alias_name:
                continue
            for child in node.get_children():
                if child.kind in kind_names:
                    tag = child.spelling
                    if tag:
                        aliases[str(tag)] = str(alias_name)
                    else:
                        try:
                            is_def = child.is_definition()
                        except Exception:
                            is_def = False
                        if is_def:
                            records[str(alias_name)] = record_from_cursor(child, "", str(alias_name))
                    break

    types: list[dict[str, Any]] = []
    for tag, rec in records.items():
        alias = aliases.get(tag)
        item = dict(rec)
        if alias:
            item["name"] = alias
        types.append(item)

    return {
        "path": rel,
        "raw": raw_text,
        "stripped": stripped,
        "newlines": [i for i, ch in enumerate(raw_text) if ch == "\n"],
        "functions": functions,
        "types": types,
        "lines": raw_text.count("\n") + (0 if raw_text.endswith("\n") else 1),
        "parser": "clang",
    }


# --- clang CLI backend -----------------------------------------------------


def _clang_cli_parse(
    path: Path,
    root: Path,
    config: dict[str, Any] | None,
    flags: list[str],
    cwd: Path,
) -> dict[str, Any] | None:
    graph_cfg = _graph_cfg(config)
    clang_bin = graph_cfg.get("clang_bin") or shutil.which("clang") or "clang"
    timeout = float(graph_cfg.get("clang_timeout", 60))
    extra_args = [str(a) for a in (graph_cfg.get("clang_args") or [])]
    source = path.resolve()

    extra_flags_extra: list[str] = []
    seen_includes: set[str] = set()
    proc = None
    for _ in range(4):
        cmd = [
            clang_bin,
            "-Xclang",
            "-ast-dump=json",
            "-fsyntax-only",
            "-fno-color-diagnostics",
            "-Wno-everything",
            *flags,
            *extra_args,
            *extra_flags_extra,
        ]
        if path.suffix == ".h":
            cmd.extend(["-x", "c-header"])
        cmd.append(str(source))
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                capture_output=True,
                timeout=timeout,
                text=True,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode == 0 and proc.stdout.strip():
            break
        missing = [name for name in _missing_includes_from_text(proc.stderr or "") if name not in seen_includes]
        added = False
        for name in missing:
            seen_includes.add(name)
            include_dir = _find_header_include_dir(name, root)
            if include_dir is not None and str(include_dir) not in extra_flags_extra:
                extra_flags_extra.extend(["-I", str(include_dir)])
                added = True
        if not added:
            return None
    if proc is None or proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        ast = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(ast, dict):
        return None

    raw_text = path.read_text(encoding="utf-8", errors="replace")
    raw_bytes = raw_text.encode("utf-8", errors="replace")
    newlines = _line_index(raw_bytes)
    lines = raw_text.splitlines()
    rel = str(path.relative_to(root)).replace("\\", "/")

    functions: list[dict[str, Any]] = []
    records: dict[str, dict[str, Any]] = {}
    aliases: dict[str, str] = {}
    current_file: str | None = None

    for node in ast.get("inner") or []:
        if not isinstance(node, dict):
            continue
        kind = node.get("kind")
        # Track the current source file across clang's omitted `file` fields.
        current_file, _, loc_line = _loc_file_and_offset(node.get("loc"), current_file)
        in_target = _same_file(current_file, source, cwd)

        if kind == "FunctionDecl" and in_target:
            compound = next(
                (c for c in (node.get("inner") or []) if isinstance(c, dict) and c.get("kind") == "CompoundStmt"),
                None,
            )
            name = node.get("name")
            if not compound or not name:
                continue
            rng = node.get("range") or {}
            begin = rng.get("begin") or {}
            end = rng.get("end") or {}
            start_line = _line_at(newlines, begin.get("offset"), loc_line or node.get("loc", {}).get("line") or 1)
            end_line = _line_at(newlines, end.get("offset"), start_line)
            if not lines:
                continue
            start_line = max(1, min(start_line, len(lines)))
            end_line = max(start_line, min(end_line, len(lines)))
            snippet_raw = "\n".join(lines[start_line - 1 : end_line])
            snippet_stripped = strip_c(snippet_raw)
            open_brace = snippet_stripped.find("{")
            if open_brace < 0:
                continue
            close_brace = find_matching(snippet_stripped, open_brace)
            if close_brace < 0:
                continue
            body = snippet_raw[open_brace + 1 : close_brace]
            body_stripped = snippet_stripped[open_brace + 1 : close_brace]
            body_start_line = start_line + snippet_raw[: open_brace + 1].count("\n")
            ret_type, signature = _signature_from(node, str(name))
            params = _extract_params(node)
            storage = str(node.get("storageClass") or "")
            is_static = storage == "static" or bool(
                re.search(r"\bstatic\b", snippet_raw[: max(1, snippet_raw.find(str(name)))] or "")
            )

            calls: list[dict[str, Any]] = []
            field_calls: list[dict[str, Any]] = []
            fp_assignments: list[dict[str, Any]] = []

            def visit(sub: Any) -> None:
                if not isinstance(sub, dict):
                    return
                skind = sub.get("kind")
                if skind == "FunctionDecl":
                    return
                line_no = start_line
                sub_rng = sub.get("range")
                if isinstance(sub_rng, dict) and isinstance(sub_rng.get("begin"), dict):
                    line_no = _line_at(newlines, sub_rng["begin"].get("offset"), start_line)
                elif isinstance(sub.get("loc"), dict):
                    line_no = int(sub["loc"].get("line") or start_line)
                if skind == "CallExpr":
                    callee = _callee_of(sub)
                    if callee:
                        ckind, cname = callee
                        if ckind == "direct":
                            calls.append({"callee": cname, "line": line_no})
                        elif ckind == "field":
                            field_calls.append({"field": cname, "line": line_no})
                        else:
                            calls.append({"callee": cname, "line": line_no})
                elif skind == "BinaryOperator" and sub.get("opcode") == "=":
                    assignment = _assignment_of(sub)
                    if assignment:
                        assignment["line"] = line_no
                        fp_assignments.append(assignment)
                for child in sub.get("inner") or []:
                    visit(child)

            visit(compound)
            functions.append(
                {
                    "name": str(name),
                    "file": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "header": ret_type,
                    "signature": signature,
                    "is_static": is_static,
                    "params": params,
                    "body": body,
                    "body_stripped": body_stripped,
                    "body_start_line": body_start_line,
                    "body_offset": 0,
                    "parser": "clang",
                    "calls": calls,
                    "field_calls": field_calls,
                    "fp_assignments": fp_assignments,
                }
            )
        elif kind == "RecordDecl" and in_target:
            if not node.get("completeDefinition"):
                continue
            tag = node.get("name")
            if not tag:
                continue
            rng = node.get("range") or {}
            begin = rng.get("begin") or {}
            line_no = _line_at(newlines, begin.get("offset"), loc_line or 1)
            fields: list[dict[str, Any]] = []
            for child in node.get("inner") or []:
                if not isinstance(child, dict) or child.get("kind") != "FieldDecl":
                    continue
                fname = child.get("name")
                if not fname:
                    continue
                fqual = str((child.get("type") or {}).get("qualType") or "")
                floc = child.get("loc") or {}
                fline = int(floc.get("line") or line_no)
                is_fp = bool(re.search(r"\(\s*\*", fqual))
                fields.append(
                    {
                        "name": str(fname),
                        "type": fqual,
                        "array": "[" in fqual or None,
                        "is_function_pointer": is_fp,
                        "line": fline,
                    }
                )
            records[str(tag)] = {
                "name": str(tag),
                "tag": str(tag),
                "kind": str(node.get("tagUsed") or "struct"),
                "file": rel,
                "line": line_no,
                "fields": fields,
            }
        elif kind == "TypedefDecl" and in_target:
            alias_name = node.get("name")
            if not alias_name:
                continue
            for child in node.get("inner") or []:
                if not isinstance(child, dict):
                    continue
                qual = str((child.get("type") or {}).get("qualType") or "")
                m = re.search(r"\b(?:struct|union|enum)\s+([A-Za-z_]\w*)", qual)
                if m:
                    aliases[m.group(1)] = str(alias_name)
                    break

    types: list[dict[str, Any]] = []
    for tag, rec in records.items():
        alias = aliases.get(tag)
        item = dict(rec)
        if alias:
            item["name"] = alias
        types.append(item)

    return {
        "path": rel,
        "raw": raw_text,
        "stripped": strip_c(raw_text),
        "newlines": [i for i, ch in enumerate(raw_text) if ch == "\n"],
        "functions": functions,
        "types": types,
        "lines": raw_text.count("\n") + (0 if raw_text.endswith("\n") else 1),
        "parser": "clang",
    }


def parse_file_with_clang(
    path: Path,
    root: Path,
    config: dict[str, Any] | None = None,
    compile_commands: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    graph_cfg = _graph_cfg(config)
    extra_args = [str(a) for a in (graph_cfg.get("clang_args") or [])]
    if compile_commands is None:
        compile_commands = load_compile_commands(root, config)
    entry = compile_commands.get(str(path.resolve()))
    if entry:
        flags, cwd = _compile_flags(entry, path)
    else:
        flags, cwd = [], root

    backend = str(graph_cfg.get("clang_backend") or "auto").lower()
    if backend != "cli":
        ci = _libclang_module()
        if ci is not None:
            return _libclang_parse(
                ci,
                path,
                root,
                flags,
                extra_args,
                clang_bin=str(graph_cfg.get("clang_bin") or "") or None,
            )
        if backend == "libclang":
            return None
    return _clang_cli_parse(path, root, config, flags, cwd)
