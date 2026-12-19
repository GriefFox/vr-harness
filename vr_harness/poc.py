from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .graph import is_cpp_path
from .util import now_iso

SINK_KINDS = {
    "field_sink",
    "tainted_sink",
    "unsafe_sink",
    "fixed_buffer_copy",
    "format_string",
    "integer_overflow_alloc",
    "pattern",
}
SCALAR_BYTE_TYPES = {
    "char",
    "signed char",
    "unsigned char",
    "uint8_t",
    "int8_t",
    "void",
    "byte",
    "BYTE",
}
LENGTH_NAME_RE = re.compile(
    r"(^|_)(len|length|size|count|num|n|cap|capacity|offset|bytes|width|height|limit|max|total|buflen|bufsize)(_|$)",
    re.IGNORECASE,
)
MODE_NAME_RE = re.compile(
    r"(^|_)(which|mode|flags?|op|opcode|type|kind|action|choice|variant|state|case|index|idx|select|cmd)(_|$)",
    re.IGNORECASE,
)


def _substitute(command: str, values: dict[str, str]) -> str:
    out = command
    for key, value in values.items():
        out = out.replace("{" + key + "}", value or "")
    return out


def find_poc_command(cluster: dict[str, Any], config: dict[str, Any]) -> str | None:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    commands = poc_cfg.get("commands") or {}
    keys: list[str] = []
    keys.extend(cluster.get("functions") or [])
    keys.extend(cluster.get("fields") or [])
    keys.extend(cluster.get("entries") or [])
    keys.append(cluster.get("id") or "")
    for key in keys:
        if key and key in commands:
            return commands[key]
    return poc_cfg.get("default_command")


# ---------------------------------------------------------------------------
# Automatic harness synthesis
# ---------------------------------------------------------------------------


def _split_top_level(text: str, delimiter: str = ",") -> list[str]:
    chunks: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == delimiter and depth == 0:
            chunks.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        chunks.append("".join(cur).strip())
    return [c for c in chunks if c]


def _param_types_from_signature(signature: str) -> list[str]:
    if not signature:
        return []
    text = signature.strip()
    end = text.rfind(")")
    if end < 0:
        return []
    depth = 0
    start = None
    for i in range(end, -1, -1):
        ch = text[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                start = i
                break
    if start is None:
        return []
    inside = text[start + 1 : end].strip()
    if not inside or inside == "void":
        return []
    parts = _split_top_level(inside)
    # Function pointer parameters contain commas inside their own parentheses,
    # which _split_top_level already keeps together.
    return parts


def _clean_type(type_text: str) -> str:
    t = re.sub(r"\b(const|volatile|restrict|__restrict|__restrict__)\b", " ", type_text)
    t = re.sub(r"\s+", " ", t).strip()
    # Normalize spacing around '*'.
    t = re.sub(r"\s*\*\s*", " *", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t


def _base_and_stars(type_text: str) -> tuple[str, int]:
    cleaned = _clean_type(type_text)
    stars = cleaned.count("*")
    base = cleaned.replace("*", " ").strip()
    base = re.sub(r"\[\s*\d*\s*\]", "", base).strip()
    return base, stars


def _lookup_type(base_type: str, type_map: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if not type_map:
        return None
    key = re.sub(r"\b(const|volatile|restrict)\b", " ", base_type).strip()
    candidates = [key]
    m = re.match(r"^(?:struct|union|enum)\s+([A-Za-z_]\w*)$", key)
    if m:
        candidates.append(m.group(1))
    key_stripped = re.sub(r"^(struct|union|enum)\s+", "", key)
    candidates.append(key_stripped)
    for candidate in candidates:
        for t in type_map.values():
            if candidate and (t.get("name") == candidate or t.get("tag") == candidate):
                return t
    return None


def _scalar_expr(type_text: str, name: str, variant: int, length: int) -> str:
    lname = (name or "").lower()
    base, _ = _base_and_stars(type_text)
    base_l = base.lower()
    if "float" in base_l or "double" in base_l:
        if LENGTH_NAME_RE.search(lname):
            return f"{float(length):.1f}"
        return "0.0"
    if lname == "argc":
        return "1"
    if LENGTH_NAME_RE.search(lname) or lname in ("n", "len"):
        return f"(int)({length})"
    if MODE_NAME_RE.search(lname):
        return "(int)vr_variant"
    return "(int)vr_variant"


def _struct_setup_lines(
    type_name: str,
    var: str,
    cluster_fields: set[str],
    type_info: dict[str, Any] | None,
    length: int,
) -> list[str]:
    lines = [
        f"    {type_name} {var};",
        f"    memset(&{var}, 0, sizeof({var}));",
    ]
    if not type_info:
        return lines
    for field in type_info.get("fields") or []:
        fname = field.get("name")
        ftype = str(field.get("type") or "")
        if not fname or field.get("is_function_pointer") or "(*" in ftype:
            continue
        cleaned = _clean_type(ftype)
        base, stars = _base_and_stars(cleaned)
        if stars >= 1:
            lines.append(f"    {var}.{fname} = malloc({length});")
            lines.append(f"    if ({var}.{fname}) memset({var}.{fname}, 'A', {length});")
            continue
        if fname in cluster_fields:
            lname = fname.lower()
            if MODE_NAME_RE.search(lname):
                expr = "vr_variant"
            else:
                expr = str(length)
            lines.append(f"    {var}.{fname} = ({cleaned})({expr});")
    return lines


def _c_string_literal(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _candidate_functions(
    cluster: dict[str, Any],
    findings: list[dict[str, Any]],
    graph: Any,
) -> list[tuple[str, dict[str, Any]]]:
    if graph is None:
        return []
    cluster_findings = cluster.get("findings") or []
    by_id = {f.get("id"): f for f in findings}
    if not cluster_findings:
        cluster_findings = [by_id[fid] for fid in cluster.get("finding_ids", []) if fid in by_id]
    high_kinds = {"field_sink", "tainted_sink", "unsafe_sink", "fixed_buffer_copy", "format_string"}
    scores: dict[str, int] = {}
    for f in cluster_findings:
        fname = f.get("function")
        if not fname:
            continue
        kind = f.get("kind")
        if kind in high_kinds:
            scores[fname] = scores.get(fname, 0) + 10
        elif kind in SINK_KINDS or f.get("sink"):
            scores[fname] = scores.get(fname, 0) + 1
    names: list[str] = []
    for name in sorted(scores, key=lambda n: (-scores[n], n)):
        if name not in names:
            names.append(name)
    for name in (cluster.get("functions") or []) + (cluster.get("entries") or []):
        if name and name not in names:
            names.append(name)
    # Keep main last if other candidates exist.
    names.sort(key=lambda n: 1 if n == "main" else 0)
    resolved: list[tuple[str, dict[str, Any]]] = []
    cluster_files = set(cluster.get("files") or [])
    for name in names:
        matches = graph.functions(name=name)
        if not matches:
            continue
        matches.sort(
            key=lambda fn: (0 if fn.get("file") in cluster_files else 1, fn.get("start_line") or 0)
        )
        resolved.append((name, matches[0]))
        if len(resolved) >= 4:
            break
    return resolved


def synthesize_harness(
    cluster: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    poc_id: str,
    config: dict[str, Any],
    graph: Any = None,
    type_map: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Generate a callable C harness that tries the cluster's candidate functions."""
    if graph is None:
        return None
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    length = int(poc_cfg.get("harness_length", 4096))
    type_map = type_map or {t["name"]: t for t in graph.list_types()}
    candidates = _candidate_functions(cluster, findings, graph)
    if not candidates:
        return None

    target_root = Path(
        (config.get("_poc_target_root") if isinstance(config, dict) else None) or "."
    ).expanduser()
    include_files: list[Path] = []
    for _, fn in candidates:
        fn_file = fn.get("file")
        if fn_file:
            candidate_path = target_root / str(fn_file)
            if candidate_path.exists() and candidate_path not in include_files:
                include_files.append(candidate_path)
    if not include_files:
        for rel in cluster.get("files") or []:
            if str(rel).endswith((".c", ".h")):
                candidate_path = target_root / str(rel)
                if candidate_path.exists():
                    include_files.append(candidate_path)
                    break
    if not include_files:
        return None

    cpp_target = any(
        is_cpp_path(f) for f in (cluster.get("files") or [])
    ) or any(fn.get("language") == "cpp" for _, fn in candidates)
    cluster_fields = set(cluster.get("fields") or [])
    by_id = {f.get("id"): f for f in findings}
    evidence_lines = []
    for fid in cluster.get("finding_ids", []):
        f = by_id.get(fid)
        if f:
            evidence_lines.append(
                f" *   {f.get('id')} {f.get('lens')}: {f.get('file')}:{f.get('line')} {f.get('title')}"
            )

    lines: list[str] = []
    lines.append("/*")
    lines.append(f" * Auto-synthesized PoC harness for cluster {cluster['id']} ({poc_id}).")
    lines.append(f" * classification: {cluster.get('classification')}")
    lines.append(f" * candidate functions: {', '.join(name for name, _ in candidates)}")
    lines.append(f" * cluster fields: {', '.join(sorted(cluster_fields)) or '(none)'}")
    lines.append(" * evidence:")
    lines.extend(evidence_lines)
    lines.append(" *")
    lines.append(" * Compile and run under AddressSanitizer. argv[1] selects")
    lines.append(" * <function_index * 10 + scalar_variant>.")
    lines.append(" */")
    lines.append("#include <stdint.h>")
    lines.append("#include <stdio.h>")
    lines.append("#include <stdlib.h>")
    lines.append("#include <string.h>")
    lines.append("")
    aliases: dict[Path, str] = {}
    for idx, inc in enumerate(include_files):
        alias = f"vr_target_main_{idx}"
        aliases[inc] = alias
        lines.append(f"#define main {alias}")
        lines.append(f"#include {_c_string_literal(str(inc.resolve()))}")
        lines.append("#undef main")
    lines.append("")

    for fn_idx, (func_name, fn) in enumerate(candidates):
        qualname = str(fn.get("qualname") or func_name)
        params = list(fn.get("params") or [])
        types = _param_types_from_signature(str(fn.get("signature") or ""))
        if len(types) < len(params):
            types.extend(["void *"] * (len(params) - len(types)))
        types = types[: len(params)]
        lines.append(f"static void vr_attempt_{fn_idx}(int vr_variant)")
        lines.append("{")
        lines.append("    (void)vr_variant;")
        args: list[str] = []
        for i, (pname, ptype) in enumerate(zip(params, types)):
            name = pname if re.match(r"^[A-Za-z_]\w*$", str(pname)) else f"arg{i}"
            cleaned = _clean_type(ptype)
            base, stars = _base_and_stars(cleaned)
            base_l = base.lower()
            var = f"vr_arg_{i}"
            if "(*" in cleaned:
                args.append("NULL")
                continue
            if stars == 0:
                if base_l in ("void", ""):
                    args.append("0")
                    continue
                sinfo = _lookup_type(base, type_map)
                if sinfo is not None and (
                    base.startswith(("struct ", "union "))
                    or sinfo.get("kind") in ("struct", "union")
                ):
                    lines.extend(_struct_setup_lines(base, var, cluster_fields, sinfo, length))
                    args.append(var)
                elif sinfo is not None and sinfo.get("kind") != "enum":
                    lines.extend(_struct_setup_lines(base, var, cluster_fields, sinfo, length))
                    args.append(var)
                else:
                    expr = _scalar_expr(cleaned, name, 0, length)
                    lines.append(f"    {cleaned} {var} = ({cleaned})({expr});")
                    args.append(var)
                continue
            base_type = base
            if base_type.lower() == "void" or base_l in SCALAR_BYTE_TYPES:
                if "**" in cleaned or stars >= 2:
                    if "char" in base_l and name.lower() in ("argv", "args"):
                        lines.append(
                            '    char *vr_argv_vals[] = {(char *)"vr", (char *)(vr_variant ? "1" : "0"), NULL};'
                        )
                        lines.append(f"    {cleaned} {var} = ({cleaned})vr_argv_vals;")
                    else:
                        lines.append(f"    {cleaned} {var} = ({cleaned})calloc(8, sizeof(void *));")
                    args.append(var)
                    continue
                lines.append(f"    {cleaned} {var} = ({cleaned})malloc({length});")
                lines.append(
                    f"    if ({var}) {{ memset({var}, 'A', {length}); {var}[{length - 1}] = '\\0'; }}"
                )
                args.append(var)
                continue
            pointer_type = base_type + " *"
            sinfo = _lookup_type(base_type, type_map)
            if sinfo is not None and sinfo.get("kind") in ("struct", "union"):
                if stars == 1:
                    lines.extend(_struct_setup_lines(base_type, var, cluster_fields, sinfo, length))
                    args.append(f"&{var}")
                else:
                    lines.append(f"    {pointer_type} {var} = ({pointer_type})calloc(8, sizeof(void *));")
                    args.append(var)
                continue
            scalar_base_l = re.sub(r"^(struct|union|enum)\s+", "", base_l)
            scalar_base_l = re.sub(r"\s+", " ", scalar_base_l).strip()
            scalar_types = {
                "int", "unsigned", "signed", "char", "short", "long", "float", "double",
                "unsigned int", "signed int", "unsigned char", "signed char",
                "unsigned short", "signed short", "unsigned long", "signed long",
                "long int", "long long", "long long int", "unsigned long long",
                "unsigned long int", "unsigned long long int", "size_t", "ssize_t",
                "ptrdiff_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
                "int8_t", "int16_t", "int32_t", "int64_t", "uintptr_t", "intptr_t",
            }
            if stars == 1 and scalar_base_l in scalar_types:
                init = _scalar_expr(base_type, name, 0, length)
                lines.append(f"    {base_type} {var}_val = ({base_type})({init});")
                lines.append(f"    {cleaned} {var} = ({cleaned})&{var}_val;")
                args.append(var)
                continue
            if stars == 1:
                lines.append(f"    {base_type} *{var} = ({base_type} *)calloc(1, {length});")
                args.append(f"({cleaned}){var}")
            else:
                lines.append(f"    {base_type} **{var} = ({base_type} **)calloc(8, sizeof(void *));")
                args.append(f"({cleaned}){var}")
        call_target = qualname if "::" in qualname else func_name
        if func_name == "main":
            fn_file = str(fn.get("file") or "")
            candidate_path = target_root / fn_file if fn_file else None
            if candidate_path in aliases:
                call_target = aliases[candidate_path]
            elif include_files:
                call_target = aliases.get(include_files[0], call_target)
        elif cpp_target and "::" in qualname and func_name != "main":
            prefix = qualname.rsplit("::", 1)[0]
            type_entry = _lookup_type(prefix, type_map) or _lookup_type(prefix.split("::")[-1], type_map)
            if type_entry is not None and type_entry.get("kind") in ("class", "struct", "union"):
                lines.append(
                    f"    alignas({prefix}) unsigned char vr_obj_{fn_idx}_raw[sizeof({prefix})];"
                )
                lines.append(f"    memset(vr_obj_{fn_idx}_raw, 0, sizeof(vr_obj_{fn_idx}_raw));")
                lines.append(
                    f"    auto *vr_obj_{fn_idx} = reinterpret_cast<{prefix} *>(vr_obj_{fn_idx}_raw);"
                )
                call_target = f"vr_obj_{fn_idx}->{func_name}"
        lines.append(
            f'    fprintf(stderr, "[poc] cluster {cluster["id"]} fn={func_name} variant=%d\\n", vr_variant);'
        )
        if cpp_target and "::" not in call_target and call_target.startswith("vr_obj_"):
            lines.append(f"    {call_target}({', '.join(args)});")
        else:
            lines.append(f"    {call_target}({', '.join(args)});")
        lines.append("}")
        lines.append("")

    lines.append("int main(int argc, char **argv)")
    lines.append("{")
    lines.append("    int vr_sel = argc > 1 ? atoi(argv[1]) : 0;")
    lines.append("    int vr_fn = vr_sel / 10;")
    lines.append("    int vr_variant = vr_sel % 10;")
    lines.append("    switch (vr_fn) {")
    for fn_idx in range(len(candidates)):
        lines.append(f"    case {fn_idx}: vr_attempt_{fn_idx}(vr_variant); break;")
    lines.append("    default: break;")
    lines.append("    }")
    lines.append("    return 0;")
    lines.append("}")
    return {
        "source": "\n".join(lines) + "\n",
        "function": candidates[0][0],
        "functions": [name for name, _ in candidates],
        "params": candidates[0][1].get("params") or [],
        "include_files": [str(p) for p in include_files],
        "language": "cpp" if cpp_target else "c",
        "is_cpp": bool(cpp_target),
    }


SANITIZER_FLAGS = {
    "address": ["-fsanitize=address", "-fno-omit-frame-pointer"],
    "undefined": ["-fsanitize=undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"],
    "memory": ["-fsanitize=memory", "-fno-omit-frame-pointer"],
    "thread": ["-fsanitize=thread", "-fno-omit-frame-pointer"],
    "none": [],
}
ASAN_PRESETS = {
    "default": {"detect_leaks": "0"},
    "abort": {"detect_leaks": "0", "abort_on_error": "1", "halt_on_error": "1"},
    "leak": {"detect_leaks": "1", "abort_on_error": "1"},
    "poison": {
        "detect_leaks": "0",
        "abort_on_error": "1",
        "malloc_fill_byte": "171",
        "max_malloc_fill_size": "1048576",
    },
    "strict": {
        "abort_on_error": "1",
        "halt_on_error": "1",
        "detect_leaks": "1",
        "strict_string_checks": "1",
    },
}


def sanitizer_modes(config: dict[str, Any]) -> list[str]:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    matrix = poc_cfg.get("sanitizer_matrix")
    if isinstance(matrix, list) and matrix:
        modes = [str(m).strip().lower() for m in matrix if str(m).strip()]
        valid = [m for m in modes if m in SANITIZER_FLAGS]
        if valid:
            return valid
    mode = poc_cfg.get("sanitizer")
    if mode:
        mode = str(mode).strip().lower()
        if mode in SANITIZER_FLAGS:
            return [mode]
    return [""]


def sanitizer_flags(
    config: dict[str, Any], sanitizer: str, base_flags: list[str]
) -> list[str]:
    if not sanitizer:
        return list(base_flags)
    flags = [
        f
        for f in base_flags
        if not f.startswith("-fsanitize=") and f != "-fno-omit-frame-pointer"
    ]
    return flags + list(SANITIZER_FLAGS.get(sanitizer, []))


def _options_env(options: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (options or {}).items():
        if value is None:
            continue
        if isinstance(value, bool):
            out[str(key)] = "1" if value else "0"
        else:
            out[str(key)] = str(value)
    return out


def sanitizer_env(config: dict[str, Any], sanitizer: str) -> dict[str, str]:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    env: dict[str, str] = {}
    preset_name = str(poc_cfg.get("asan_preset") or "").strip().lower()
    for name, value in sanitizer_cfg_env(poc_cfg.get("env")).items():
        env[name] = value
    if sanitizer in ("address", "leak") or (not sanitizer and preset_name):
        opts: dict[str, str] = {}
        if preset_name and preset_name in ASAN_PRESETS:
            opts.update(ASAN_PRESETS[preset_name])
        opts.update(_options_env(poc_cfg.get("asan_options")))
        if not opts and not sanitizer:
            opts = {"detect_leaks": "0"}
        if opts:
            env["ASAN_OPTIONS"] = _merge_sanitizer_options(env.get("ASAN_OPTIONS"), opts)
        env.setdefault("LSAN_OPTIONS", env["ASAN_OPTIONS"]) if sanitizer == "leak" else None
    if sanitizer == "undefined":
        opts = dict(poc_cfg.get("ubsan_options") or {})
        if preset_name in ("abort", "strict"):
            opts.setdefault("halt_on_error", 1)
            opts.setdefault("print_stacktrace", 1)
        opts.setdefault("print_stacktrace", 1)
        if opts:
            env["UBSAN_OPTIONS"] = _merge_sanitizer_options(env.get("UBSAN_OPTIONS"), _options_env(opts))
    if sanitizer == "memory":
        opts = dict(poc_cfg.get("msan_options") or {})
        if preset_name in ("abort", "strict"):
            opts.setdefault("exit_code", 77)
        if opts:
            env["MSAN_OPTIONS"] = _merge_sanitizer_options(env.get("MSAN_OPTIONS"), _options_env(opts))
    if sanitizer == "thread":
        opts = dict(poc_cfg.get("tsan_options") or {})
        if preset_name in ("abort", "strict"):
            opts.setdefault("halt_on_error", 1)
            opts.setdefault("abort_on_error", 1)
        if opts:
            env["TSAN_OPTIONS"] = _merge_sanitizer_options(env.get("TSAN_OPTIONS"), _options_env(opts))
    return env


def sanitizer_cfg_env(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if v is not None}


def _merge_sanitizer_options(existing: str | None, opts: dict[str, str]) -> str:
    merged: dict[str, str] = {}
    if existing:
        for part in existing.split(":"):
            if "=" in part:
                k, v = part.split("=", 1)
                merged[k.strip()] = v.strip()
    merged.update(opts)
    return ":".join(f"{k}={v}" for k, v in merged.items())


def _sanitizer_cwe_fallback(text: str, sanitizer: str) -> str:
    low = (text or "").lower()
    if sanitizer == "undefined":
        return "CWE-190"
    if sanitizer == "memory":
        return "CWE-457"
    if sanitizer == "thread":
        return "CWE-362"
    if "use-after-free" in low:
        return "CWE-416"
    if "double-free" in low:
        return "CWE-415"
    if "buffer-overflow" in low:
        return "CWE-787"
    return "CWE-120"


def _find_compiler(config: dict[str, Any], sanitizer: str = "", cpp: bool = False) -> str | None:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    configured = poc_cfg.get("cc") or (poc_cfg.get("cxx") if cpp else None) or os.environ.get("CC")
    if configured:
        return str(configured)
    if cpp:
        names = ("clang++", "g++", "c++") if sanitizer in ("memory", "thread") else ("g++", "clang++", "c++")
    else:
        names = ("clang", "gcc", "cc") if sanitizer in ("memory", "thread") else ("gcc", "clang", "cc")
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _merge_flags(*groups: list[str]) -> list[str]:
    out: list[str] = []
    for group in groups:
        for flag in group:
            if flag and flag not in out:
                out.append(flag)
    return out


def _target_compile_flags(
    target_root: str, config: dict[str, Any], values: dict[str, str], include_files: list[str] | None = None
) -> dict[str, Any]:
    """Resolve compile_commands/graph flags for the harness's target source."""
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    if not bool(poc_cfg.get("use_compile_commands", True)):
        return {"flags": [], "source": "disabled", "directory": target_root}
    try:
        from .clang_frontend import compile_flags_for_source
    except Exception:
        return {"flags": [], "source": "unavailable", "directory": target_root}
    source = values.get("file") or None
    for inc in include_files or []:
        if str(inc).endswith((".c", ".cc", ".cpp")):
            source = str(inc)
            break
    try:
        return compile_flags_for_source(
            target_root,
            source,
            config,
            compile_meta=config.get("_poc_compile_meta") if isinstance(config, dict) else None,
        )
    except Exception as exc:
        return {"flags": [], "source": "error", "error": str(exc), "directory": target_root}


def _compile_synthesized(
    harness_path: Path,
    binary_path: Path,
    *,
    target_root: str,
    config: dict[str, Any],
    values: dict[str, str],
    include_files: list[str] | None = None,
    sanitizer: str = "",
) -> dict[str, Any]:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("compile_timeout", 30))
    template = poc_cfg.get("harness_compile_command")
    build_info: dict[str, Any] | None = None
    if poc_cfg.get("build_command"):
        build_command = _substitute(str(poc_cfg["build_command"]), values)
        try:
            build_proc = subprocess.run(
                build_command,
                shell=True,
                cwd=str(target_root),
                capture_output=True,
                text=True,
                timeout=float(poc_cfg.get("build_timeout", max(timeout, 300))),
            )
            build_out = ((build_proc.stdout or "") + "\n" + (build_proc.stderr or "")).strip()
            build_info = {
                "command": build_command,
                "returncode": build_proc.returncode,
                "success": build_proc.returncode == 0,
                "output_excerpt": build_out[-4000:],
            }
        except subprocess.TimeoutExpired as exc:
            build_info = {
                "command": build_command,
                "returncode": None,
                "success": False,
                "output_excerpt": f"build timeout: {exc}",
            }
        except Exception as exc:
            build_info = {
                "command": build_command,
                "returncode": None,
                "success": False,
                "output_excerpt": str(exc),
            }
        if not build_info.get("success"):
            return {
                "success": False,
                "command": build_info.get("command"),
                "returncode": build_info.get("returncode"),
                "output_excerpt": build_info.get("output_excerpt", ""),
                "error": "poc.build_command failed",
                "binary": str(binary_path),
                "build": build_info,
            }
    if template:
        command = _substitute(str(template), values)
        shell = True
        cmd_display: Any = command
    else:
        cpp_mode = harness_path.suffix.lower() in (".cpp", ".cc", ".cxx", ".c++")
        cc = _find_compiler(config, sanitizer, cpp=cpp_mode)
        if not cc:
            return {
                "success": False,
                "command": None,
                "returncode": None,
                "output_excerpt": "",
                "error": "no C compiler found (set poc.cc or CC)",
                "binary": str(binary_path),
                "sanitizer": sanitizer or None,
            }
        flags = poc_cfg.get("cflags")
        if not isinstance(flags, list) or not flags:
            flags = ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"]
        base_flags = sanitizer_flags(config, sanitizer, [str(f) for f in flags])
        extra_cfg_flags: list[str] = []
        for item in poc_cfg.get("harness_compile_flags") or []:
            extra_cfg_flags.extend(shlex.split(_substitute(str(item), values)))
        target_info = _target_compile_flags(target_root, config, values, include_files)
        include_dirs: list[str] = [str(target_root)]
        for item in poc_cfg.get("harness_include_dirs") or []:
            include_dirs.append(_substitute(str(item), values))
        if poc_cfg.get("harness_auto_includes", True) and not target_info.get("flags"):
            try:
                from .clang_frontend import discover_include_dirs

                for inc_dir in discover_include_dirs(Path(target_root), config):
                    s = str(inc_dir)
                    if s not in include_dirs:
                        include_dirs.append(s)
            except Exception:
                pass
        # Mock/stub headers for external dependencies (configured or auto).
        try:
            from .harness import ensure_stub_headers

            stub_info = ensure_stub_headers(
                target_root,
                Path(values.get("run_dir") or target_root) / "pocs" / "stubs",
                config,
            )
            if stub_info.get("generated"):
                stub_dir = str(stub_info["dir"])
                if stub_dir not in include_dirs:
                    include_dirs.append(stub_dir)
                result_stub_note = stub_info
            else:
                result_stub_note = None
        except Exception:
            result_stub_note = None
        sources: list[str] = []
        for item in poc_cfg.get("harness_sources") or []:
            expanded = _substitute(str(item), values)
            for token in shlex.split(expanded):
                p = Path(token)
                if not p.is_absolute():
                    p = Path(target_root) / p
                sources.append(str(p))
        # Reuse graph compile_commands flags (include dirs, defines, -std/-m/-f)
        # while keeping harness sanitizer flags; explicit include dirs still follow.
        merged_flags = _merge_flags(
            base_flags,
            extra_cfg_flags,
            [str(f) for f in (target_info.get("flags") or [])],
        )
        cmd = [cc, *merged_flags]
        for inc in include_dirs:
            if "-I" not in merged_flags or inc not in merged_flags:
                cmd.extend(["-I", inc])
        cmd.append(str(harness_path))
        cmd.extend(sources)
        cmd.extend(["-o", str(binary_path)])
        shell = False
        cmd_display = " ".join(shlex.quote(str(c)) for c in cmd)
    compile_cwd = str(target_root)
    if not shell:
        compile_cwd = str(target_info.get("directory") or target_root) if "target_info" in locals() else str(target_root)
    try:
        proc = subprocess.run(
            cmd_display if shell else cmd,
            shell=shell,
            cwd=compile_cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "success": False,
            "command": cmd_display,
            "returncode": None,
            "output_excerpt": f"compile timeout after {timeout}s: {exc}",
            "binary": str(binary_path),
            "build": build_info,
        }
    except Exception as exc:
        return {
            "success": False,
            "command": cmd_display,
            "returncode": None,
            "output_excerpt": str(exc),
            "binary": str(binary_path),
            "build": build_info,
        }
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    success = proc.returncode == 0 and binary_path.exists()
    fallback_info = None
    # Multi-file targets can reference symbols in other translation units.
    # As a bounded fallback, allow unresolved references only when requested.
    if (
        not success
        and not shell
        and "undefined reference" in combined.lower()
        and bool(poc_cfg.get("harness_unresolved_ok", True))
    ):
        fallback_cmd = [*cmd[:-2], "-Wl,--unresolved-symbols=ignore-all", "-o", str(binary_path)]
        try:
            proc2 = subprocess.run(
                fallback_cmd,
                cwd=compile_cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            combined2 = ((proc2.stdout or "") + "\n" + (proc2.stderr or "")).strip()
            fallback_info = {
                "command": " ".join(shlex.quote(str(c)) for c in fallback_cmd),
                "returncode": proc2.returncode,
                "output_excerpt": combined2[-4000:],
                "reason": "undefined reference; retried with --unresolved-symbols=ignore-all",
            }
            if proc2.returncode == 0 and binary_path.exists():
                proc = proc2
                success = True
                combined = combined2
                cmd_display = fallback_info["command"]
        except Exception as exc:
            fallback_info = {"error": str(exc)}
    result = {
        "success": success,
        "command": cmd_display,
        "returncode": proc.returncode,
        "output_excerpt": combined[-4000:],
        "binary": str(binary_path),
        "build": build_info,
        "fallback": fallback_info,
    }
    if "target_info" in locals():
        result["compile_flags_source"] = target_info.get("source")
        result["compile_flags"] = target_info.get("flags") or []
    if result_stub_note:
        result["stub_headers"] = result_stub_note.get("generated")
        result["stub_dir"] = result_stub_note.get("dir")
    if sanitizer:
        result["sanitizer"] = sanitizer
    return result


def _run_variants(
    binary_path: Path,
    *,
    target_root: str,
    timeout: float,
    success_regex: str,
    function_names: list[str],
    scalar_variants: list[int],
    env: dict[str, str],
    config: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str, int | None, str]:
    variants: list[tuple[int, int, str]] = []
    for fn_idx, fname in enumerate(function_names):
        for v in scalar_variants:
            variants.append((fn_idx * 10 + v, v, fname))
    attempts: list[dict[str, Any]] = []
    matched_attempt: dict[str, Any] | None = None
    last_output = ""
    last_rc: int | None = None
    run_command = ""
    for code, variant, fname in variants:
        cmd = [str(binary_path), str(code)]
        run_command = " ".join(shlex.quote(c) for c in cmd)
        try:
            sandbox_cfg = (config or {}).get("sandbox") if isinstance(config, dict) else None
            if isinstance(sandbox_cfg, dict) and sandbox_cfg.get("enabled"):
                from .sandbox import run_sandboxed

                sb = run_sandboxed(
                    run_command, config, cwd=target_root, target_root=target_root,
                    timeout=timeout, env=env,
                )
                if sb.get("timeout"):
                    raise subprocess.TimeoutExpired(cmd, timeout)
                combined = (sb.get("output_excerpt") or "").strip()
                rc = sb.get("returncode")
                matched_txt = None
                match = re.search(success_regex, combined, re.IGNORECASE)
                if not match and not sb.get("success") and sb.get("error"):
                    combined = (combined + "\n" + str(sb.get("error"))).strip()
            else:
                proc = subprocess.run(
                    cmd,
                    cwd=str(target_root),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
                combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                rc = proc.returncode
                match = re.search(success_regex, combined, re.IGNORECASE)
            attempt = {
                "variant": code,
                "scalar_variant": variant,
                "function": fname,
                "returncode": rc,
                "matched": match.group(0) if match else None,
                "output_excerpt": combined[-2000:],
            }
            attempts.append(attempt)
            last_output = combined
            last_rc = proc.returncode
            if match:
                matched_attempt = attempt
                break
        except subprocess.TimeoutExpired as exc:
            attempts.append(
                {
                    "variant": code,
                    "scalar_variant": variant,
                    "function": fname,
                    "returncode": None,
                    "matched": None,
                    "timeout": True,
                    "output_excerpt": f"timeout after {timeout}s: {exc}",
                }
            )
            last_output = f"timeout after {timeout}s: {exc}"
            last_rc = None
        except Exception as exc:
            attempts.append(
                {
                    "variant": code,
                    "scalar_variant": variant,
                    "function": fname,
                    "returncode": None,
                    "matched": None,
                    "error": str(exc),
                }
            )
            last_output = str(exc)
            last_rc = None
    return attempts, matched_attempt, last_output, last_rc, run_command


def _poc_cfg_dict(config: dict[str, Any]) -> dict[str, Any]:
    cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    return cfg if isinstance(cfg, dict) else {}


def _prepare_shim(config: dict[str, Any], values: dict[str, str]) -> dict[str, Any]:
    """Build configured LD_PRELOAD/syscall shim once per (run_dir,spec)."""
    poc_cfg = _poc_cfg_dict(config)
    if not (
        poc_cfg.get("shims")
        or poc_cfg.get("ld_preload_shims")
        or poc_cfg.get("syscall_shim")
    ):
        return {"enabled": False, "built": False}
    cache = config.get("_poc_shim_cache") if isinstance(config, dict) else None
    if isinstance(cache, dict) and cache.get("built"):
        return cache
    try:
        from .harness import build_shim

        out_dir = Path(values.get("run_dir") or ".") / "pocs" / "shims"
        info = build_shim(
            values.get("target") or ".",
            out_dir,
            config,
        )
        if isinstance(config, dict):
            config["_poc_shim_cache"] = info
        return info
    except Exception as exc:
        return {"enabled": True, "built": False, "error": str(exc)}


def _auto_validate(
    harness_path: Path,
    *,
    cluster: dict[str, Any],
    poc_id: str,
    target_root: str,
    config: dict[str, Any],
    run_id: str,
    values: dict[str, str],
    success_regex: str,
    function_names: list[str] | None = None,
    include_files: list[str] | None = None,
) -> dict[str, Any]:
    from .trace import analyze_trace

    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("timeout", 60))
    binary_path = harness_path.with_suffix("")
    raw_variants = poc_cfg.get("harness_variants")
    if not isinstance(raw_variants, list) or not raw_variants:
        raw_variants = [0, 1, 2]
    scalar_variants = []
    for v in raw_variants:
        try:
            scalar_variants.append(int(v) % 10)
        except (TypeError, ValueError):
            continue
    if not scalar_variants:
        scalar_variants = [0]
    function_names = function_names or ["target"]
    modes = sanitizer_modes(config)
    sanitizer_results: list[dict[str, Any]] = []
    chosen: dict[str, Any] | None = None
    try:
        for sanitizer in modes:
            compile_info = _compile_synthesized(
                harness_path,
                binary_path,
                target_root=target_root,
                config=config,
                values=values,
                include_files=include_files,
                sanitizer=sanitizer,
            )
            entry: dict[str, Any] = {
                "sanitizer": sanitizer or "default",
                "compile": compile_info,
                "attempts": [],
                "matched": None,
                "returncode": None,
                "status": "planned",
                "output_excerpt": "",
                "run_command": "",
            }
            if not compile_info.get("success"):
                entry["output_excerpt"] = compile_info.get("output_excerpt") or compile_info.get("error") or ""
                entry["status"] = "planned"
                sanitizer_results.append(entry)
                continue
            env = dict(os.environ)
            env.update(sanitizer_env(config, sanitizer))
            if sanitizer in ("address", "leak") and "ASAN_OPTIONS" not in env:
                env["ASAN_OPTIONS"] = "detect_leaks=0"
            shim_info = _prepare_shim(config, values)
            if shim_info.get("so_path"):
                prev = env.get("LD_PRELOAD") or ""
                env["LD_PRELOAD"] = (
                    str(shim_info["so_path"]) + (":" + prev if prev else "")
                )
            attempts, matched_attempt, last_output, last_rc, run_command = _run_variants(
                binary_path,
                target_root=target_root,
                timeout=timeout,
                success_regex=success_regex,
                function_names=function_names,
                scalar_variants=scalar_variants,
                env=env,
                config=config,
            )
            entry["attempts"] = attempts
            entry["matched"] = matched_attempt.get("matched") if matched_attempt else None
            entry["returncode"] = last_rc
            entry["run_command"] = run_command
            entry["env"] = {k: env[k] for k in ("ASAN_OPTIONS", "UBSAN_OPTIONS", "MSAN_OPTIONS", "TSAN_OPTIONS") if k in env}
            entry["output_excerpt"] = (matched_attempt.get("output_excerpt") if matched_attempt else last_output)[-4000:]
            if matched_attempt:
                entry["status"] = "confirmed"
            elif any(a.get("returncode") not in (0, None) or a.get("timeout") for a in attempts):
                entry["status"] = "error"
            else:
                entry["status"] = "rejected"
            sanitizer_results.append(entry)
            if matched_attempt and chosen is None:
                chosen = {
                    **entry,
                    "sanitizer": sanitizer or None,
                    "matched_attempt": matched_attempt,
                    "compile": compile_info,
                }
            # Matrix mode records every requested sanitizer; default mode has one entry.
    finally:
        try:
            binary_path.unlink(missing_ok=True)
        except OSError:
            pass
    primary = chosen or (sanitizer_results[0] if sanitizer_results else None)
    if primary is None:
        primary = {
            "sanitizer": None,
            "compile": {},
            "attempts": [],
            "matched": None,
            "returncode": None,
            "status": "planned",
            "output_excerpt": "",
            "run_command": "",
        }
    matched_attempt = primary.get("matched_attempt")
    compile_info = primary.get("compile") or {}
    last_output = primary.get("output_excerpt") or ""
    last_rc = primary.get("returncode")
    run_command = primary.get("run_command") or ""
    command_full = (
        f"{compile_info.get('command')} && {run_command}" if run_command else compile_info.get("command")
    )
    trace_text = last_output
    if matched_attempt and matched_attempt.get("output_excerpt"):
        trace_text = matched_attempt["output_excerpt"]
    parsed_trace = analyze_trace(trace_text) if trace_text else None
    if parsed_trace and not (parsed_trace.get("asan") or parsed_trace.get("gdb") or parsed_trace.get("leaks")):
        parsed_trace = None
    if parsed_trace and parsed_trace.get("sanitizer"):
        if not parsed_trace.get("sanitizer", {}).get("cwe"):
            parsed_trace["sanitizer"]["cwe"] = _sanitizer_cwe_fallback(
                trace_text, str(parsed_trace["sanitizer"].get("sanitizer") or "")
            )
    measurement: dict[str, Any] = {
        "auto_harness": True,
        "returncode": last_rc,
        "success_regex": success_regex,
        "matched": primary.get("matched") or (matched_attempt.get("matched") if matched_attempt else None),
        "variant": (matched_attempt or {}).get("variant"),
        "function": (matched_attempt or {}).get("function"),
        "sanitizer": primary.get("sanitizer"),
        "sanitizer_matrix": list(modes),
        "sanitizer_results": [
            {
                "sanitizer": r.get("sanitizer"),
                "status": r.get("status"),
                "matched": r.get("matched"),
                "returncode": r.get("returncode"),
                "env": r.get("env"),
                "compile": {
                    "success": (r.get("compile") or {}).get("success"),
                    "compile_flags_source": (r.get("compile") or {}).get("compile_flags_source"),
                    "command": (r.get("compile") or {}).get("command"),
                    "output_excerpt": (r.get("compile") or {}).get("output_excerpt"),
                },
                "attempts": r.get("attempts"),
                "output_excerpt": r.get("output_excerpt"),
            }
            for r in sanitizer_results
        ],
        "attempts": primary.get("attempts") or [],
        "compile": compile_info,
        "command": command_full,
        "sanitizer_trace": parsed_trace,
        "sanitizer_findings": (parsed_trace or {}).get("sanitizer_findings") or [],
        "shim": (
            _prepare_shim(config, values)
            if (
                _poc_cfg_dict(config).get("shims")
                or _poc_cfg_dict(config).get("ld_preload_shims")
                or _poc_cfg_dict(config).get("syscall_shim")
            )
            else None
        ),
    }
    if chosen:
        return {
            "status": "confirmed",
            "validated": True,
            "command": command_full,
            "returncode": last_rc,
            "output_excerpt": last_output[-4000:],
            "sanitizer": chosen.get("sanitizer"),
            "sanitizer_trace": parsed_trace,
            "sanitizer_findings": measurement["sanitizer_findings"],
            "measurement": measurement,
        }
    status = (
        "error"
        if any(
            r.get("status") == "error" for r in sanitizer_results
        )
        else ("planned" if all(r.get("status") == "planned" for r in sanitizer_results) else "rejected")
    )
    return {
        "status": status,
        "validated": False,
        "command": command_full,
        "returncode": last_rc,
        "output_excerpt": last_output[-4000:],
        "sanitizer": primary.get("sanitizer"),
        "sanitizer_trace": parsed_trace,
        "sanitizer_findings": measurement["sanitizer_findings"],
        "measurement": measurement,
        "note": "Synthesized harness did not compile; fix includes/flags or set poc.harness_compile_command."
        if status == "planned"
        else None,
    }


def _write_skeleton(
    harness_path: Path,
    cluster: dict[str, Any],
    cluster_findings: list[dict[str, Any]],
    values: dict[str, str],
) -> str:
    evidence_lines = "\n".join(
        f" *   {f['id']} {f['lens']}: {f['file']}:{f['line']} {f['title']}"
        for f in cluster_findings
    )
    harness_path.write_text(
        "/*\n"
        f" * PoC harness skeleton generated by vr-harness for cluster {cluster['id']}\n"
        f" * classification: {cluster.get('classification')}\n"
        f" * entry: {values['entry']}  function: {values['function']}  field: {values['field']}\n"
        f" * evidence:\n{evidence_lines}\n"
        " *\n"
        " * A researcher or agent should turn this plan into a minimal harness that\n"
        " * drives the entry point from attacker-controlled input and measures the\n"
        " * claimed primitive under AddressSanitizer.\n"
        " */\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n\n"
        "int main(void) {\n"
        "    /* TODO: invoke the target harness for this cluster. */\n"
        '    fprintf(stderr, "[poc] skeleton only; configure poc.commands or poc.default_command\\n");\n'
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    return harness_path.read_text(encoding="utf-8")


def run_poc(
    cluster: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    target_root: str,
    config: dict[str, Any],
    run_dir: str | Path,
    run_id: str,
    graph: Any = None,
    type_map: dict[str, dict[str, Any]] | None = None,
    compile_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a harness for the cluster and validate via command or auto-execution."""
    poc_id = f"poc-{cluster['id']}"
    if compile_meta is not None and isinstance(config, dict):
        config = {**config, "_poc_compile_meta": compile_meta}
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("timeout", 60))
    success_regex = poc_cfg.get("success_regex") or "AddressSanitizer|ERROR: "
    by_id = {f["id"]: f for f in findings}
    cluster_findings = [by_id[fid] for fid in cluster.get("finding_ids", []) if fid in by_id]

    values = {
        "target": str(target_root),
        "run_dir": str(run_dir),
        "entry": (cluster.get("entries") or [""])[0],
        "function": (cluster.get("functions") or [""])[0],
        "field": (cluster.get("fields") or [""])[0],
        "file": (cluster.get("files") or [""])[0],
        "cluster": cluster["id"],
        "run_id": run_id,
        "harness": "",
        "binary": "",
    }
    command_template = find_poc_command(cluster, config)
    command = _substitute(command_template, values) if command_template else None

    pocs_dir = Path(run_dir) / "pocs"
    pocs_dir.mkdir(parents=True, exist_ok=True)
    synth = None
    if poc_cfg.get("auto_harness", True):
        try:
            synth_config = {**config, "_poc_target_root": str(target_root)}
            synth = synthesize_harness(
                cluster,
                findings,
                poc_id=poc_id,
                config=synth_config,
                graph=graph,
                type_map=type_map,
            )
        except Exception:
            synth = None
    cpp_target = bool(synth and synth.get("is_cpp")) or any(
        is_cpp_path(f) for f in (cluster.get("files") or [])
    )
    harness_path = pocs_dir / f"{poc_id}.{'cpp' if cpp_target else 'c'}"
    if synth is not None:
        harness_path.write_text(synth["source"], encoding="utf-8")
        harness_mode = "synthesized"
    else:
        _write_skeleton(harness_path, cluster, cluster_findings, values)
        harness_mode = "skeleton"

    values["harness"] = str(harness_path)
    artefact: dict[str, Any] = {
        "id": poc_id,
        "cluster_id": cluster["id"],
        "classification": cluster.get("classification"),
        "status": "planned",
        "validated": False,
        "command_template": command_template,
        "command": command,
        "returncode": None,
        "output_excerpt": "",
        "measurement": {},
        "harness_path": str(harness_path),
        "harness_mode": harness_mode,
        "language": "cpp" if cpp_target else "c",
        "harness_function": synth.get("function") if synth else None,
        "harness_functions": synth.get("functions") if synth else [],
        "include_files": synth.get("include_files") if synth else [],
        "target_root": str(target_root),
        "created_at": now_iso(),
    }

    if not command and synth is not None and poc_cfg.get("auto_harness", True):
        auto = _auto_validate(
            harness_path,
            cluster=cluster,
            poc_id=poc_id,
            target_root=str(target_root),
            config=config,
            run_id=run_id,
            values=values,
            success_regex=success_regex,
            function_names=list(synth.get("functions") or []),
            include_files=list(synth.get("include_files") or []),
        )
        artefact.update(auto)
        return artefact

    if not command:
        artefact["note"] = (
            "No poc command configured for this cluster; generated harness skeleton only. "
            "Set poc.commands[<function|field|entry|cluster>] or poc.default_command."
        )
        return artefact

    cmd_env = dict(os.environ)
    configured_sanitizer = (sanitizer_modes(config) or [""])[0]
    cmd_env.update(sanitizer_env(config, configured_sanitizer if configured_sanitizer != "address" else "address"))
    shim_info = _prepare_shim(config, values)
    if shim_info.get("so_path"):
        prev = cmd_env.get("LD_PRELOAD") or ""
        cmd_env["LD_PRELOAD"] = str(shim_info["so_path"]) + (":" + prev if prev else "")
    sandbox_cfg = (config.get("sandbox") if isinstance(config, dict) else None)
    if isinstance(sandbox_cfg, dict) and sandbox_cfg.get("enabled"):
        from .sandbox import run_sandboxed

        sb = run_sandboxed(
            command, config, cwd=str(target_root), target_root=str(target_root),
            timeout=timeout, env=cmd_env,
        )
        combined = (sb.get("output_excerpt") or "").strip()
        proc_rc = sb.get("returncode")
        if sb.get("timeout"):
            artefact["status"] = "error"
            artefact["output_excerpt"] = f"timeout after {timeout}s: {command}"
            artefact["measurement"] = {"timeout": True, "timeout_s": timeout, "sandboxed": sb.get("sandboxed")}
            return artefact
        if not sb.get("success") and sb.get("error") and proc_rc is None:
            artefact["status"] = "error"
            artefact["output_excerpt"] = str(sb.get("error"))
            artefact["measurement"] = {"error": sb.get("error"), "sandboxed": sb.get("sandboxed")}
            return artefact
        artefact["sandboxed"] = sb.get("sandboxed")
        artefact["sandbox_backend"] = sb.get("backend")
    else:
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(target_root),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=cmd_env,
            )
        except subprocess.TimeoutExpired as exc:
            artefact["status"] = "error"
            artefact["output_excerpt"] = f"timeout after {timeout}s: {exc}"
            artefact["measurement"] = {"timeout": True, "timeout_s": timeout}
            return artefact
        except Exception as exc:  # e.g. OSError
            artefact["status"] = "error"
            artefact["output_excerpt"] = str(exc)
            artefact["measurement"] = {"error": str(exc)}
            return artefact
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        proc_rc = proc.returncode

    artefact["returncode"] = proc_rc
    artefact["output_excerpt"] = combined[-4000:]
    match = re.search(success_regex, combined, re.IGNORECASE)
    from .trace import analyze_trace

    parsed_trace = analyze_trace(combined) if combined else None
    if parsed_trace and not (parsed_trace.get("asan") or parsed_trace.get("gdb") or parsed_trace.get("leaks")):
        parsed_trace = None
    artefact["measurement"] = {
        "returncode": proc_rc,
        "success_regex": success_regex,
        "matched": match.group(0) if match else None,
        "output_bytes": len(combined.encode("utf-8", errors="replace")),
        "command": command,
        "sanitizer": configured_sanitizer or None,
        "sanitizer_trace": parsed_trace,
        "sanitizer_findings": (parsed_trace or {}).get("sanitizer_findings") or [],
    }
    artefact["sanitizer_trace"] = parsed_trace
    artefact["sanitizer_findings"] = (parsed_trace or {}).get("sanitizer_findings") or []
    if match:
        artefact["status"] = "confirmed"
        artefact["validated"] = True
    elif proc_rc == 0:
        artefact["status"] = "rejected"
    else:
        artefact["status"] = "error"
    return artefact


def poc_signature(poc: dict[str, Any]) -> dict[str, Any]:
    """Stable measured outcome signature for deterministic rerun comparisons."""
    import hashlib

    measurement = poc.get("measurement") or {}
    trace = poc.get("sanitizer_trace") or measurement.get("sanitizer_trace") or {}
    asan = trace.get("asan") or trace.get("sanitizer") if isinstance(trace, dict) else {}
    asan = asan if isinstance(asan, dict) else {}
    frames = asan.get("frames") or []
    top = ""
    if frames:
        f = frames[0]
        top = f"{f.get('function') or '?'}@{f.get('file') or '?'}:{f.get('line') or '?'}"
    output = str(poc.get("output_excerpt") or "")
    norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", output)
    norm = re.sub(r"pid=\d+|tid=\d+|==\d+==", "pid=N", norm)
    return {
        "status": poc.get("status"),
        "validated": bool(poc.get("validated")),
        "returncode": poc.get("returncode"),
        "matched": measurement.get("matched"),
        "variant": measurement.get("variant"),
        "function": measurement.get("function"),
        "sanitizer": asan.get("sanitizer"),
        "sanitizer_kind": asan.get("kind"),
        "top_frame": top,
        "signature": (poc.get("crash_signature") or "") or (
            f"{asan.get('kind')}:{top}" if asan.get("kind") else None
        ),
        "output_sha256": hashlib.sha256(norm.encode("utf-8", "replace")).hexdigest(),
        "output_bytes": len(output.encode("utf-8", "replace")),
    }


def compare_poc_snapshots(
    before: dict[str, Any], after: dict[str, Any]
) -> dict[str, Any]:
    sig_before = poc_signature(before)
    sig_after = poc_signature(after)
    keys = (
        "status", "validated", "returncode", "matched", "variant", "function",
        "sanitizer", "sanitizer_kind", "top_frame", "signature", "output_sha256",
    )
    diffs = {
        k: {"before": sig_before.get(k), "after": sig_after.get(k)}
        for k in keys
        if sig_before.get(k) != sig_after.get(k)
    }
    key_fields = ("status", "validated", "returncode", "matched", "variant", "signature")
    deterministic = all(sig_before.get(k) == sig_after.get(k) for k in key_fields)
    return {
        "before": sig_before,
        "after": sig_after,
        "diffs": diffs,
        "deterministic": deterministic,
        "output_identical": sig_before.get("output_sha256") == sig_after.get("output_sha256"),
        "compared_at": now_iso(),
    }


def _record_rerun(updated: dict[str, Any], previous: dict[str, Any], actor: str = "pipeline") -> dict[str, Any]:
    compare = compare_poc_snapshots(previous, updated)
    history = list(previous.get("run_history") or [])
    history.append(
        {
            "at": updated.get("rerun_at") or now_iso(),
            "actor": actor,
            "status": updated.get("status"),
            "returncode": updated.get("returncode"),
            "matched": (updated.get("measurement") or {}).get("matched"),
            "signature": compare["after"].get("signature"),
            "deterministic": compare["deterministic"] if history else None,
            "diff_keys": sorted(compare["diffs"].keys()),
        }
    )
    updated["run_history"] = history[-25:]
    updated["deterministic"] = (
        compare["deterministic"] if history[:-1] else updated.get("deterministic")
    )
    lifecycle = dict(previous.get("lifecycle") or {})
    lifecycle.update({
        "last_compare": compare,
        "run_count": len(updated["run_history"]),
        "deterministic": updated.get("deterministic"),
    })
    updated["lifecycle"] = lifecycle
    return updated


def store_cluster_seed(
    run_dir: str | Path,
    cluster: dict[str, Any],
    poc: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist a deterministic per-cluster seed/input record under pocs/seeds/."""
    import hashlib

    poc_cfg = _poc_cfg_dict(config or {})
    length = int(poc_cfg.get("harness_length", 4096))
    seed_dir = Path(run_dir) / "pocs" / "seeds" / str(cluster.get("id") or "cluster")
    seed_dir.mkdir(parents=True, exist_ok=True)
    variant = (poc.get("measurement") or {}).get("variant")
    seed_bytes = b"A" * min(length, 64)
    seed_path = seed_dir / "seed.bin"
    if not seed_path.is_file():
        seed_path.write_bytes(seed_bytes)
    meta = {
        "cluster_id": cluster.get("id"),
        "poc_id": poc.get("id"),
        "seed_path": str(seed_path),
        "seed_sha256": hashlib.sha256(seed_path.read_bytes()).hexdigest(),
        "seed_bytes": seed_path.stat().st_size,
        "variant": variant,
        "function": (poc.get("measurement") or {}).get("function")
        or poc.get("harness_function"),
        "fields": cluster.get("fields") or [],
        "entries": cluster.get("entries") or [],
        "created_at": now_iso(),
    }
    (seed_dir / "seed.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def poc_matrix_specs(config: dict[str, Any] | None) -> list[float]:
    poc_cfg = _poc_cfg_dict(config or {})
    lifecycle = poc_cfg.get("lifecycle") if isinstance(poc_cfg.get("lifecycle"), dict) else {}
    raw = lifecycle.get("timeouts") or poc_cfg.get("timeout_matrix") or poc_cfg.get("timeouts")
    base = float(poc_cfg.get("timeout", 60))
    if isinstance(raw, list) and raw:
        out = []
        for item in raw:
            try:
                val = float(item)
            except (TypeError, ValueError):
                continue
            if val > 0 and val not in out:
                out.append(val)
        if out:
            return out[:10]
    # Default deterministic matrix: configured timeout plus a short timeout check.
    return [base] if base > 0 else [60.0]


def run_poc_matrix(
    poc: dict[str, Any],
    cluster: dict[str, Any],
    *,
    target_root: str,
    config: dict[str, Any],
    run_id: str,
    findings: list[dict[str, Any]] | None = None,
    compile_meta: dict[str, Any] | None = None,
    timeouts: list[float] | None = None,
) -> dict[str, Any]:
    """Run a PoC over a timeout/exit-code matrix and compare deterministic outcomes."""
    specs = timeouts or poc_matrix_specs(config)
    results: list[dict[str, Any]] = []
    baseline = poc
    last = poc
    for idx, timeout in enumerate(specs):
        override = {
            **config,
            "poc": {**_poc_cfg_dict(config), "timeout": float(timeout)},
        }
        rerun = rerun_poc_validation(
            baseline if idx == 0 else last,
            cluster,
            target_root=target_root,
            config=override,
            run_id=run_id,
            findings=findings,
            compile_meta=compile_meta,
            actor="matrix",
        )
        cmp = compare_poc_snapshots(baseline, rerun)
        results.append(
            {
                "timeout": float(timeout),
                "status": rerun.get("status"),
                "returncode": rerun.get("returncode"),
                "matched": (rerun.get("measurement") or {}).get("matched"),
                "timeout_hit": bool((rerun.get("measurement") or {}).get("timeout")),
                "deterministic": cmp["deterministic"],
                "diff_keys": sorted(cmp["diffs"].keys()),
                "signature": cmp["after"].get("signature"),
            }
        )
        last = rerun
    exit_codes = sorted({str(r.get("returncode")) for r in results})
    exit_matrix = {str(r.get("returncode")): sum(1 for x in results if str(x.get("returncode")) == str(r.get("returncode"))) for r in results}
    updated = dict(last)
    updated["lifecycle"] = {
        **(updated.get("lifecycle") or {}),
        "matrix": results,
        "timeout_matrix": specs,
        "exit_code_matrix": exit_matrix,
        "deterministic_across_matrix": all(r.get("deterministic") for r in results),
        "matrix_at": now_iso(),
    }
    return updated


def minimize_poc_reproducer(
    poc: dict[str, Any],
    *,
    cluster: dict[str, Any] | None = None,
    target_root: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Minimize a file reproducer (fuzz crash) or variant descriptor."""
    updated = dict(poc)
    lifecycle = dict(updated.get("lifecycle") or {})
    repro = updated.get("reproducer_path") or (updated.get("fuzz") or {}).get("minimized_path")
    binary = None
    if repro:
        candidate = updated.get("binary") or (updated.get("fuzz") or {}).get("binary")
        if not candidate and updated.get("command"):
            first = str(updated["command"]).split()[0]
            if Path(first).is_file():
                candidate = first
        if not candidate and updated.get("harness_path"):
            p = Path(str(updated["harness_path"])).with_suffix("")
            if p.is_file():
                candidate = str(p)
        binary = candidate
    if repro and binary and Path(str(repro)).is_file() and Path(str(binary)).is_file():
        from .fuzz import minimize_crash, crash_signature

        sig = str(updated.get("crash_signature") or "")
        if not sig:
            sig = crash_signature(str(updated.get("output_excerpt") or ""),
                                  updated.get("sanitizer_trace"))
        out_path = Path(str(repro)).parent / "minimized_poc.bin"
        engine = "libfuzzer" if (updated.get("fuzz") or {}).get("engine") == "libfuzzer" else "afl"
        info = minimize_crash(
            str(binary), Path(str(repro)), signature=sig, engine=engine,
            out_path=out_path,
            max_seconds=float((_poc_cfg_dict(config or {}).get("lifecycle") or {}).get("minimize_seconds", 4)),
        )
        updated["minimized_reproducer"] = info
        if info.get("minimized_path"):
            updated["reproducer_path"] = info["minimized_path"]
        lifecycle["minimization"] = info
        lifecycle["minimized_at"] = now_iso()
        updated["lifecycle"] = lifecycle
        return updated
    # Auto/variant PoCs: the minimal reproducer descriptor is the matched variant.
    measurement = updated.get("measurement") or {}
    variant = measurement.get("variant")
    matched = measurement.get("matched")
    descriptor = {
        "kind": "variant",
        "variant": variant,
        "function": measurement.get("function"),
        "matched": matched,
        "returncode": updated.get("returncode"),
        "seed_path": (updated.get("seed") or {}).get("seed_path"),
    }
    seed_dir = Path(str(updated.get("harness_path") or ".")).parent / "minimized"
    seed_dir.mkdir(parents=True, exist_ok=True)
    out = seed_dir / f"{updated.get('id') or 'poc'}.json"
    out.write_text(json.dumps(descriptor, indent=2) + "\n", encoding="utf-8")
    lifecycle["minimization"] = {
        "tool": "variant-descriptor",
        "minimized": bool(variant is not None),
        "minimized_path": str(out),
        "descriptor": descriptor,
    }
    lifecycle["minimized_at"] = now_iso()
    updated["lifecycle"] = lifecycle
    updated["minimized_reproducer"] = lifecycle["minimization"]
    return updated


def rerun_poc_validation(
    poc: dict[str, Any],
    cluster: dict[str, Any],
    *,
    target_root: str,
    config: dict[str, Any],
    run_id: str,
    findings: list[dict[str, Any]] | None = None,
    compile_meta: dict[str, Any] | None = None,
    actor: str = "pipeline",
) -> dict[str, Any]:
    """Recompile/re-run an existing PoC artifact (and possibly edited harness)."""
    if compile_meta is not None and isinstance(config, dict):
        config = {**config, "_poc_compile_meta": compile_meta}
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("timeout", 60))
    success_regex = poc_cfg.get("success_regex") or "AddressSanitizer|ERROR: "
    harness_path = Path(str(poc.get("harness_path") or ""))
    values = {
        "target": str(target_root),
        "run_dir": str(Path(harness_path).parent.parent) if harness_path.parent.name == "pocs" else "",
        "entry": (cluster.get("entries") or [""])[0],
        "function": (cluster.get("functions") or [""])[0],
        "field": (cluster.get("fields") or [""])[0],
        "file": (cluster.get("files") or [""])[0],
        "cluster": cluster.get("id") or poc.get("cluster_id") or "",
        "run_id": run_id,
        "harness": str(harness_path),
        "binary": str(harness_path.with_suffix("")) if str(harness_path) else "",
    }
    updated = dict(poc)
    updated["created_at"] = updated.get("created_at") or now_iso()
    updated["rerun_at"] = now_iso()
    command_template = poc.get("command_template")
    command = _substitute(command_template, values) if command_template else None
    if command:
        try:
            rerun_env = dict(os.environ)
            shim_info = _prepare_shim(config, values)
            if shim_info.get("so_path"):
                prev = rerun_env.get("LD_PRELOAD") or ""
                rerun_env["LD_PRELOAD"] = str(shim_info["so_path"]) + (":" + prev if prev else "")
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(target_root),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=rerun_env,
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            match = re.search(success_regex, combined, re.IGNORECASE)
            updated.update(
                {
                    "command": command,
                    "returncode": proc.returncode,
                    "output_excerpt": combined[-4000:],
                    "measurement": {
                        "returncode": proc.returncode,
                        "success_regex": success_regex,
                        "matched": match.group(0) if match else None,
                        "command": command,
                        "rerun": True,
                    },
                    "status": "confirmed" if match else ("rejected" if proc.returncode == 0 else "error"),
                    "validated": bool(match),
                }
            )
            return _record_rerun(updated, poc, actor=actor)
        except Exception as exc:
            updated.update({"status": "error", "validated": False, "output_excerpt": str(exc)})
            return _record_rerun(updated, poc, actor=actor)
    if not harness_path.is_file():
        updated.update(
            {
                "status": "error",
                "validated": False,
                "note": f"harness file not found: {harness_path}",
                "rerun_at": now_iso(),
            }
        )
        return _record_rerun(updated, poc, actor=actor)
    include_files = list(poc.get("include_files") or [])
    functions = list(poc.get("harness_functions") or [])
    if not functions and poc.get("harness_function"):
        functions = [poc["harness_function"]]
    auto = _auto_validate(
        harness_path,
        cluster=cluster,
        poc_id=str(poc.get("id") or f"poc-{cluster.get('id')}"),
        target_root=str(target_root),
        config=config,
        run_id=run_id,
        values=values,
        success_regex=success_regex,
        function_names=functions or ["target"],
        include_files=include_files or None,
    )
    updated.update(auto)
    if (updated.get("measurement") or {}).get("compile") is not None:
        compile_info = updated["measurement"].get("compile") or {}
        # Surface resolved flags source without bloating attempts.
        if compile_info.get("compile_flags_source"):
            updated["compile_flags_source"] = compile_info.get("compile_flags_source")
    return _record_rerun(updated, poc, actor=actor)
