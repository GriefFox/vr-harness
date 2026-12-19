from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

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
        call_target = func_name
        if func_name == "main":
            fn_file = str(fn.get("file") or "")
            candidate_path = target_root / fn_file if fn_file else None
            if candidate_path in aliases:
                call_target = aliases[candidate_path]
            elif include_files:
                call_target = aliases.get(include_files[0], call_target)
        lines.append(
            f'    fprintf(stderr, "[poc] cluster {cluster["id"]} fn={func_name} variant=%d\\n", vr_variant);'
        )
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
    }


def _find_compiler(config: dict[str, Any]) -> str | None:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    configured = poc_cfg.get("cc") or os.environ.get("CC")
    if configured:
        return str(configured)
    for name in ("gcc", "clang", "cc"):
        path = shutil.which(name)
        if path:
            return path
    return None


def _compile_synthesized(
    harness_path: Path,
    binary_path: Path,
    *,
    target_root: str,
    config: dict[str, Any],
    values: dict[str, str],
) -> dict[str, Any]:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("compile_timeout", 30))
    template = poc_cfg.get("harness_compile_command")
    if template:
        command = _substitute(str(template), values)
        shell = True
        cmd_display: Any = command
    else:
        cc = _find_compiler(config)
        if not cc:
            return {
                "success": False,
                "command": None,
                "returncode": None,
                "output_excerpt": "",
                "error": "no C compiler found (set poc.cc or CC)",
                "binary": str(binary_path),
            }
        flags = poc_cfg.get("cflags")
        if not isinstance(flags, list) or not flags:
            flags = ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"]
        flags = [str(f) for f in flags]
        include_dirs: list[str] = [str(target_root)]
        for item in poc_cfg.get("harness_include_dirs") or []:
            include_dirs.append(_substitute(str(item), values))
        if poc_cfg.get("harness_auto_includes", True):
            try:
                from .clang_frontend import discover_include_dirs

                for inc_dir in discover_include_dirs(Path(target_root), config):
                    s = str(inc_dir)
                    if s not in include_dirs:
                        include_dirs.append(s)
            except Exception:
                pass
        sources: list[str] = []
        for item in poc_cfg.get("harness_sources") or []:
            expanded = _substitute(str(item), values)
            for token in shlex.split(expanded):
                p = Path(token)
                if not p.is_absolute():
                    p = Path(target_root) / p
                sources.append(str(p))
        cmd = [cc, *flags]
        for inc in include_dirs:
            cmd.extend(["-I", inc])
        cmd.append(str(harness_path))
        cmd.extend(sources)
        cmd.extend(["-o", str(binary_path)])
        shell = False
        cmd_display = " ".join(shlex.quote(str(c)) for c in cmd)
    try:
        proc = subprocess.run(
            cmd_display if shell else cmd,
            shell=shell,
            cwd=str(target_root),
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
        }
    except Exception as exc:
        return {
            "success": False,
            "command": cmd_display,
            "returncode": None,
            "output_excerpt": str(exc),
            "binary": str(binary_path),
        }
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return {
        "success": proc.returncode == 0 and binary_path.exists(),
        "command": cmd_display,
        "returncode": proc.returncode,
        "output_excerpt": combined[-4000:],
        "binary": str(binary_path),
    }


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
) -> dict[str, Any]:
    poc_cfg = config.get("poc", {}) if isinstance(config, dict) else {}
    timeout = float(poc_cfg.get("timeout", 60))
    binary_path = harness_path.with_suffix("")
    compile_info = _compile_synthesized(
        harness_path,
        binary_path,
        target_root=target_root,
        config=config,
        values=values,
    )
    if not compile_info.get("success"):
        return {
            "status": "planned",
            "validated": False,
            "returncode": compile_info.get("returncode"),
            "output_excerpt": compile_info.get("output_excerpt") or compile_info.get("error") or "",
            "measurement": {"compile": compile_info},
            "note": "Synthesized harness did not compile; fix includes/flags or set poc.harness_compile_command.",
        }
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
    variants: list[tuple[int, int, str]] = []
    for fn_idx, fname in enumerate(function_names):
        for v in scalar_variants:
            variants.append((fn_idx * 10 + v, v, fname))
    attempts: list[dict[str, Any]] = []
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
    matched_attempt: dict[str, Any] | None = None
    last_output = ""
    last_rc: int | None = None
    run_command = ""
    try:
        for code, variant, fname in variants:
            cmd = [str(binary_path), str(code)]
            run_command = " ".join(shlex.quote(c) for c in cmd)
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(target_root),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
                combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                match = re.search(success_regex, combined, re.IGNORECASE)
                attempt = {
                    "variant": code,
                    "scalar_variant": variant,
                    "function": fname,
                    "returncode": proc.returncode,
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
    finally:
        try:
            binary_path.unlink(missing_ok=True)
        except OSError:
            pass
    command_full = f"{compile_info.get('command')} && {run_command}" if run_command else compile_info.get("command")
    measurement: dict[str, Any] = {
        "auto_harness": True,
        "returncode": last_rc,
        "success_regex": success_regex,
        "matched": matched_attempt.get("matched") if matched_attempt else None,
        "variant": matched_attempt.get("variant") if matched_attempt else None,
        "function": matched_attempt.get("function") if matched_attempt else None,
        "attempts": attempts,
        "compile": compile_info,
        "command": command_full,
    }
    if matched_attempt:
        return {
            "status": "confirmed",
            "validated": True,
            "command": command_full,
            "returncode": last_rc,
            "output_excerpt": (matched_attempt.get("output_excerpt") or last_output)[-4000:],
            "measurement": measurement,
        }
    status = "error" if any(a.get("returncode") not in (0, None) or a.get("timeout") for a in attempts) else "rejected"
    return {
        "status": status,
        "validated": False,
        "command": command_full,
        "returncode": last_rc,
        "output_excerpt": last_output[-4000:],
        "measurement": measurement,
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
) -> dict[str, Any]:
    """Generate a harness for the cluster and validate via command or auto-execution."""
    poc_id = f"poc-{cluster['id']}"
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
    harness_path = pocs_dir / f"{poc_id}.c"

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
        "harness_function": synth.get("function") if synth else None,
        "harness_functions": synth.get("functions") if synth else [],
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
        )
        artefact.update(auto)
        return artefact

    if not command:
        artefact["note"] = (
            "No poc command configured for this cluster; generated harness skeleton only. "
            "Set poc.commands[<function|field|entry|cluster>] or poc.default_command."
        )
        return artefact

    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=str(target_root),
            capture_output=True,
            text=True,
            timeout=timeout,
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
    artefact["returncode"] = proc.returncode
    artefact["output_excerpt"] = combined[-4000:]
    match = re.search(success_regex, combined, re.IGNORECASE)
    artefact["measurement"] = {
        "returncode": proc.returncode,
        "success_regex": success_regex,
        "matched": match.group(0) if match else None,
        "output_bytes": len(combined.encode("utf-8", errors="replace")),
        "command": command,
    }
    if match:
        artefact["status"] = "confirmed"
        artefact["validated"] = True
    elif proc.returncode == 0:
        artefact["status"] = "rejected"
    else:
        artefact["status"] = "error"
    return artefact
