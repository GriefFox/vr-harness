"""Bounded fuzzing integration (libFuzzer / AFL++) with crash triage.

Generates per-entry-point harnesses, runs short bounded campaigns, stores
corpus and crash inputs in the run directory, deduplicates crashes by
sanitizer signature, minimizes reproducers and feeds crashes back into the
run as PoC artifacts/evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .graph import is_cpp_path
from .poc import (
    _base_and_stars,
    _clean_type,
    _param_types_from_signature,
    _substitute,
)
from .trace import analyze_trace
from .util import now_iso

ENTRY_NAME_RE = re.compile(
    r"(handler|parse|read|recv|receive|process|decode|dispatch|packet|request|"
    r"message|frame|input|copy|load|open|connect|update|build|send|handle)",
    re.IGNORECASE,
)
LENGTH_NAME_RE = re.compile(
    r"(^|_)(len|length|size|count|num|n|cap|capacity|offset|bytes|buflen|bufsize)(_|$)",
    re.IGNORECASE,
)
BYTE_PTR_BASES = {
    "char", "signed char", "unsigned char", "uint8_t", "int8_t", "void", "byte", "BYTE",
}


def _fuzz_cfg(config: dict[str, Any] | None) -> dict[str, Any]:
    cfg = (config or {}).get("fuzz") if isinstance(config, dict) else {}
    return cfg if isinstance(cfg, dict) else {}


def _entry_score(fn: dict[str, Any]) -> int:
    name = str(fn.get("name") or "")
    params = fn.get("params") or []
    score = 0
    if ENTRY_NAME_RE.search(name):
        score += 4
    if name == "main":
        score += 3
    if not fn.get("is_static"):
        score += 1
    if params:
        score += 2
    return score


def select_entry_points(
    graph: Any,
    config: dict[str, Any] | None = None,
    *,
    entries: list[str] | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Pick entry candidates from the graph, favouring handlers/parsers."""
    cfg = _fuzz_cfg(config)
    max_entries = int(limit if limit is not None else cfg.get("max_entries", 4) or 4)
    max_entries = max(1, min(max_entries, 20))
    functions = graph.all_functions() if graph is not None else []
    if entries:
        wanted = set(entries)
        chosen = [
            f for f in functions
            if f.get("name") in wanted or f.get("qualname") in wanted
        ]
        for f in chosen[:max_entries]:
            f["_fuzz_entry_requested"] = True
        return chosen[:max_entries]
    ranked = sorted(
        functions,
        key=lambda f: (
            -_entry_score(f),
            f.get("file") or "",
            f.get("start_line") or 0,
        ),
    )
    out: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for fn in ranked:
        key = fn.get("qualname") or fn.get("name") or ""
        if not key or key in seen_names:
            continue
        if fn.get("name") == "main":
            # main is usable only when no better handler exists.
            continue
        out.append(fn)
        seen_names.add(key)
        if len(out) >= max_entries:
            break
    if not out:
        out = [f for f in functions if f.get("name") == "main"][:1]
    return out


TYPE_WORDS = {
    "const", "volatile", "unsigned", "signed", "struct", "union", "enum", "long",
    "short", "int", "char", "void", "float", "double", "restrict", "__restrict",
    "static", "inline", "register",
}


def _param_type_only(ptype: str, pname: str | None) -> str:
    """Strip a trailing parameter name from a signature parameter chunk."""
    t = str(ptype or "").strip()
    if not t:
        return "void *"
    if pname:
        m = re.search(
            r"(?<![A-Za-z0-9_])" + re.escape(str(pname)) + r"\s*(?:\[[^]]*\])?$", t
        )
        if m:
            stripped = t[: m.start()].strip()
            return stripped or "void *"
    # Function-pointer parameters keep their name inside the declarator; leave.
    if "(*" in t or "(*" in t.replace(" ", ""):
        return t
    # Unnamed/renamed parameter: drop a trailing identifier that is not a type word.
    m = re.match(r"^(.*?)([A-Za-z_]\w*)\s*(?:\[[^]]*\])?$", t)
    if m and m.group(1).strip() and m.group(2) not in TYPE_WORDS:
        head = m.group(1).strip()
        if head.endswith(("*", "&")) or re.search(r"\b(const|unsigned|signed|struct|union|enum|long|short)\b", head):
            after = t[m.end(1):]
            if not re.match(r"^\s*(?:\*|\[)", after):
                return head
    return t


def _arg_builder(fn: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Return (prologue lines, call argument expressions, helper notes)."""
    params = list(fn.get("params") or [])
    types = _param_types_from_signature(str(fn.get("signature") or ""))
    if len(types) < len(params):
        types.extend(["void *"] * (len(params) - len(types)))
    types = [
        _param_type_only(t, params[i] if i < len(params) else None)
        for i, t in enumerate(types[: len(params)])
    ]
    prologue = [
        "    static unsigned char vr_aux[65536];",
        "    memset(vr_aux, 0, sizeof(vr_aux));",
    ]
    args: list[str] = []
    data_used = False
    size_used = False
    for i, (pname, ptype) in enumerate(zip(params, types)):
        name = pname if re.match(r"^[A-Za-z_]\w*$", str(pname)) else f"arg{i}"
        cleaned = _clean_type(ptype)
        base, stars = _base_and_stars(cleaned)
        base_l = base.lower()
        lname = str(name).lower()
        if "(*" in cleaned:
            args.append("NULL")
            continue
        if stars == 0:
            if LENGTH_NAME_RE.search(lname) and data_used and not size_used:
                args.append(f"({cleaned})Size")
                size_used = True
            elif base_l in ("float", "double"):
                args.append("0.0")
            elif base_l in ("void", ""):
                args.append("0")
            elif base_l.startswith(("struct ", "union ")) or base_l.endswith("_t"):
                args.append(f"({cleaned}){{0}}")
            else:
                args.append(f"({cleaned})0")
            continue
        # Pointer parameters.
        if stars >= 1 and base_l in BYTE_PTR_BASES and not data_used:
            if "const" in cleaned:
                args.append(f"({cleaned})Data")
            else:
                args.append(f"({cleaned})(void *)Data")
            data_used = True
            continue
        # A length parameter that appears after the data pointer and is a pointer.
        if LENGTH_NAME_RE.search(lname) and data_used and not size_used:
            prologue.append(f"    size_t vr_len_{i} = Size;")
            args.append(f"({cleaned})&vr_len_{i}")
            size_used = True
            continue
        args.append(f"({cleaned})vr_aux")
    return prologue, args, []


def generate_fuzz_harness(
    fn: dict[str, Any],
    *,
    target_root: str,
    engine: str = "libfuzzer",
    out_path: str | Path,
) -> dict[str, Any]:
    """Write a libFuzzer or AFL++ harness for one function."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    file_rel = str(fn.get("file") or "")
    source = (Path(target_root) / file_rel).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"entry source not found: {source}")
    cpp = is_cpp_path(file_rel) or fn.get("language") == "cpp"
    func_name = str(fn.get("name") or "")
    qualname = str(fn.get("qualname") or func_name)
    params = list(fn.get("params") or [])
    prologue, args, _ = _arg_builder(fn)
    call_target = qualname if "::" in qualname else func_name
    if func_name == "main":
        call_target = "vr_target_main"

    lines: list[str] = []
    lines.append("/*")
    lines.append(f" * Auto-generated {engine} fuzz harness for {qualname} ({file_rel}).")
    lines.append(" * Generated by vr-harness; bounded local fuzzing only.")
    lines.append(" */")
    if cpp:
        lines.append("#include <cstdint>")
        lines.append("#include <cstddef>")
        lines.append("#include <cstring>")
        lines.append("#include <cstdio>")
        lines.append("#include <cstdlib>")
    else:
        lines.append("#include <stdint.h>")
        lines.append("#include <stddef.h>")
        lines.append("#include <stdio.h>")
        lines.append("#include <stdlib.h>")
        lines.append("#include <string.h>")
    lines.append("")
    lines.append("#define main vr_target_main")
    lines.append(f'#include "{str(source).replace(chr(92), "/")}"')
    lines.append("#undef main")
    lines.append("")
    lines.append("static void vr_fuzz_call(const uint8_t *Data, size_t Size)")
    lines.append("{")
    for line in prologue:
        lines.append(line)
    lines.append("    (void)Data; (void)Size; (void)vr_aux;")
    if cpp and "::" in call_target:
        lines.append(f"    {call_target}({', '.join(args)});")
    else:
        lines.append(f"    {call_target}({', '.join(args)});")
    lines.append("}")
    lines.append("")
    if engine == "afl":
        lines.append("int main(int argc, char **argv)")
        lines.append("{")
        lines.append("    static uint8_t Data[65536];")
        lines.append("    size_t Size = 0;")
        lines.append('    FILE *fp = argc > 1 ? fopen(argv[1], "rb") : stdin;')
        lines.append("    if (!fp) return 0;")
        lines.append("    Size = fread(Data, 1, sizeof(Data), fp);")
        lines.append("    if (fp != stdin) fclose(fp);")
        lines.append("    vr_fuzz_call(Data, Size);")
        lines.append("    return 0;")
        lines.append("}")
    else:
        if cpp:
            lines.append('extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)')
        else:
            lines.append("int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)")
        lines.append("{")
        lines.append("    if (Size > 65536) return 0;")
        lines.append("    vr_fuzz_call(Data, Size);")
        lines.append("    return 0;")
        lines.append("}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "path": str(out),
        "engine": engine,
        "function": func_name,
        "qualname": qualname,
        "file": file_rel,
        "language": "cpp" if cpp else "c",
        "params": params,
        "call_args": args,
    }


def _compiler_for(engine: str, config: dict[str, Any], cpp: bool) -> tuple[str | None, list[str]]:
    fuzz_cfg = _fuzz_cfg(config)
    poc_cfg = (config or {}).get("poc") if isinstance(config, dict) else {}
    poc_cfg = poc_cfg if isinstance(poc_cfg, dict) else {}
    if engine == "libfuzzer":
        cc = fuzz_cfg.get("compiler") or poc_cfg.get("cxx" if cpp else "cc")
        if cc:
            return str(cc), []
        for name in (("clang++", "g++") if cpp else ("clang", "gcc")):
            path = shutil.which(name)
            if path:
                return path, ["-fsanitize=fuzzer,address"]
        return None, []
    # AFL++ engine.
    cc = fuzz_cfg.get("afl_compiler") or shutil.which("afl-clang-fast" if not cpp else "afl-clang-fast++")
    if not cc:
        cc = shutil.which("afl-gcc" if not cpp else "afl-g++")
    if cc:
        return str(cc), ["-fsanitize=address"] if fuzz_cfg.get("afl_asan", True) else []
    cc = shutil.which("clang++" if cpp else "clang") or shutil.which("g++" if cpp else "gcc")
    return (str(cc), ["-fsanitize=address"]) if cc else (None, [])


def build_fuzz_harness(
    harness: dict[str, Any],
    binary_path: str | Path,
    *,
    target_root: str,
    config: dict[str, Any],
    timeout: float = 60.0,
) -> dict[str, Any]:
    engine = str(harness.get("engine") or "libfuzzer")
    cpp = harness.get("language") == "cpp"
    cc, extra = _compiler_for(engine, config, cpp)
    if not cc:
        return {"success": False, "error": f"no compiler available for {engine}", "binary": str(binary_path)}
    fuzz_cfg = _fuzz_cfg(config)
    flags = ["-g", "-O0", "-fno-omit-frame-pointer", *extra]
    for flag in fuzz_cfg.get("cflags") or []:
        if str(flag) not in flags:
            flags.append(str(flag))
    # Reuse compile_commands flags where available for target headers/defines.
    try:
        from .clang_frontend import compile_flags_for_source

        target_info = compile_flags_for_source(
            target_root,
            harness.get("file"),
            config,
            compile_meta=config.get("_poc_compile_meta") if isinstance(config, dict) else None,
        )
        for flag in target_info.get("flags") or []:
            if flag not in flags:
                flags.append(flag)
    except Exception:
        pass
    inc_dirs = [str(Path(target_root).resolve())]
    extra_stub = fuzz_cfg.get("stub_dir")
    if extra_stub:
        inc_dirs.append(str(Path(str(extra_stub)).expanduser()))
    for flag in fuzz_cfg.get("include_dirs") or []:
        inc_dirs.append(str(Path(str(flag)).expanduser()))
    cmd = [cc, *flags]
    for inc in inc_dirs:
        cmd.extend(["-I", inc])
    cmd.extend([str(harness["path"]), "-o", str(binary_path)])
    display = " ".join(shlex.quote(str(c)) for c in cmd)
    try:
        proc = subprocess.run(
            cmd, cwd=str(target_root), capture_output=True, text=True, timeout=timeout
        )
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return {
            "success": proc.returncode == 0 and Path(binary_path).is_file(),
            "command": display,
            "returncode": proc.returncode,
            "output_excerpt": combined[-4000:],
            "binary": str(binary_path),
            "engine": engine,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "success": False,
            "command": display,
            "returncode": None,
            "output_excerpt": f"compile timeout after {timeout}s: {exc}",
            "binary": str(binary_path),
            "engine": engine,
        }
    except Exception as exc:
        return {
            "success": False,
            "command": display,
            "returncode": None,
            "output_excerpt": str(exc),
            "binary": str(binary_path),
            "engine": engine,
        }


def _sanitizer_env() -> dict[str, str]:
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = (
        env.get("ASAN_OPTIONS")
        or "detect_leaks=0:abort_on_error=0:symbolize=1:print_stacktrace=1"
    )
    env["AFL_SKIP_CPUFREQ"] = "1"
    env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
    env["AFL_SKIP_CPUFREQ"] = "1"
    return env


def crash_signature(text: str, parsed: dict[str, Any] | None = None) -> str:
    """Stable dedup signature from sanitizer kind + top frame."""
    parsed = parsed or {}
    asan = parsed.get("asan") or parsed.get("sanitizer") or {}
    kind = str(asan.get("kind") or "")
    frames = asan.get("frames") or []
    top = ""
    if frames:
        def _interesting(frame: dict[str, Any]) -> bool:
            fn_name = str(frame.get("function") or "")
            return not (
                fn_name.startswith(("__asan_", "__interceptor", "LLVMFuzzer", "vr_fuzz_call"))
                or fn_name in ("memcpy", "memmove", "strcpy")
            )
        chosen = next((f for f in frames if _interesting(f)), frames[0])
        top = f"{chosen.get('function') or '?'}@{chosen.get('file') or '?'}:{chosen.get('line') or '?'}"
    if kind:
        return f"{kind}:{top}" if top else kind
    for line in (text or "").splitlines():
        if "ERROR:" in line or "runtime error:" in line or "SUMMARY:" in line:
            norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", line.strip())
            norm = re.sub(r"pid=\d+|tid=\d+", "pid=N", norm)
            return norm[:240]
    norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", (text or "")[:400])
    return "crash:" + hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()[:12]


def _reproduces(binary: str, input_path: Path, signature: str, *, engine: str, timeout: float = 5.0) -> tuple[bool, str, int | None]:
    cmd = [binary]
    if engine == "libfuzzer":
        cmd.extend(["-runs=1"])
    cmd.append(str(input_path))
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=_sanitizer_env()
        )
        text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        parsed = analyze_trace(text)
        sig = crash_signature(text, parsed)
        hit = bool(parsed.get("asan")) or "ERROR:" in text or "runtime error:" in text
        return hit and (not signature or sig == signature), text, proc.returncode
    except subprocess.TimeoutExpired:
        return False, "timeout", None
    except Exception:
        return False, "", None


def delta_minimize_bytes(data: bytes, predicate: Any, *, max_rounds: int = 200, budget_seconds: float = 8.0) -> tuple[bytes, int]:
    """Generic bounded delta-debugging byte minimizer using a crash predicate."""
    started = time.time()
    current = data
    calls = 0
    if not current:
        return current, calls
    chunk = max(1, len(current) // 2)
    while chunk >= 1 and time.time() - started < budget_seconds and calls < max_rounds:
        changed = False
        i = 0
        while i < len(current) and time.time() - started < budget_seconds and calls < max_rounds:
            candidate = current[:i] + current[i + chunk :]
            if candidate and len(candidate) < len(current):
                calls += 1
                if predicate(candidate):
                    current = candidate
                    changed = True
                    continue
            i += chunk
        if not changed:
            chunk //= 2
    return current, calls


def minimize_crash(
    binary: str,
    artifact: Path,
    *,
    signature: str,
    engine: str,
    out_path: Path,
    max_seconds: float = 5.0,
) -> dict[str, Any]:
    """Minimize a reproducer via libFuzzer minimization or bounded delta debugging."""
    original = artifact.read_bytes() if artifact.is_file() else b""
    info: dict[str, Any] = {
        "original_path": str(artifact),
        "original_size": len(original),
        "tool": None,
        "minimized": False,
        "minimized_path": None,
        "minimized_size": None,
        "attempts": 0,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if engine == "libfuzzer":
        try:
            cmd = [
                binary,
                "-minimize_crash=1",
                "-max_total_time=5",
                f"-exact_artifact_path={out_path}",
                str(artifact),
            ]
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=max(6.0, max_seconds + 2),
                env=_sanitizer_env(),
            )
            if out_path.is_file() and 0 < out_path.stat().st_size <= len(original):
                info.update({
                    "tool": "libfuzzer-minimize_crash",
                    "minimized": True,
                    "minimized_path": str(out_path),
                    "minimized_size": out_path.stat().st_size,
                    "output_excerpt": ((proc.stdout or "") + proc.stderr)[-1000:],
                })
                return info
        except Exception:
            pass
    # Generic delta debugging fallback.
    work = artifact
    if not work.is_file():
        return info

    def predicate(candidate: bytes) -> bool:
        tmp = out_path.with_suffix(".tmp")
        tmp.write_bytes(candidate)
        ok, _text, _rc = _reproduces(binary, tmp, signature, engine=engine, timeout=3.0)
        try:
            tmp.unlink()
        except OSError:
            pass
        return ok

    minimized, calls = delta_minimize_bytes(original, predicate, budget_seconds=max_seconds)
    info["attempts"] = calls
    if minimized and len(minimized) < len(original):
        out_path.write_bytes(minimized)
        info.update({
            "tool": "delta-debugging",
            "minimized": True,
            "minimized_path": str(out_path),
            "minimized_size": len(minimized),
        })
    else:
        out_path.write_bytes(original)
        info.update({"tool": "delta-debugging", "minimized_path": str(out_path), "minimized_size": len(original)})
    return info


def _run_libfuzzer(
    binary: str,
    entry_dir: Path,
    corpus_dir: Path,
    artifact_dir: Path,
    *,
    max_seconds: int,
    max_len: int,
    timeout: float,
) -> dict[str, Any]:
    cmd = [
        binary,
        str(corpus_dir),
        f"-max_total_time={max_seconds}",
        f"-max_len={max_len}",
        f"-timeout=3",
        f"-artifact_prefix={artifact_dir}/",
        "-print_final_stats=1",
    ]
    started = time.time()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=_sanitizer_env()
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        rc = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        out = f"campaign timeout after {timeout}s: {exc}"
        rc = None
        timed_out = True
    artifacts = sorted(
        str(p) for p in artifact_dir.glob("*")
        if p.is_file() and p.name.startswith(("crash-", "timeout-", "oom-", "leak-", "slow-unit-"))
    )
    return {
        "command": " ".join(shlex.quote(c) for c in cmd),
        "returncode": rc,
        "timed_out": timed_out,
        "duration_ms": int((time.time() - started) * 1000),
        "output_excerpt": out[-4000:],
        "artifacts": artifacts,
    }


def _run_afl(
    binary: str,
    corpus_dir: Path,
    afl_out: Path,
    *,
    max_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    cmd = [
        "afl-fuzz",
        "-i",
        str(corpus_dir),
        "-o",
        str(afl_out),
        "-V",
        str(max_seconds),
        "--",
        binary,
        "@@",
    ]
    started = time.time()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=_sanitizer_env()
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        rc = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        out = f"campaign timeout after {timeout}s: {exc}"
        rc = None
        timed_out = True
    artifacts: list[str] = []
    crashes_dir = afl_out / "default" / "crashes"
    if not crashes_dir.is_dir():
        crashes_dir = afl_out / "crashes"
    if crashes_dir.is_dir():
        artifacts = sorted(
            str(p) for p in crashes_dir.iterdir()
            if p.is_file() and not p.name.startswith("README")
        )
    return {
        "command": " ".join(shlex.quote(c) for c in cmd),
        "returncode": rc,
        "timed_out": timed_out,
        "duration_ms": int((time.time() - started) * 1000),
        "output_excerpt": out[-4000:],
        "artifacts": artifacts,
    }


def run_fuzz_campaign(
    target_root: str | Path,
    config: dict[str, Any],
    *,
    run_dir: str | Path,
    graph: Any = None,
    entries: list[str] | None = None,
    engine: str | None = None,
    max_seconds: int | None = None,
) -> dict[str, Any]:
    """Generate harnesses and run a bounded fuzzing campaign per entry point."""
    target = Path(target_root).expanduser().resolve()
    run_root = Path(run_dir).expanduser().resolve()
    fuzz_root = run_root / "fuzz"
    fuzz_root.mkdir(parents=True, exist_ok=True)
    fuzz_cfg = _fuzz_cfg(config)
    engine_req = str(engine or fuzz_cfg.get("engine") or "auto").lower()
    seconds = int(
        max_seconds if max_seconds is not None else fuzz_cfg.get("max_seconds", 10) or 10
    )
    seconds = max(1, min(seconds, 300))
    max_len = int(fuzz_cfg.get("max_len", 4096) or 4096)
    timeout = float(fuzz_cfg.get("campaign_timeout", seconds + 25))
    selected = select_entry_points(graph, config, entries=entries)
    seeds_cfg = fuzz_cfg.get("seeds") or []
    seeds = [b"0", b"\x00", b"A" * 16, b"AAAA", b"token", b"urb"]
    for item in seeds_cfg:
        if isinstance(item, str):
            seeds.append(item.encode("utf-8", "replace"))
    report: dict[str, Any] = {
        "root": str(fuzz_root),
        "target": str(target),
        "requested_engine": engine_req,
        "engine": None,
        "max_seconds": seconds,
        "max_len": max_len,
        "entries": [],
        "crashes": [],
        "unique_crashes": 0,
        "duplicate_crashes": 0,
        "started_at": now_iso(),
    }
    if not selected:
        report["error"] = "no entry points found in graph"
        report["finished_at"] = now_iso()
        return report
    clang_path = shutil.which("clang")
    for fn in selected:
        entry_name = str(fn.get("qualname") or fn.get("name") or f"fn{fn.get('id')}")
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", entry_name).strip("_") or "entry"
        entry_dir = fuzz_root / "entries" / safe
        entry_dir.mkdir(parents=True, exist_ok=True)
        entry_report: dict[str, Any] = {
            "entry": entry_name,
            "function": fn.get("name"),
            "file": fn.get("file"),
            "dir": str(entry_dir),
            "engines": {},
            "crashes": [],
        }
        # Decide engine (auto prefers libFuzzer when clang is available).
        engine_use = engine_req
        if engine_use in ("auto", "libfuzzer"):
            if not clang_path:
                engine_use = "afl" if shutil.which("afl-fuzz") else "libfuzzer"
            else:
                engine_use = "libfuzzer"
        if engine_use == "afl" and not (shutil.which("afl-fuzz") and (
            shutil.which("afl-clang-fast") or shutil.which("afl-gcc")
        )):
            entry_report["note"] = "AFL++ not available; falling back to libFuzzer"
            engine_use = "libfuzzer"
        report["engine"] = engine_use
        # Generate and build harness.
        harness_path = entry_dir / ("harness_fuzzer.cpp" if is_cpp_path(str(fn.get("file") or "")) else "harness_fuzzer.c")
        afl_harness = entry_dir / ("harness_afl.cpp" if is_cpp_path(str(fn.get("file") or "")) else "harness_afl.c")
        try:
            harness = generate_fuzz_harness(fn, target_root=str(target), engine="libfuzzer", out_path=harness_path)
            generate_fuzz_harness(fn, target_root=str(target), engine="afl", out_path=afl_harness)
        except Exception as exc:
            entry_report["error"] = f"harness generation failed: {exc}"
            report["entries"].append(entry_report)
            continue
        build_harness = harness if engine_use == "libfuzzer" else {
            **generate_fuzz_harness(fn, target_root=str(target), engine="afl", out_path=afl_harness)
        }
        binary = entry_dir / f"fuzz_{engine_use}"
        build_info = build_fuzz_harness(
            build_harness, binary, target_root=str(target), config=config, timeout=60.0
        )
        entry_report["engines"][engine_use] = {
            "harness": build_harness["path"],
            "binary": str(binary),
            "build": build_info,
        }
        if not build_info.get("success"):
            # If libFuzzer build failed in auto mode, try AFL when available.
            if engine_req == "auto" and engine_use == "libfuzzer" and shutil.which("afl-fuzz"):
                alt_engine = "afl"
                alt_bin = entry_dir / "fuzz_afl"
                alt_info = build_fuzz_harness(
                    {**generate_fuzz_harness(fn, target_root=str(target), engine="afl", out_path=afl_harness)},
                    alt_bin, target_root=str(target), config=config, timeout=60.0,
                )
                entry_report["engines"][alt_engine] = {
                    "harness": str(afl_harness),
                    "binary": str(alt_bin),
                    "build": alt_info,
                }
                if alt_info.get("success"):
                    engine_use = alt_engine
                    binary = alt_bin
                    build_info = alt_info
                else:
                    report["entries"].append(entry_report)
                    continue
            else:
                report["entries"].append(entry_report)
                continue
        corpus_dir = entry_dir / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        for idx, seed in enumerate(seeds):
            (corpus_dir / f"seed_{idx:02d}").write_bytes(seed)
        artifact_dir = entry_dir / "artifacts"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        if engine_use == "libfuzzer":
            camp = _run_libfuzzer(
                str(binary), entry_dir, corpus_dir, artifact_dir,
                max_seconds=seconds, max_len=max_len, timeout=timeout,
            )
        else:
            camp = _run_afl(
                str(binary), corpus_dir, entry_dir / "afl_out",
                max_seconds=seconds, timeout=timeout,
            )
        entry_report["campaign"] = camp
        # Triage/dedup crashes.
        seen: dict[str, dict[str, Any]] = {}
        for art in camp.get("artifacts") or []:
            art_path = Path(art)
            try:
                raw = art_path.read_bytes()
            except OSError:
                continue
            text = _reproduces(str(binary), art_path, "", engine=engine_use)[1] if engine_use else ""
            parsed = analyze_trace(text)
            sig = crash_signature(text, parsed)
            crash_id = hashlib.sha1(f"{entry_name}:{sig}".encode("utf-8", "replace")).hexdigest()[:10]
            if sig in seen:
                seen[sig]["duplicates"] += 1
                seen[sig].setdefault("duplicate_paths", []).append(str(art_path))
                report["duplicate_crashes"] += 1
                continue
            saved = entry_dir / "crashes" / crash_id
            saved.mkdir(parents=True, exist_ok=True)
            original_copy = saved / "reproducer.bin"
            original_copy.write_bytes(raw)
            minim_info = None
            minimized_path = saved / "minimized.bin"
            if bool(fuzz_cfg.get("minimize", True)):
                minim_info = minimize_crash(
                    str(binary), original_copy,
                    signature=sig, engine=engine_use,
                    out_path=minimized_path,
                    max_seconds=float(fuzz_cfg.get("minimize_seconds", 5)),
                )
            crash = {
                "id": f"crash-{crash_id}",
                "entry": entry_name,
                "function": fn.get("name"),
                "file": fn.get("file"),
                "signature": sig,
                "engine": engine_use,
                "harness_path": build_harness["path"],
                "binary": str(binary),
                "artifact_path": str(art_path),
                "reproducer_path": str(original_copy),
                "minimized_path": (minim_info or {}).get("minimized_path") or str(original_copy),
                "minimized": bool((minim_info or {}).get("minimized")),
                "size": len(raw),
                "minimized_size": (minim_info or {}).get("minimized_size") or len(raw),
                "minimization": minim_info,
                "duplicates": 1,
                "duplicate_paths": [],
                "sanitizer_trace": parsed if (parsed.get("asan") or parsed.get("gdb") or parsed.get("leaks")) else None,
                "sanitizer_findings": parsed.get("sanitizer_findings") or [],
                "output_excerpt": text[-4000:],
                "found_at": now_iso(),
            }
            seen[sig] = crash
            entry_report["crashes"].append(crash)
            report["crashes"].append(crash)
        entry_report["unique_crashes"] = len(seen)
        report["entries"].append(entry_report)
    report["unique_crashes"] = len(report["crashes"])
    report["finished_at"] = now_iso()
    (fuzz_root / "campaign.json").write_text(
        json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8"
    )
    return report


def ingest_fuzz_crashes(store: Any, run_id: str, campaign: dict[str, Any]) -> dict[str, Any]:
    """Persist a fuzz campaign summary and crash-derived PoC evidence."""
    clusters = {
        a["data"].get("id"): a["data"]
        for a in store.list_artefacts(run_id, kind="cluster")
    }
    cluster_by_function: dict[str, str] = {}
    for cid, c in clusters.items():
        for fn in c.get("functions") or []:
            cluster_by_function[str(fn)] = str(cid)
    ingested: list[dict[str, Any]] = []
    for crash in campaign.get("crashes") or []:
        fn_name = str(crash.get("function") or "")
        cluster_id = cluster_by_function.get(fn_name) or f"fuzz-{crash.get('entry')}"
        poc_id = f"fuzz-{crash.get('id')}"
        trace = crash.get("sanitizer_trace") or {}
        findings = crash.get("sanitizer_findings") or trace.get("sanitizer_findings") or []
        poc = {
            "id": poc_id,
            "cluster_id": cluster_id,
            "classification": "real" if cluster_id in clusters else "dynamic",
            "status": "confirmed",
            "validated": True,
            "harness_mode": "fuzz",
            "language": "cpp" if str(crash.get("harness_path") or "").endswith((".cpp", ".cc")) else "c",
            "harness_path": crash.get("harness_path"),
            "harness_function": fn_name,
            "harness_functions": [fn_name] if fn_name else [],
            "command": f"{crash.get('binary')} -runs=1 {crash.get('minimized_path')}",
            "returncode": crash.get("returncode"),
            "output_excerpt": crash.get("output_excerpt") or "",
            "sanitizer_trace": trace or None,
            "sanitizer_findings": findings,
            "measurement": {
                "auto_harness": True,
                "fuzz_crash": True,
                "entry": crash.get("entry"),
                "engine": crash.get("engine"),
                "signature": crash.get("signature"),
                "reproducer_path": crash.get("reproducer_path"),
                "minimized_path": crash.get("minimized_path"),
                "size": crash.get("size"),
                "minimized_size": crash.get("minimized_size"),
                "duplicates": crash.get("duplicates"),
            },
            "crash_signature": crash.get("signature"),
            "reproducer_path": crash.get("minimized_path") or crash.get("reproducer_path"),
            "fuzz": {
                "entry": crash.get("entry"),
                "engine": crash.get("engine"),
                "original_path": crash.get("reproducer_path"),
                "minimized_path": crash.get("minimized_path"),
                "duplicates": crash.get("duplicates"),
            },
            "source": "fuzz",
            "created_at": crash.get("found_at") or now_iso(),
        }
        store.put_artefact(run_id, "poc", "poc", poc_id, poc)
        # Also expose crash as a dynamic finding artefact (deduped by id).
        for idx, finding in enumerate(findings):
            fdata = dict(finding)
            fid = f"fuzz-{crash.get('id')}-{idx+1}"
            fdata.update({
                "id": fid,
                "cluster_id": cluster_id,
                "classification": "real" if cluster_id in clusters else "dynamic",
                "source": "fuzz",
                "crash_signature": crash.get("signature"),
                "poc_id": poc_id,
            })
            store.put_artefact(run_id, "poc", "finding", fid, fdata, emit_event=False)
        ingested.append({
            "poc_id": poc_id,
            "cluster_id": cluster_id,
            "signature": crash.get("signature"),
            "minimized_size": crash.get("minimized_size"),
        })
    summary = {
        "id": "fuzz",
        "engine": campaign.get("engine"),
        "entries": len(campaign.get("entries") or []),
        "unique_crashes": campaign.get("unique_crashes", 0),
        "duplicates": campaign.get("duplicate_crashes", 0),
        "ingested": ingested,
        "root": campaign.get("root"),
        "crashes": [
            {
                "id": c.get("id"),
                "entry": c.get("entry"),
                "signature": c.get("signature"),
                "minimized_path": c.get("minimized_path"),
                "minimized_size": c.get("minimized_size"),
                "duplicates": c.get("duplicates"),
            }
            for c in campaign.get("crashes") or []
        ],
        "finished_at": campaign.get("finished_at"),
    }
    store.put_artefact(run_id, "poc", "fuzz", "fuzz", summary, emit_event=False)
    return summary
