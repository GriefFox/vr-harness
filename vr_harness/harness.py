"""Harness templates, dependency stubs, preload shims and build integration.

Provides deterministic helpers to:
- detect and drive CMake/Meson/Ninja/bear/Make builds (and capture compile_commands)
- generate mock/stub headers for external dependencies
- build LD_PRELOAD / syscall interposition shims for PoC runs
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .util import now_iso

STANDARD_HEADERS = {
    "assert.h", "complex.h", "ctype.h", "errno.h", "fenv.h", "float.h", "inttypes.h",
    "iso646.h", "limits.h", "locale.h", "math.h", "setjmp.h", "signal.h", "stdalign.h",
    "stdarg.h", "stdatomic.h", "stdbool.h", "stddef.h", "stdint.h", "stdio.h", "stdlib.h",
    "stdnoreturn.h", "string.h", "tgmath.h", "threads.h", "time.h", "uchar.h", "wchar.h",
    "wctype.h", "unistd.h", "fcntl.h", "pthread.h", "dlfcn.h", "dirent.h", "poll.h",
    "sys/types.h", "sys/stat.h", "sys/socket.h", "sys/time.h", "sys/wait.h", "sys/mman.h",
    "netinet/in.h", "arpa/inet.h", "netdb.h", "getopt.h", "termios.h", "openssl/ssl.h",
    "openssl/err.h",
}
CXX_STANDARD_HEADERS = {
    "iostream", "string", "vector", "map", "unordered_map", "set", "memory", "algorithm",
    "cstdio", "cstdlib", "cstring", "cstdint", "cstddef", "functional", "fstream",
    "sstream", "thread", "mutex", "atomic", "chrono", "optional", "variant", "memory.h",
}
COMMON_SIGNATURES = {
    "read": ("ssize_t", ["int", "void *", "size_t"], ["fd", "buf", "count"]),
    "write": ("ssize_t", ["int", "const void *", "size_t"], ["fd", "buf", "count"]),
    "open": ("int", ["const char *", "int", "..."], ["pathname", "flags"]),
    "open64": ("int", ["const char *", "int", "..."], ["pathname", "flags"]),
    "close": ("int", ["int"], ["fd"]),
    "connect": ("int", ["int", "const struct sockaddr *", "socklen_t"], ["sockfd", "addr", "addrlen"]),
    "socket": ("int", ["int", "int", "int"], ["domain", "type", "protocol"]),
    "accept": ("int", ["int", "struct sockaddr *", "socklen_t *"], ["sockfd", "addr", "addrlen"]),
    "recv": ("ssize_t", ["int", "void *", "size_t", "int"], ["sockfd", "buf", "len", "flags"]),
    "send": ("ssize_t", ["int", "const void *", "size_t", "int"], ["sockfd", "buf", "len", "flags"]),
    "getenv": ("char *", ["const char *"], ["name"]),
    "system": ("int", ["const char *"], ["command"]),
    "ioctl": ("int", ["int", "unsigned long", "..."], ["fd", "request"]),
    "malloc": ("void *", ["size_t"], ["size"]),
    "calloc": ("void *", ["size_t", "size_t"], ["n", "size"]),
    "realloc": ("void *", ["void *", "size_t"], ["ptr", "size"]),
    "free": ("void", ["void *"], ["ptr"]),
    "syscall": ("long", ["long", "..."], ["number"]),
}
SYS_INCLUDE_SKIP_PREFIXES = (
    "sys/", "linux/", "asm/", "asm-generic/", "bits/", "netinet/", "arpa/", "net/",
    "openssl/", "gnutls/", "windows", "winsock", "objbase", "rpc", "X11/", "GL/",
)


def _poc_cfg(config: dict[str, Any] | None) -> dict[str, Any]:
    cfg = (config or {}).get("poc") if isinstance(config, dict) else {}
    return cfg if isinstance(cfg, dict) else {}


# --------------------------------------------------------------- build systems
def detect_build_system(target_root: str | Path) -> dict[str, Any]:
    root = Path(target_root).expanduser().resolve()
    files = {
        "cmake": root / "CMakeLists.txt",
        "meson": root / "meson.build",
        "ninja": root / "build.ninja",
        "make": root / "Makefile",
        "make_gnu": root / "GNUmakefile",
        "compile_commands": root / "compile_commands.json",
        "compile_commands_build": root / "build" / "compile_commands.json",
    }
    present = [name for name, path in files.items() if path.is_file()]
    if not present:
        # Also look one level down for build/CMakeCache.txt or *.sln/csproj.
        if (root / "build" / "CMakeCache.txt").is_file():
            present.append("cmake")
        elif any(root.glob("build.ninja")) or any(root.glob("*/build.ninja")):
            present.append("ninja")
    system = None
    if "cmake" in present:
        system = "cmake"
    elif "meson" in present:
        system = "meson"
    elif "ninja" in present:
        system = "ninja"
    elif "make" in present or "make_gnu" in present:
        system = "make"
    elif "compile_commands" in present or "compile_commands_build" in present:
        system = "compile_commands"
    available = {
        tool: bool(shutil.which(tool))
        for tool in ("cmake", "meson", "ninja", "bear", "make", "gcc", "clang")
    }
    commands: list[dict[str, Any]] = []
    if system == "cmake":
        commands = [
            {"step": "configure", "command": "cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"},
            {"step": "build", "command": "cmake --build build -j"},
        ]
    elif system == "meson":
        commands = [
            {"step": "configure", "command": "meson setup build"},
            {"step": "build", "command": "meson compile -C build"},
        ]
    elif system == "ninja":
        commands = [{"step": "build", "command": "ninja -C build"}]
    elif system == "make":
        if available.get("bear"):
            commands = [{"step": "configure", "command": "bear -- make -n || true"}, {"step": "build", "command": "make -j"}]
        else:
            commands = [{"step": "build", "command": "make -j"}]
    elif system == "compile_commands":
        commands = []
    return {
        "root": str(root),
        "system": system,
        "files_present": present,
        "tools_available": available,
        "recommended_commands": commands,
        "compile_commands": str(files["compile_commands"])
        if files["compile_commands"].is_file()
        else (str(files["compile_commands_build"]) if files["compile_commands_build"].is_file() else None),
    }


def _resolve_build_commands(
    info: dict[str, Any], config: dict[str, Any] | None
) -> list[dict[str, Any]]:
    poc_cfg = _poc_cfg(config)
    custom = poc_cfg.get("build_system") or (config or {}).get("build_system")
    if isinstance(custom, list):
        return [c if isinstance(c, dict) else {"step": "build", "command": str(c)} for c in custom]
    if isinstance(custom, dict):
        cmds: list[dict[str, Any]] = []
        if custom.get("configure"):
            cmds.append({"step": "configure", "command": str(custom["configure"])})
        if custom.get("build"):
            cmds.append({"step": "build", "command": str(custom["build"])})
        if cmds:
            return cmds
    return list(info.get("recommended_commands") or [])


def run_build_integration(
    target_root: str | Path,
    config: dict[str, Any] | None = None,
    *,
    configure: bool = True,
    build: bool = True,
    timeout: float = 300.0,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Detect and optionally run the target's build system, capturing results."""
    root = Path(target_root).expanduser().resolve()
    info = detect_build_system(root)
    steps = _resolve_build_commands(info, config)
    results: list[dict[str, Any]] = []
    env = None
    if extra_env:
        import os

        env = {**os.environ, **extra_env}
    for step in steps:
        name = str(step.get("step") or "build")
        if name == "configure" and not configure:
            continue
        if name == "build" and not build:
            continue
        command = str(step.get("command") or "")
        if not command:
            continue
        started = now_iso()
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            results.append({
                "step": name,
                "command": command,
                "returncode": proc.returncode,
                "success": proc.returncode == 0,
                "output_excerpt": out[-4000:],
                "started_at": started,
                "finished_at": now_iso(),
            })
        except subprocess.TimeoutExpired as exc:
            results.append({
                "step": name,
                "command": command,
                "returncode": None,
                "success": False,
                "timeout": True,
                "output_excerpt": f"timeout after {timeout}s: {exc}",
                "started_at": started,
                "finished_at": now_iso(),
            })
        except Exception as exc:
            results.append({
                "step": name,
                "command": command,
                "returncode": None,
                "success": False,
                "output_excerpt": str(exc),
                "started_at": started,
                "finished_at": now_iso(),
            })
        if results and not results[-1].get("success"):
            break
    after = detect_build_system(root)
    # Look for compile_commands generated in common build dirs.
    compile_commands = after.get("compile_commands")
    if not compile_commands:
        for candidate in (
            root / "build" / "compile_commands.json",
            root / "compile_commands.json",
            root / "out" / "compile_commands.json",
        ):
            if candidate.is_file():
                compile_commands = str(candidate)
                break
    return {
        "root": str(root),
        "system": info.get("system"),
        "files_present": info.get("files_present"),
        "steps": results,
        "all_succeeded": all(r.get("success") for r in results) if results else True,
        "compile_commands": compile_commands,
        "detected_after": after,
        "finished_at": now_iso(),
    }


# ------------------------------------------------------------- dependency stubs
def _compiler_for_probe() -> str | None:
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _header_available(header: str, *, cpp: bool = False, timeout: float = 3.0) -> bool:
    cc = shutil.which("clang++" if cpp else "clang") or shutil.which("g++" if cpp else "gcc") or _compiler_for_probe()
    if not cc:
        return True  # cannot verify; avoid generating noisy stubs
    try:
        proc = subprocess.run(
            [cc, "-E", "-x", "c++" if cpp else "c", "-"],
            input=f"#include <{header}>\n",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode == 0
    except Exception:
        return True


def _stub_guard(name: str) -> str:
    return "VR_STUB_" + re.sub(r"[^A-Za-z0-9]", "_", name).upper() + "_H"


def _render_stub_header(
    header: str,
    spec: Any,
    *,
    declarations: list[str] | None = None,
) -> str:
    lines = [
        f"/* Auto-generated dependency stub for {header} (vr-harness). */",
        f"#ifndef {_stub_guard(header)}",
        f"#define {_stub_guard(header)}",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <stdarg.h>",
    ]
    if isinstance(spec, str) and spec.strip():
        lines.append(spec)
    elif isinstance(spec, dict):
        for item in spec.get("includes") or []:
            lines.append(f"#include <{item}>")
        for item in spec.get("types") or []:
            lines.append(str(item))
        for item in spec.get("declarations") or []:
            lines.append(str(item))
        for item in spec.get("defines") or []:
            lines.append(f"#define {item}")
    for decl in declarations or []:
        lines.append(decl)
    lines.append(f"#endif /* {_stub_guard(header)} */")
    return "\n".join(lines) + "\n"


def discover_missing_includes(
    target_root: str | Path,
    *,
    limit: int = 40,
    probe_compiler: bool = True,
) -> dict[str, list[str]]:
    root = Path(target_root).expanduser().resolve()
    includes: dict[str, list[str]] = {}
    pat = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.MULTILINE)
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in (
            ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".in",
        ):
            continue
        # Skip huge/vendor/build directories.
        if any(part in (".git", "build", "CMakeFiles", "node_modules", ".venv") for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        for m in pat.finditer(text):
            inc = m.group(1).strip()
            if not inc:
                continue
            includes.setdefault(inc, []).append(rel)
            count += 1
            if count > 20000:
                break
    missing: dict[str, list[str]] = {}
    for inc, users in includes.items():
        if inc in STANDARD_HEADERS or inc in CXX_STANDARD_HEADERS:
            continue
        if inc.startswith(SYS_INCLUDE_SKIP_PREFIXES):
            continue
        if inc.startswith(("./", "../")):
            continue
        # Present in tree?
        if (root / inc).is_file() or any((root / d / inc).is_file() for d in ("include", "inc", "includes", "src")):
            continue
        if probe_compiler:
            cpp = inc.endswith((".hpp", ".hh", ".hxx")) or any(
                u.endswith((".cpp", ".cc", ".cxx", ".hpp")) for u in users
            )
            if _header_available(inc, cpp=cpp):
                continue
        missing[inc] = sorted(set(users))[:8]
        if len(missing) >= limit:
            break
    return missing


def ensure_stub_headers(
    target_root: str | Path,
    out_dir: str | Path,
    config: dict[str, Any] | None = None,
    *,
    probe_compiler: bool | None = None,
) -> dict[str, Any]:
    """Generate configured and/or auto-detected mock headers under out_dir."""
    poc_cfg = _poc_cfg(config)
    root = Path(target_root).expanduser().resolve()
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    configured = poc_cfg.get("stub_headers") or poc_cfg.get("mock_headers") or {}
    if isinstance(configured, list):
        configured = {str(h): "" for h in configured}
    if not isinstance(configured, dict):
        configured = {}
    decl_map = poc_cfg.get("stub_declarations") or {}
    if not isinstance(decl_map, dict):
        decl_map = {}
    written: list[dict[str, Any]] = []
    for header, spec in configured.items():
        dest = out / header
        dest.parent.mkdir(parents=True, exist_ok=True)
        decls = decl_map.get(header) or (spec.get("declarations") if isinstance(spec, dict) else None) or []
        content = _render_stub_header(
            str(header), spec, declarations=[str(d) for d in decls]
        )
        if not dest.is_file() or dest.read_text(encoding="utf-8", errors="replace") != content:
            dest.write_text(content, encoding="utf-8")
        written.append({"header": header, "path": str(dest), "source": "configured"})
    auto_enabled = poc_cfg.get("auto_stub_headers", bool(poc_cfg.get("mock_includes")))
    if auto_enabled:
        extra_headers = poc_cfg.get("mock_includes") or []
        missing: dict[str, list[str]] = {}
        if bool(poc_cfg.get("auto_stub_headers", False)) and not extra_headers:
            missing = discover_missing_includes(
                root, limit=int(poc_cfg.get("auto_stub_limit", 40)),
                probe_compiler=True if probe_compiler is None else probe_compiler,
            )
        for header in extra_headers:
            missing.setdefault(str(header), [])
        for header, users in missing.items():
            dest = out / header
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_file():
                continue
            decls = decl_map.get(header) or []
            content = _render_stub_header(
                str(header), {}, declarations=[str(d) for d in decls]
            )
            dest.write_text(content, encoding="utf-8")
            written.append({"header": header, "path": str(dest), "source": "auto"})
    manifest = {
        "dir": str(out),
        "generated": len(written),
        "headers": written,
        "generated_at": now_iso(),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


# --------------------------------------------------------- preload/syscall shims
def _write_shim_function(name: str, spec: dict[str, Any]) -> str:
    if spec.get("signature"):
        sig = str(spec["signature"])
        m = re.match(r"^(.*?)\b" + re.escape(name) + r"\s*\((.*)\)\s*$", sig)
        if m:
            ret_type = m.group(1).strip() or "int"
            params = m.group(2).strip()
        else:
            ret_type, params = "int", "void"
    else:
        info = COMMON_SIGNATURES.get(name)
        if info:
            ret_type, ptypes, pnames = info
            if params_is_variadic(ptypes):
                params = ", ".join(
                    f"{t} {n}" for t, n in zip(ptypes[:-1], pnames[: len(ptypes) - 1])
                ) + ", ..."
            else:
                params = ", ".join(f"{t} {n}" for t, n in zip(ptypes, pnames))
        else:
            ret_type, params = "int", "void"
    # Parse parameter names from comma-separated declaration (best effort).
    arg_names: list[str] = []
    for chunk in _split_args(params):
        toks = re.findall(r"[A-Za-z_]\w*", chunk)
        if toks:
            arg_names.append(toks[-1])
    if arg_names == ["..."] or not arg_names:
        call_args = ""
    else:
        call_args = ", ".join(arg_names)
    real_name = "__vr_real_" + name
    log_enabled = bool(spec.get("log", True))
    lines: list[str] = []
    lines.append(f"/* shim for {name} */")
    lines.append(f"static {ret_type} (*{real_name})({params});")
    lines.append(f"{ret_type} {name}({params})")
    lines.append("{")
    if log_enabled:
        lines.append(
            f'    fprintf(stderr, "[vr-shim] {name}() called\\n");'
        )
    if spec.get("forward", False) or spec.get("mode") in ("forward", "log"):
        lines.append(f"    if (!{real_name}) {real_name} = ({ret_type} (*)({params}))dlsym(RTLD_NEXT, \"{name}\");")
        if spec.get("log_inputs") and arg_names and arg_names != ["..."]:
            lines.append(f'    fprintf(stderr, "[vr-shim] {name} args=%s\\n", "present");')
        if ret_type == "void":
            lines.append(f"    {real_name}({call_args});")
            lines.append("    return;")
        else:
            lines.append(f"    if (!{real_name}) return ({ret_type})0;")
            lines.append(f"    return {real_name}({call_args});")
    else:
        if spec.get("errno"):
            lines.append(f"    errno = {spec['errno']};")
        ret = spec.get("return", spec.get("return_value", 0))
        if ret_type == "void":
            lines.append("    return;")
        else:
            lines.append(f"    return ({ret_type})({ret});")
    lines.append("}")
    return "\n".join(lines)


def params_is_variadic(types: list[str]) -> bool:
    return bool(types) and types[-1] == "..."


def _split_args(params: str) -> list[str]:
    if not params.strip() or params.strip() == "void":
        return []
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in params:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


def normalize_shim_specs(config: dict[str, Any] | None) -> list[dict[str, Any]]:
    poc_cfg = _poc_cfg(config)
    raw = poc_cfg.get("shims") or poc_cfg.get("ld_preload_shims")
    specs: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        raw_items = []
        for fn_name, spec in raw.items():
            if isinstance(spec, dict):
                raw_items.append({"function": fn_name, **spec})
            else:
                raw_items.append({"function": fn_name, "return": spec})
    elif isinstance(raw, list):
        raw_items = [s for s in raw if isinstance(s, dict)]
    else:
        raw_items = []
    syscall_cfg = poc_cfg.get("syscall_shim")
    if isinstance(syscall_cfg, dict) and syscall_cfg.get("enabled", True):
        deny = syscall_cfg.get("deny") or []
        returns = syscall_cfg.get("return_values") or {}
        modes = syscall_cfg.get("modes") or {}
        seen = {str(s.get("function")) for s in raw_items}
        for fn_name in deny:
            if fn_name in seen:
                continue
            modes[fn_name] = "deny"
            seen.add(fn_name)
        for fn_name, mode in modes.items():
            if fn_name in {str(s.get("function")) for s in raw_items}:
                continue
            raw_items.append({"function": fn_name, "mode": mode, "log": bool(syscall_cfg.get("log", True))})
            seen.add(fn_name)
        for fn_name, ret in returns.items():
            if fn_name in {str(s.get("function")) for s in raw_items}:
                continue
            raw_items.append({"function": fn_name, "return": ret, "log": bool(syscall_cfg.get("log", True))})
    for item in raw_items:
        name = str(item.get("function") or item.get("name") or "").strip()
        if not re.match(r"^[A-Za-z_]\w*$", name):
            continue
        spec = dict(item)
        spec["function"] = name
        mode = str(spec.get("mode") or ("forward" if spec.get("forward") else "stub"))
        spec["mode"] = mode
        if mode == "log":
            spec["forward"] = True
        if mode == "deny":
            spec.setdefault("return", -1)
            if spec.get("return", -1) == -1:
                spec.setdefault("errno", "EACCES")
        if spec.get("errno") and isinstance(spec["errno"], str) and spec["errno"].isdigit():
            pass
        specs.append(spec)
    return specs


def generate_shim_source(
    specs: list[dict[str, Any]], *, out_path: str | Path
) -> dict[str, Any]:
    out = Path(out_path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "/* Auto-generated LD_PRELOAD/syscall shim (vr-harness). */",
        "#define _GNU_SOURCE",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <errno.h>",
        "#include <dlfcn.h>",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <unistd.h>",
        "#include <sys/types.h>",
        "#include <sys/socket.h>",
        "#include <sys/stat.h>",
        "#include <fcntl.h>",
        "",
    ]
    for spec in specs:
        lines.append(_write_shim_function(spec["function"], spec))
        lines.append("")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"source": str(out), "functions": [s["function"] for s in specs]}


def build_shim(
    source_dir: str | Path,
    out_dir: str | Path,
    config: dict[str, Any] | None = None,
    *,
    specs: list[dict[str, Any]] | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    specs = specs if specs is not None else normalize_shim_specs(config)
    out = Path(out_dir).expanduser().resolve()
    if not specs:
        return {"enabled": False, "built": False, "specs": [], "output_excerpt": "no shim functions configured"}
    src = out / "vr_shim.c"
    info = generate_shim_source(specs, out_path=src)
    so_path = out / "vr_shim.so"
    cc = _compiler_for_probe()
    if not cc:
        return {**info, "enabled": True, "built": False, "error": "no C compiler for shim"}
    cmd = [cc, "-shared", "-fPIC", "-O0", str(src), "-o", str(so_path), "-ldl"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out_text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return {
            **info,
            "enabled": True,
            "built": proc.returncode == 0 and so_path.is_file(),
            "command": " ".join(shlex.quote(c) for c in cmd),
            "returncode": proc.returncode,
            "so_path": str(so_path) if so_path.is_file() else None,
            "output_excerpt": out_text[-2000:],
            "specs": [{"function": s["function"], "mode": s.get("mode"), "return": s.get("return")} for s in specs],
        }
    except Exception as exc:
        return {**info, "enabled": True, "built": False, "error": str(exc)}
