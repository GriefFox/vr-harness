"""Optional command/lab sandboxing and approved command profiles.

Supports bubblewrap, nsjail and container backends with simple CPU/memory/
time/network/filesystem policies. Disabled by default so existing local
workflows are unchanged; enable via `sandbox.enabled: true`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .util import now_iso


class SandboxError(RuntimeError):
    pass


def _cfg(config: dict[str, Any] | None) -> dict[str, Any]:
    raw = (config or {}).get("sandbox") if isinstance(config, dict) else {}
    return raw if isinstance(raw, dict) else {}


def _profile_key(config: dict[str, Any] | None) -> str | None:
    cfg = _cfg(config)
    key = cfg.get("profile_key")
    env_name = cfg.get("profile_key_env") or "VR_HARNESS_SANDBOX_KEY"
    if not key:
        key = os.environ.get(str(env_name))
    return str(key) if key else None


def profile_signature(profile: dict[str, Any], key: str) -> str:
    payload = {
        k: profile.get(k)
        for k in ("name", "pattern", "argv_prefix", "allow_network", "max_seconds", "note")
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(str(key).encode("utf-8"), blob, hashlib.sha256).hexdigest()


def build_profile(
    name: str,
    pattern: str,
    *,
    key: str,
    argv_prefix: list[str] | None = None,
    allow_network: bool = False,
    max_seconds: float | None = None,
    note: str = "",
) -> dict[str, Any]:
    profile: dict[str, Any] = {
        "name": name,
        "pattern": pattern,
        "argv_prefix": list(argv_prefix or []),
        "allow_network": bool(allow_network),
        "max_seconds": max_seconds,
        "note": note,
        "approved": True,
    }
    profile["signature"] = profile_signature(profile, key)
    return profile


def verify_profile(profile: dict[str, Any], key: str | None) -> bool:
    if not isinstance(profile, dict) or not profile.get("approved"):
        return False
    if not key:
        return False
    sig = profile.get("signature")
    if not sig:
        return False
    expected = profile_signature(profile, key)
    return hmac.compare_digest(str(sig), expected)


def match_approved_profile(command: str, config: dict[str, Any] | None) -> dict[str, Any] | None:
    cfg = _cfg(config)
    key = _profile_key(config)
    for profile in cfg.get("approved_profiles") or cfg.get("profiles") or []:
        if not isinstance(profile, dict):
            continue
        if not verify_profile(profile, key):
            continue
        pattern = str(profile.get("pattern") or "")
        if not pattern:
            continue
        try:
            if re.fullmatch(pattern, command):
                return profile
        except re.error:
            if command == pattern:
                return profile
    return None


def _wrap_bwrap(
    command: str,
    config: dict[str, Any],
    *,
    cwd: str,
    target_root: str | None,
) -> list[str]:
    cfg = _cfg(config)
    bwrap = cfg.get("bwrap_bin") or shutil.which("bwrap")
    if not bwrap:
        raise SandboxError("sandbox backend 'bwrap' requested but bubblewrap is not installed")
    args: list[str] = [str(bwrap), "--die-with-parent", "--proc", "/proc", "--dev-bind", "/dev", "/dev"]
    # Filesystem allowlist: read-only root, writable only configured roots.
    args.extend(["--ro-bind", "/", "/"])
    args.extend(["--tmpfs", "/tmp"])
    if bool(cfg.get("unshare_pid", False)):
        args.append("--unshare-pid")
    if not bool(cfg.get("network", False)):
        args.append("--unshare-net")
    writable = list(cfg.get("write_paths") or [])
    if cfg.get("allow_cwd_write", True):
        writable.append(cwd)
    if target_root and cfg.get("allow_target_write", True):
        writable.append(str(Path(target_root).expanduser().resolve()))
    seen: set[str] = set()
    for path in writable:
        p = str(Path(str(path)).expanduser().resolve())
        if p in seen or p == "/":
            continue
        seen.add(p)
        if Path(p).exists():
            args.extend(["--bind", p, p])
    # Allow read-only extra paths (e.g. compilers, run dirs) are already under /.
    for path in cfg.get("read_only_paths") or []:
        p = str(Path(str(path)).expanduser().resolve())
        if p and p != "/" and p not in seen and Path(p).exists():
            args.extend(["--ro-bind", p, p])
    args.extend(["--chdir", cwd])
    for k, v in (cfg.get("env") or {}).items():
        args.extend(["--setenv", str(k), str(v)])
    args.extend(["/bin/sh", "-lc", command])
    return args


def _wrap_nsjail(command: str, config: dict[str, Any], *, cwd: str) -> list[str]:
    cfg = _cfg(config)
    nsjail = cfg.get("nsjail_bin") or shutil.which("nsjail")
    if not nsjail:
        raise SandboxError("sandbox backend 'nsjail' requested but nsjail is not installed")
    args = [str(nsjail), "--quiet", "--chroot", "/", "--cwd", cwd, "--time_limit",
            str(int(float(cfg.get("timeout", 60))))]
    if not bool(cfg.get("network", False)):
        args.append("--disable_clone_newnet")
    if cfg.get("memory_mb"):
        args.extend(["--rlimit_as", str(int(cfg["memory_mb"]))])
    args.extend(["--", "/bin/sh", "-lc", command])
    return args


def _wrap_container(command: str, config: dict[str, Any], *, cwd: str, backend: str) -> list[str]:
    cfg = _cfg(config)
    binary = shutil.which(backend)
    if not binary:
        raise SandboxError(f"sandbox backend '{backend}' is not installed")
    image = cfg.get("image") or "debian:stable-slim"
    args = [binary, "run", "--rm", "-w", cwd]
    if not bool(cfg.get("network", False)):
        args.extend(["--network", "none"])
    if cfg.get("memory_mb"):
        args.extend(["--memory", f"{int(cfg['memory_mb'])}m"])
    if cfg.get("cpus"):
        args.extend(["--cpus", str(cfg["cpus"])])
    if cfg.get("pids_limit"):
        args.extend(["--pids-limit", str(int(cfg["pids_limit"]))])
    for path in cfg.get("write_paths") or []:
        p = str(Path(str(path)).expanduser().resolve())
        if Path(p).exists():
            args.extend(["-v", f"{p}:{p}:rw"])
    if cfg.get("read_only_paths"):
        for path in cfg["read_only_paths"]:
            p = str(Path(str(path)).expanduser().resolve())
            if Path(p).exists():
                args.extend(["-v", f"{p}:{p}:ro"])
    for k, v in (cfg.get("env") or {}).items():
        args.extend(["-e", f"{k}={v}"])
    args.extend([str(image), "/bin/sh", "-lc", command])
    return args


def _wrap_limits(args: list[str], config: dict[str, Any]) -> list[str]:
    cfg = _cfg(config)
    prlimit = shutil.which("prlimit")
    if not prlimit:
        return args
    opts: list[str] = []
    if cfg.get("memory_mb"):
        try:
            opts.append(f"--as={int(float(cfg['memory_mb']) * 1024 * 1024)}")
        except (TypeError, ValueError):
            pass
    if cfg.get("cpu_seconds"):
        try:
            opts.append(f"--cpu={int(float(cfg['cpu_seconds']))}")
        except (TypeError, ValueError):
            pass
    if cfg.get("nofile"):
        try:
            opts.append(f"--nofile={int(cfg['nofile'])}")
        except (TypeError, ValueError):
            pass
    if not opts:
        return args
    return [prlimit, *opts, "--", *args]


def build_sandbox_command(
    command: str,
    config: dict[str, Any] | None,
    *,
    cwd: str | Path | None = None,
    target_root: str | Path | None = None,
) -> dict[str, Any]:
    cfg = _cfg(config or {})
    enabled = bool(cfg.get("enabled", False))
    backend = str(cfg.get("backend") or "auto").lower()
    cwd_s = str(Path(cwd or ".").expanduser().resolve())
    target_s = str(Path(target_root).expanduser().resolve()) if target_root else None
    if not enabled:
        return {
            "enabled": False,
            "backend": "none",
            "sandboxed": False,
            "argv": ["/bin/sh", "-lc", command],
            "display": command,
            "wrapped_command": command,
            "profile": None,
        }
    profile = match_approved_profile(command, config)
    require_profile = bool(cfg.get("require_approved_profile", cfg.get("require_profile", False)))
    if require_profile and profile is None:
        raise SandboxError(
            "command is not in the approved/signed profile allowlist "
            "(create one with `vr-harness sandbox approve ...`)"
        )
    if profile is not None:
        cfg = {**cfg}
        if profile.get("allow_network") is not None:
            cfg["network"] = bool(profile["allow_network"])
        if profile.get("max_seconds") and not cfg.get("timeout"):
            cfg["timeout"] = profile["max_seconds"]
    if backend == "auto":
        if os.name == "posix" and shutil.which(cfg.get("bwrap_bin") or "bwrap"):
            backend = "bwrap"
        elif shutil.which("nsjail"):
            backend = "nsjail"
        elif shutil.which("docker"):
            backend = "docker"
        elif shutil.which("podman"):
            backend = "podman"
        else:
            backend = "none"
    if backend == "bwrap":
        argv = _wrap_bwrap(command, cfg, cwd=cwd_s, target_root=target_s)
    elif backend == "nsjail":
        argv = _wrap_nsjail(command, cfg, cwd=cwd_s)
    elif backend in ("docker", "podman"):
        argv = _wrap_container(command, cfg, cwd=cwd_s, backend=backend)
    elif backend in ("none", ""):
        argv = ["/bin/sh", "-lc", command]
    else:
        raise SandboxError(f"unsupported sandbox backend: {backend}")
    argv = _wrap_limits(argv, cfg)
    display = " ".join(shlex.quote(a) for a in argv)
    return {
        "enabled": True,
        "backend": backend,
        "sandboxed": backend != "none",
        "argv": argv,
        "display": display,
        "wrapped_command": display,
        "profile": profile.get("name") if profile else None,
        "network": bool(cfg.get("network", False)),
        "write_paths": [cwd_s] + ([target_s] if target_s else []) + list(cfg.get("write_paths") or []),
        "limits": {
            "timeout": cfg.get("timeout"),
            "memory_mb": cfg.get("memory_mb"),
            "cpus": cfg.get("cpus"),
            "pids_limit": cfg.get("pids_limit"),
        },
    }


def run_sandboxed(
    command: str,
    config: dict[str, Any] | None,
    *,
    cwd: str | Path | None = None,
    target_root: str | Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    max_output: int = 16000,
) -> dict[str, Any]:
    cfg = _cfg(config or {})
    try:
        plan = build_sandbox_command(
            command, config, cwd=cwd, target_root=target_root
        )
    except SandboxError as exc:
        return {
            "success": False,
            "error": str(exc),
            "sandboxed": False,
            "backend": cfg.get("backend") or "auto",
            "command": command,
            "output_excerpt": str(exc),
        }
    effective_timeout = float(
        timeout if timeout is not None else cfg.get("timeout", 60) or 60
    )
    run_env = dict(os.environ)
    if env:
        run_env.update({str(k): str(v) for k, v in env.items()})
    started = time.time()
    try:
        proc = subprocess.run(
            plan["argv"],
            cwd=None if plan["sandboxed"] else str(Path(cwd or ".").resolve()),
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            env=run_env,
            input=input_text,
        )
        stdout = (proc.stdout or "")[:max_output]
        stderr = (proc.stderr or "")[:max_output]
        combined = (stdout + ("\n" if stdout and stderr else "") + stderr).strip()
        return {
            "success": proc.returncode == 0,
            "returncode": proc.returncode,
            "command": plan["display"],
            "original_command": command,
            "backend": plan["backend"],
            "sandboxed": plan["sandboxed"],
            "profile": plan.get("profile"),
            "stdout": stdout,
            "stderr": stderr,
            "output_excerpt": combined[-max_output:],
            "duration_ms": int((time.time() - started) * 1000),
            "policy": {
                "network": plan.get("network"),
                "write_paths": plan.get("write_paths"),
                "limits": plan.get("limits"),
            },
            "at": now_iso(),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "success": False,
            "returncode": None,
            "timeout": True,
            "command": plan["display"],
            "original_command": command,
            "backend": plan["backend"],
            "sandboxed": plan["sandboxed"],
            "profile": plan.get("profile"),
            "error": f"timeout after {effective_timeout}s",
            "output_excerpt": f"timeout after {effective_timeout}s",
            "duration_ms": int((time.time() - started) * 1000),
            "at": now_iso(),
        }
    except Exception as exc:
        return {
            "success": False,
            "returncode": None,
            "command": plan["display"],
            "original_command": command,
            "backend": plan["backend"],
            "sandboxed": plan["sandboxed"],
            "profile": plan.get("profile"),
            "error": str(exc),
            "output_excerpt": str(exc),
            "duration_ms": int((time.time() - started) * 1000),
            "at": now_iso(),
        }
