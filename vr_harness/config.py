from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

from .util import deep_merge, read_json, resolve_env_ref

DEFAULT_CONFIG: dict[str, Any] = {
    "provider": "opencode",
    "provider_id": "opencode",
    "model": None,
    "base_url": None,
    "api_style": None,
    "plan": None,
    "credential_id": None,
    "agent": {
        "enabled": True,
        "timeout": 60,
        "max_tokens": 1500,
        "temperature": 0.2,
        "tool_loops": True,
        "poc_tool_loops": True,
        "chain_tool_loops": True,
        "exploit_tool_loops": True,
        "max_tool_rounds": 5,
        "max_tool_calls": 12,
        "token_budget": 0,
        "budget_seconds": 120,
        "max_output_chars": 12000,
        "allowed_tools": None,
        "target_actions_require_approval": True,
        "auto_approve_target_actions": False,
        "approved_target_actions": [],
    },
    "checkpoints": True,
    "ui": {
        "theme": "workbench",
        "layout": "auto",
    },
    "chat": {
        "allow_outside_workspace": False,
        "workspace_roots": [],
        "show_reasoning": False,
        "persist": True,
        "max_tool_output_chars": 16000,
        "max_shell_timeout": 300,
        "web": {
            "enabled": False,
            "allow_private": False,
            "allowed_domains": [],
            "search_url": "https://html.duckduckgo.com/html/?q={query}",
            "timeout": 15,
        },
    },
    "resilience": {
        "max_retries": 2,
        "backoff_seconds": 0.5,
        "max_backoff_seconds": 8.0,
        "max_retry_after": 30.0,
        "retry_statuses": [408, 425, 429, 500, 502, 503, 504],
        "respect_retry_after": True,
    },
    "fallbacks": [],
    "pricing": {},
    "model_capabilities": {},
    "model_cache": {"ttl_seconds": 3600},
    "credentials": {"backend": "file"},
    "subagents": {
        "max_rounds": 4,
        "max_tool_calls": 8,
        "token_budget": 6000,
        "max_workers": 3,
    },
    "mcp": {"enabled": False, "servers": {}},
    "plugins": [],
    "sandbox": {
        "enabled": False,
        "backend": "auto",
        "network": False,
        "timeout": 60,
        "memory_mb": None,
        "cpus": None,
        "cpu_seconds": None,
        "pids_limit": None,
        "nofile": None,
        "write_paths": [],
        "read_only_paths": [],
        "require_approved_profile": False,
        "approved_profiles": [],
        "profile_key_env": "VR_HARNESS_SANDBOX_KEY",
        "allow_cwd_write": True,
        "allow_target_write": True,
    },
    "graph": {
        "parser": "auto",
        "compile_commands": None,
        "auto_compile_commands": True,
        "include_dirs": [],
        "defines": [],
        "clang_backend": "auto",
        "clang_args": [],
        "clang_timeout": 60,
        "jobs": 0,
        "cache_parsed": True,
        "cache_compile_commands": True,
        "changed_only": False,
        "git_base": None,
        "git_include_working": True,
    },
    "recon": {
        "weights": {},
        "component_weights": {},
        "entry_weights": {},
    },
    "analysis": {
        "max_slices": 50,
        "sources": [],
        "sinks": [],
        "rules": [],
        "packs": [
            "memory-safety",
            "injection",
            "crypto-secrets",
            "path-traversal",
            "tls-network",
            "cpp",
        ],
        "knowledge_packs": [],
        "load_saved_vocab": True,
        "persist_agent_vocab": True,
        "save_vocab_in_target": False,
        "target_vocab": {
            "sources": [],
            "sinks": [],
            "rules": [],
        },
    },
    "poc": {
        "commands": {},
        "default_command": None,
        "auto_harness": True,
        "use_compile_commands": True,
        "harness_compile_flags": [],
        "harness_length": 4096,
        "harness_variants": [0, 1, 2],
        "cflags": ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"],
        "sanitizer": None,
        "sanitizer_matrix": [],
        "asan_preset": None,
        "asan_options": {},
        "ubsan_options": {},
        "msan_options": {},
        "tsan_options": {},
        "env": {},
        "compile_timeout": 30,
        "timeout": 60,
        "build_system": None,
        "stub_headers": {},
        "stub_declarations": {},
        "mock_includes": [],
        "auto_stub_headers": False,
        "auto_stub_limit": 40,
        "shims": [],
        "ld_preload_shims": None,
        "syscall_shim": None,
        "lifecycle": {
            "timeouts": [],
            "minimize_seconds": 4,
        },
        "success_regex": (
            "AddressSanitizer|MemorySanitizer|ThreadSanitizer|LeakSanitizer|"
            "runtime error:|heap-buffer-overflow|stack-buffer-overflow|"
            "global-buffer-overflow|ERROR: "
        ),
    },
    "fuzz": {
        "enabled": False,
        "engine": "auto",
        "max_seconds": 10,
        "max_len": 4096,
        "max_entries": 4,
        "max_crashes": 8,
        "minimize": True,
        "minimize_seconds": 5,
        "campaign_timeout": 35,
        "seeds": [],
        "cflags": [],
        "include_dirs": [],
        "stub_dir": None,
        "afl_asan": True,
    },
    "chain": {
        "verify": True,
        "verify_timeout": 60,
        "verify_command": None,
    },
    "lab": {
        "backend": "local",
        "workdir": ".",
        "timeout": 120,
        "host": None,
        "user": None,
        "port": None,
        "key": None,
        "container": None,
        "image": None,
        "network": None,
        "setup_command": None,
        "build_command": None,
        "deploy_command": None,
        "snapshot_command": None,
        "restore_command": None,
        "teardown_command": None,
        "peer": None,
    },
    "exploit": {
        "analyze_traces": True,
        "payload_steps": True,
        "verify_phases": True,
        "verify_command": None,
        "experiments": [],
        "aslr_probe": {
            "enabled": False,
            "samples": 3,
            "command": None,
        },
        "lab": {
            "enabled": True,
            "adapter": False,
            "scaffold_peer": None,
            "setup_command": None,
            "compose_command": None,
            "exec_command": None,
            "timeout": 60,
        },
    },
    "server": {
        "auth_token": None,
        "auth_env": "VR_HARNESS_API_TOKEN",
        "csrf_token": None,
        "cors_origins": [],
        "run_timeout": 0,
        "job_workers": 2,
        "chat_stream": False,
    },
    "retention": {
        "max_runs": 0,
        "max_age_days": 0,
        "keep_poc_binaries": False,
    },
    "oauth": {
        "providers": {},
        "refresh_without_expiry": False,
        "refresh_interval_seconds": 300,
    },
    "data_dir": "~/.local/share/vr-harness",
}


def global_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "vr-harness" / "config.json"


def resolve_data_dir(config: dict[str, Any]) -> Path:
    env_dir = os.environ.get("VR_HARNESS_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return Path(str(config.get("data_dir") or DEFAULT_CONFIG["data_dir"])).expanduser()


def load_config(
    explicit: str | Path | None = None,
    target_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Merge default <- global config <- target harness.json <- explicit config."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)

    sources: list[Path] = [global_config_path()]
    if target_dir:
        tdir = Path(target_dir).expanduser()
        for name in ("harness.json", ".vr-harness.json"):
            p = tdir / name
            if p.is_file():
                sources.append(p)
                break
    if explicit:
        sources.append(Path(explicit).expanduser())

    for path in sources:
        if path.is_file():
            data = resolve_env_ref(read_json(path))
            if not isinstance(data, dict):
                raise ValueError(f"config file must contain a JSON object: {path}")
            cfg = deep_merge(cfg, data)

    # Environment overrides for convenience / CI.
    if os.environ.get("VR_HARNESS_MODEL"):
        cfg["model"] = os.environ["VR_HARNESS_MODEL"]
    if os.environ.get("VR_HARNESS_PROVIDER"):
        cfg["provider"] = os.environ["VR_HARNESS_PROVIDER"]
        cfg["provider_id"] = os.environ["VR_HARNESS_PROVIDER"]
    if os.environ.get("VR_HARNESS_BASE_URL"):
        cfg["base_url"] = os.environ["VR_HARNESS_BASE_URL"]
    if os.environ.get("OPENCODE_API_KEY") and not cfg.get("api_key"):
        cfg["api_key"] = "{env:OPENCODE_API_KEY}"

    return cfg
