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
    },
    "checkpoints": True,
    "ui": {
        "theme": "workbench",
        "layout": "auto",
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
    },
    "analysis": {
        "max_slices": 50,
        "sources": [],
        "sinks": [],
        "rules": [],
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
        "harness_length": 4096,
        "harness_variants": [0, 1, 2],
        "cflags": ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"],
        "compile_timeout": 30,
        "timeout": 60,
        "success_regex": (
            "AddressSanitizer|heap-buffer-overflow|stack-buffer-overflow|"
            "global-buffer-overflow|ERROR: "
        ),
    },
    "exploit": {
        "lab": {
            "enabled": True,
            "setup_command": None,
            "compose_command": None,
            "exec_command": None,
            "timeout": 60,
        },
    },
    "oauth": {"providers": {}},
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
