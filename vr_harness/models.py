"""Model capability discovery with an on-disk TTL cache."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .util import now_iso


def cache_path(data_dir: str | Path) -> Path:
    return Path(data_dir).expanduser() / "model_capabilities.json"


def _defaults(resolved: dict[str, Any], model_id: str | None = None) -> dict[str, Any]:
    model = model_id or resolved.get("model")
    style = resolved.get("style")
    return {
        "id": model,
        "provider": resolved.get("provider"),
        "model": model,
        "capabilities": {
            "tools": True,
            "streaming": style != "opencode-server",
            "reasoning": True,
            "tools_protocol": "native" if style != "opencode-server" else "json_tool_protocol",
        },
        "source": "default",
    }


def _fetch_remote_models(resolved: dict[str, Any], timeout: float = 10.0) -> list[dict[str, Any]]:
    style = resolved.get("style")
    base = str(resolved.get("base_url") or "").rstrip("/")
    if not base:
        return []
    if style == "anthropic":
        messages_path = str(resolved.get("messages_path") or "/v1/messages")
        path = messages_path.rsplit("/", 1)[0] + "/models"
    else:
        chat_path = str(resolved.get("chat_path") or "/v1/chat/completions")
        if chat_path.endswith("/chat/completions"):
            path = chat_path[: -len("/chat/completions")] + "/models"
        else:
            path = "/models"
    url = base + (path if path.startswith("/") else "/" + path)
    headers = {"Accept": "application/json", "User-Agent": "vr-harness"}
    secret = resolved.get("secret")
    if secret:
        if style == "anthropic":
            headers["x-api-key"] = str(secret)
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = f"Bearer {secret}"
    try:
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return []
    items = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        items = payload.get("models") if isinstance(payload, dict) else []
    out: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        mid = item.get("id") or item.get("modelID") or item.get("name")
        if not mid:
            continue
        caps = item.get("capabilities") if isinstance(item.get("capabilities"), dict) else {}
        out.append({
            "id": str(mid),
            "provider": item.get("providerID") or resolved.get("provider"),
            "model": str(mid),
            "context_window": item.get("context_window") or item.get("context_length"),
            "capabilities": {
                "tools": bool(caps.get("tools", item.get("tool_call", True))),
                "streaming": bool(caps.get("streaming", True)),
                "reasoning": bool(caps.get("reasoning", item.get("reasoning", False))),
                "vision": bool(caps.get("vision", item.get("vision", False))),
            },
            "source": "provider",
        })
    return out


def discover_models(
    data_dir: str | Path,
    config: dict[str, Any] | None,
    resolved: dict[str, Any] | None,
    *,
    refresh: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Return cached model capability metadata, refreshing when stale."""
    resolved = resolved or {}
    ttl = 3600.0
    if isinstance(config, dict):
        mc = config.get("models") if isinstance(config.get("models"), dict) else {}
        try:
            ttl = float(mc.get("cache_ttl_seconds", 3600) or 3600)
        except (TypeError, ValueError):
            ttl = 3600.0
    path = cache_path(data_dir)
    cache: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cache = loaded
        except Exception:
            cache = {}
    now = time.time()
    key = f"{resolved.get('provider')}:{resolved.get('base_url')}:{resolved.get('model')}"
    entries = cache.get("providers") if isinstance(cache.get("providers"), dict) else {}
    cached = entries.get(key) if isinstance(entries, dict) else None
    cached_at = float(cached.get("cached_at", 0)) if isinstance(cached, dict) else 0.0
    if (
        not refresh
        and isinstance(cached, dict)
        and now - cached_at < ttl
        and cached.get("models")
    ):
        return {
            "source": "cache",
            "cache_path": str(path),
            "provider": resolved.get("provider"),
            "model": resolved.get("model"),
            "models": cached["models"],
            "cached_at": cached.get("fetched_at"),
        }
    models: list[dict[str, Any]] = []
    # Local OpenCode server discovery uses the existing CLI-backed model list.
    if resolved.get("provider") == "opencode-server" or resolved.get("style") == "opencode-server":
        try:
            from .provider import ProviderClient

            client = ProviderClient(resolved)
            for item in client._local_models(timeout=timeout):
                mid = item.get("modelID") or item.get("id")
                if not mid:
                    continue
                pid = item.get("providerID") or "opencode"
                models.append({
                    "id": f"{pid}/{mid}",
                    "provider": pid,
                    "model": str(mid),
                    "context_window": item.get("contextWindow") or item.get("context_window"),
                    "capabilities": {
                        "tools": bool(item.get("tool_call", item.get("tools", True))),
                        "streaming": False,
                        "reasoning": bool(item.get("reasoning", True)),
                        "vision": bool(item.get("vision", False)),
                    },
                    "source": "local",
                })
        except Exception:
            pass
    if not models:
        models = _fetch_remote_models(resolved, timeout=timeout)
    # Explicit config overrides / known models.
    if isinstance(config, dict) and isinstance(config.get("model_capabilities"), dict):
        for mid, info in config["model_capabilities"].items():
            entry = next((m for m in models if m.get("id") == mid or m.get("model") == mid), None)
            if entry is None:
                entry = _defaults(resolved, str(mid))
                models.append(entry)
            if isinstance(info, dict):
                entry.setdefault("capabilities", {}).update(info)
                entry["source"] = "config"
    if not models and resolved.get("model"):
        models = [_defaults(resolved)]
    entries = entries if isinstance(entries, dict) else {}
    entries[key] = {
        "cached_at": now,
        "fetched_at": now_iso(),
        "models": models,
    }
    cache = {
        "updated_at": now_iso(),
        "providers": entries,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass
    return {
        "source": "discovered",
        "cache_path": str(path),
        "provider": resolved.get("provider"),
        "model": resolved.get("model"),
        "models": models,
        "cached_at": entries[key]["fetched_at"],
    }
