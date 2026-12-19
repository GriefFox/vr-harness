from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

from .util import now_iso, read_json, resolve_env_ref, write_json


class CredentialError(RuntimeError):
    pass


PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "opencode": {
        "base_url": "https://opencode.ai/inference",
        "style": "openai",
        "chat_path": "/openai/v1/chat/completions",
        "messages_path": "/anthropic/v1/messages",
        "env": ["OPENCODE_API_KEY"],
        "description": "OpenCode Console pay-as-you-go / Go subscription gateway",
    },
    "opencode-go": {
        "base_url": "https://opencode.ai/inference/go",
        "style": "openai",
        "chat_path": "/openai/v1/chat/completions",
        "messages_path": "/anthropic/v1/messages",
        "env": ["OPENCODE_API_KEY"],
        "description": "OpenCode Console Go subscription gateway",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "style": "openai",
        "env": ["OPENAI_API_KEY"],
        "description": "OpenAI API",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com",
        "style": "anthropic",
        "env": ["ANTHROPIC_API_KEY"],
        "description": "Anthropic Messages API",
    },
    "opencode-server": {
        "base_url": "",
        "style": "opencode-server",
        "env": [],
        "requires_secret": False,
        "description": (
            "Use the local running OpenCode service and its signed-in account/subscription "
            "(OpenCode Go, ChatGPT, Claude, ...) — no API key needed. Requires `opencode auth login`."
        ),
    },
}


PROVIDER_ALIASES = {
    "opencode-local": "opencode-server",
    "opencode-account": "opencode-server",
    "opencode-go-account": "opencode-server",
    "opencode-server": "opencode-server",
}


def provider_ready(resolved: dict[str, Any] | None) -> bool:
    if not resolved:
        return False
    return bool(resolved.get("secret")) or not resolved.get("requires_secret", True)


def provider_preset(provider: str) -> dict[str, Any]:
    return PROVIDER_PRESETS.get(provider, {})


class CredentialStore:
    """OpenCode-style provider credential/subscription store.

    Supports API keys and subscription/OAuth tokens. Secrets can be stored
    directly or as `{env:NAME}` references. The file is written with mode 0600.
    """

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir).expanduser()
        self.path = self.data_dir / "credentials.json"
        self.data: dict[str, Any] = {"active": {}, "credentials": []}
        self._load()

    def _load(self) -> None:
        if self.path.is_file():
            data = read_json(self.path)
            if isinstance(data, dict):
                self.data = {
                    "active": dict(data.get("active") or {}),
                    "credentials": list(data.get("credentials") or []),
                }

    def _save(self) -> None:
        write_json(self.path, self.data, mode=0o600)

    @staticmethod
    def _mask_secret_source(secret: str | None) -> str | None:
        if not secret:
            return None
        if isinstance(secret, str) and secret.startswith("{env:"):
            return secret
        return "stored"

    def public_view(self, record: dict[str, Any]) -> dict[str, Any]:
        view = {k: v for k, v in record.items() if k not in ("secret", "refresh_token")}
        view["has_secret"] = bool(record.get("secret"))
        view["secret_source"] = self._mask_secret_source(record.get("secret"))
        view["has_refresh_token"] = bool(record.get("refresh_token"))
        return view

    def list(self) -> list[dict[str, Any]]:
        active = self.data.get("active", {})
        out = []
        for rec in self.data.get("credentials", []):
            view = self.public_view(rec)
            view["active"] = active.get(rec.get("provider")) == rec.get("id")
            out.append(view)
        return out

    def records(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.data.get("credentials", [])]

    def get(self, credential_id: str) -> dict[str, Any] | None:
        for rec in self.data.get("credentials", []):
            if rec.get("id") == credential_id:
                return rec
        return None

    def add(
        self,
        provider: str,
        secret: str | None = None,
        *,
        kind: str = "api_key",
        # extended below with optional OAuth metadata via `extra`
        label: str | None = None,
        base_url: str | None = None,
        plan: str | None = None,
        style: str | None = None,
        model: str | None = None,
        secret_env: str | None = None,
        chat_path: str | None = None,
        messages_path: str | None = None,
        max_tokens_field: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        provider = (provider or "opencode").strip()
        canonical = PROVIDER_ALIASES.get(provider, provider)
        if kind not in ("api_key", "subscription", "oauth"):
            raise CredentialError(f"unsupported credential kind: {kind}")
        if secret_env:
            secret = "{env:" + secret_env + "}"
        if not secret and canonical != "opencode-server":
            raise CredentialError("a secret/token or --secret-env is required")
        rec: dict[str, Any] = {
            "id": "cred_" + secrets.token_hex(6),
            "provider": canonical,
            "kind": kind,
            "label": label or provider,
            "created_at": now_iso(),
        }
        if secret:
            rec["secret"] = secret
        for key, value in (
            ("base_url", base_url),
            ("plan", plan),
            ("style", style),
            ("model", model),
            ("chat_path", chat_path),
            ("messages_path", messages_path),
            ("max_tokens_field", max_tokens_field),
        ):
            if value:
                rec[key] = value
        if isinstance(extra, dict):
            for key, value in extra.items():
                if key in ("id", "provider", "kind", "created_at", "secret"):
                    continue
                if value is not None:
                    rec[key] = value
        self.data.setdefault("credentials", []).append(rec)
        # First credential for a provider becomes active automatically.
        if provider not in self.data.setdefault("active", {}):
            self.data["active"][provider] = rec["id"]
        self._save()
        view = self.public_view(rec)
        view["active"] = self.data["active"].get(provider) == rec["id"]
        return view

    def remove(self, credential_id: str) -> bool:
        creds = self.data.get("credentials", [])
        target = next((r for r in creds if r.get("id") == credential_id), None)
        if not target:
            return False
        self.data["credentials"] = [r for r in creds if r.get("id") != credential_id]
        for provider, active_id in list(self.data.get("active", {}).items()):
            if active_id == credential_id:
                replacement = next(
                    (r["id"] for r in self.data["credentials"] if r.get("provider") == provider),
                    None,
                )
                if replacement:
                    self.data["active"][provider] = replacement
                else:
                    self.data["active"].pop(provider, None)
        self._save()
        return True

    def activate(self, credential_id: str) -> dict[str, Any]:
        rec = self.get(credential_id)
        if not rec:
            raise CredentialError(f"credential not found: {credential_id}")
        self.data.setdefault("active", {})[rec["provider"]] = credential_id
        self._save()
        view = self.public_view(rec)
        view["active"] = True
        return view

    def active_for(self, provider: str) -> dict[str, Any] | None:
        active_id = self.data.get("active", {}).get(provider)
        if active_id:
            rec = self.get(active_id)
            if rec:
                return rec
        # Fallback: any credential for the provider.
        for rec in self.data.get("credentials", []):
            if rec.get("provider") == provider:
                return rec
        return None

    def active_any(self) -> dict[str, Any] | None:
        for credential_id in self.data.get("active", {}).values():
            rec = self.get(credential_id)
            if rec:
                return rec
        creds = self.data.get("credentials", [])
        return creds[0] if creds else None


def resolve_provider(config: dict[str, Any], store: CredentialStore | None = None) -> dict[str, Any]:
    """Resolve effective provider settings from config + credential store + env."""
    provider = str(config.get("provider") or "opencode")
    provider = PROVIDER_ALIASES.get(provider, provider)
    requires_secret = provider != "opencode-server"
    cred: dict[str, Any] | None = None
    if store is not None:
        if config.get("credential_id"):
            cred = store.get(str(config["credential_id"]))
            if not cred:
                raise CredentialError(f"credential not found: {config['credential_id']}")
        elif config.get("api_key") and provider != "opencode-server":
            cred = None  # inline config key wins unless an explicit credential_id is set
        else:
            cred = store.active_for(provider)
            if cred is None and provider != "opencode-server":
                # If a single credential exists for another provider id, use it
                # only when the config provider was left at its default.
                if provider == "opencode":
                    for other in ("opencode-go", "openai", "anthropic"):
                        cand = store.active_for(other)
                        if cand:
                            cred = cand
                            provider = other
                            break
                elif provider == "opencode-go":
                    cand = store.active_for("opencode")
                    if cand:
                        cred = cand
                        provider = "opencode"
                requires_secret = provider != "opencode-server"

    preset = provider_preset(provider)
    secret = None
    credential_id = None
    cred_base = cred_plan = cred_style = cred_model = None
    cred_chat_path = cred_messages_path = cred_max_tokens_field = None
    if cred:
        secret = resolve_env_ref(cred.get("secret"))
        credential_id = cred.get("id")
        cred_base = cred.get("base_url")
        cred_plan = cred.get("plan")
        cred_style = cred.get("style")
        cred_model = cred.get("model")
        cred_chat_path = cred.get("chat_path")
        cred_messages_path = cred.get("messages_path")
        cred_max_tokens_field = cred.get("max_tokens_field")
    if requires_secret and not secret and config.get("api_key"):
        secret = resolve_env_ref(config.get("api_key"))
        credential_id = credential_id or "config"
    if requires_secret and not secret and not cred:
        for env_name in preset.get("env", []):
            val = os.environ.get(env_name)
            if val:
                secret = val
                credential_id = f"env:{env_name}"
                break

    if provider == "opencode-server":
        credential_id = credential_id or "opencode-login"
    plan = cred_plan or config.get("plan") or ("account" if provider == "opencode-server" else "paygo")
    base_url = config.get("base_url") or cred_base or preset.get("base_url")
    if provider == "opencode" and not (config.get("base_url") or cred_base):
        base_url = "https://opencode.ai/inference/go" if plan == "go" else "https://opencode.ai/inference"
    if provider == "opencode-server":
        base_url = ""  # routed through the local OpenCode server via `opencode api`
    if not base_url and requires_secret:
        raise CredentialError(
            f"no base_url configured for provider '{provider}'; "
            "set config.base_url or add a credential with --base-url"
        )

    style = cred_style or config.get("api_style") or preset.get("style") or "openai"
    if provider == "anthropic":
        style = "anthropic"
    if provider == "opencode-server":
        style = "opencode-server"

    model = config.get("model") or cred_model or (None if provider == "opencode-server" else "gpt-5-mini")
    chat_path = cred_chat_path or config.get("chat_path") or preset.get("chat_path")
    messages_path = cred_messages_path or config.get("messages_path") or preset.get("messages_path")
    if not chat_path and base_url:
        chat_path = "/chat/completions" if base_url.rstrip("/").endswith("/v1") else "/v1/chat/completions"
    if not messages_path and base_url:
        messages_path = "/messages" if base_url.rstrip("/").endswith("/v1") else "/v1/messages"

    return {
        "provider": provider,
        "base_url": (base_url or "").rstrip("/"),
        "style": style,
        "plan": plan,
        "secret": secret,
        "credential_id": credential_id,
        "requires_secret": requires_secret,
        "model": model,
        "chat_path": chat_path or "",
        "messages_path": messages_path or "",
        "max_tokens_field": cred_max_tokens_field or config.get("max_tokens_field") or "max_tokens",
        "opencode_bin": config.get("opencode_bin") or "opencode",
        "timeout": config.get("agent", {}).get("timeout", 60),
    }
