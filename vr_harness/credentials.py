from __future__ import annotations

import base64
import copy
import os
import secrets
import shutil
import subprocess
import time
from datetime import datetime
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


SENSITIVE_CRED_FIELDS = ("secret", "refresh_token", "id_token")


def _keyring_available() -> str | None:
    try:
        import importlib.util

        if importlib.util.find_spec("keyring"):
            return "keyring"
    except Exception:
        pass
    if shutil.which("secret-tool"):
        return "secret-tool"
    return None


def _keyring_set(name: str, value: str) -> None:
    backend = _keyring_available()
    if backend == "keyring":
        import keyring  # type: ignore

        keyring.set_password("vr-harness", name, value)
        return
    if backend == "secret-tool":
        proc = subprocess.run(
            ["secret-tool", "store", "--label", f"vr-harness {name}", "service", "vr-harness", "username", name],
            input=value, text=True, capture_output=True, timeout=10,
        )
        if proc.returncode != 0:
            raise CredentialError(f"secret-tool store failed: {(proc.stderr or '').strip()[:200]}")
        return
    raise CredentialError("OS keyring backend unavailable (install python keyring or libsecret secret-tool)")


def _keyring_get(name: str) -> str | None:
    backend = _keyring_available()
    if backend == "keyring":
        import keyring  # type: ignore

        return keyring.get_password("vr-harness", name)
    if backend == "secret-tool":
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", "vr-harness", "username", name],
            text=True, capture_output=True, timeout=10,
        )
        return (proc.stdout or "").rstrip("\n") if proc.returncode == 0 and proc.stdout else None
    return None


def _keyring_delete(name: str) -> None:
    backend = _keyring_available()
    try:
        if backend == "keyring":
            import keyring  # type: ignore

            keyring.delete_password("vr-harness", name)
        elif backend == "secret-tool":
            subprocess.run(
                ["secret-tool", "clear", "service", "vr-harness", "username", name],
                capture_output=True, timeout=10,
            )
    except Exception:
        pass


class CredentialStore:
    """OpenCode-style provider credential/subscription store.

    Supports API keys and subscription/OAuth tokens. Secrets can be stored
    directly, encrypted at rest (openssl AES-256-CBC/PBKDF2), or in the OS
    keyring (`VR_HARNESS_CREDENTIAL_STORE=file|encrypted|keyring`). Secrets may
    also be `{env:NAME}` references. File mode is 0600.
    """

    def __init__(
        self,
        data_dir: str | Path,
        *,
        backend: str | None = None,
        passphrase: str | None = None,
        config: dict[str, Any] | None = None,
    ):
        self.data_dir = Path(data_dir).expanduser()
        self.path = self.data_dir / "credentials.json"
        cred_cfg = (config or {}).get("credentials") if isinstance(config, dict) else {}
        cred_cfg = cred_cfg if isinstance(cred_cfg, dict) else {}
        chosen = (
            backend
            or os.environ.get("VR_HARNESS_CREDENTIAL_STORE")
            or cred_cfg.get("backend")
            or "file"
        )
        self.backend = str(chosen).strip().lower()
        if self.backend == "auto":
            if _keyring_available():
                self.backend = "keyring"
            elif os.environ.get("VR_HARNESS_CREDENTIAL_PASSPHRASE") or (self.data_dir / "credential.key").is_file():
                self.backend = "encrypted"
            else:
                self.backend = "file"
        if self.backend not in ("file", "encrypted", "keyring"):
            self.backend = "file"
        self.passphrase = (
            passphrase
            or os.environ.get("VR_HARNESS_CREDENTIAL_PASSPHRASE")
            or cred_cfg.get("passphrase")
        )
        self.key_file = self.data_dir / "credential.key"
        self.data: dict[str, Any] = {"active": {}, "credentials": []}
        self._load()

    # ------------------------------------------------------ secret backends
    def _openssl_key_ref(self) -> tuple[str, str | None]:
        if self.passphrase:
            return "env:VR_HARNESS_CREDENTIAL_PASSPHRASE", str(self.passphrase)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.key_file.is_file():
            self.key_file.write_text(secrets.token_urlsafe(32) + "\n", encoding="utf-8")
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass
        return f"file:{self.key_file}", None

    def _openssl(self, data: bytes, *, decrypt: bool, timeout: float = 10.0) -> bytes:
        binary = shutil.which("openssl")
        if not binary:
            raise CredentialError("encrypted credential store requires the openssl CLI")
        key_ref, env_pass = self._openssl_key_ref()
        args = [
            binary, "enc", "-aes-256-cbc", "-salt", "-pbkdf2",
            "-pass", key_ref,
        ]
        if decrypt:
            args.append("-d")
        env = dict(os.environ)
        if env_pass:
            env["VR_HARNESS_CREDENTIAL_PASSPHRASE"] = env_pass
        proc = subprocess.run(
            args, input=data, capture_output=True, timeout=timeout, env=env
        )
        if proc.returncode != 0:
            raise CredentialError(
                "credential decryption failed (wrong passphrase/key?)"
                if decrypt
                else f"credential encryption failed: {(proc.stderr or b'').decode('utf-8', 'replace')[:200]}"
            )
        return proc.stdout

    def _encrypt_value(self, value: str) -> str:
        if not value or str(value).startswith("{env:"):
            return value
        ct = self._openssl(str(value).encode("utf-8"), decrypt=False)
        return "enc:v1:" + base64.b64encode(ct).decode("ascii")

    def _decrypt_value(self, value: str) -> str:
        if not isinstance(value, str) or not value.startswith("enc:v1:"):
            return value
        raw = base64.b64decode(value[len("enc:v1:") :])
        return self._openssl(raw, decrypt=True).decode("utf-8", "replace")

    def _serialize(self) -> dict[str, Any]:
        data = copy.deepcopy(self.data)
        if self.backend == "file":
            return data
        for rec in data.get("credentials", []):
            cid = str(rec.get("id") or "")
            for field in SENSITIVE_CRED_FIELDS:
                val = rec.get(field)
                if not val or not isinstance(val, str) or val.startswith("{env:"):
                    continue
                if self.backend == "keyring":
                    kname = f"{cid}:{field}"
                    _keyring_set(kname, val)
                    rec[field] = "keyring:" + kname
                elif self.backend == "encrypted":
                    rec[field] = self._encrypt_value(val)
        return data

    def _load(self) -> None:
        if not self.path.is_file():
            return
        data = read_json(self.path)
        if not isinstance(data, dict):
            return
        creds = list(data.get("credentials") or [])
        for rec in creds:
            for field in SENSITIVE_CRED_FIELDS:
                val = rec.get(field)
                if not isinstance(val, str):
                    continue
                if val.startswith("keyring:"):
                    fetched = _keyring_get(val[len("keyring:") :])
                    if fetched is not None:
                        rec[field] = fetched
                elif val.startswith("enc:v1:"):
                    try:
                        rec[field] = self._decrypt_value(val)
                    except CredentialError:
                        rec[field] = None
        self.data = {
            "active": dict(data.get("active") or {}),
            "credentials": creds,
        }

    def _save(self) -> None:
        payload = self._serialize()
        write_json(self.path, payload, mode=0o600)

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
        if self.backend == "keyring":
            for field in SENSITIVE_CRED_FIELDS:
                _keyring_delete(f"{credential_id}:{field}")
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

    def update_oauth_token(self, credential_id: str, token: dict[str, Any]) -> dict[str, Any] | None:
        """Persist refreshed OAuth token material while preserving credential id."""
        rec = self.get(credential_id)
        if not rec:
            return None
        if token.get("access_token"):
            rec["secret"] = str(token["access_token"])
        if token.get("refresh_token"):
            rec["refresh_token"] = str(token["refresh_token"])
        if token.get("token_type"):
            rec["token_type"] = token["token_type"]
        if token.get("scope"):
            rec["scope"] = token["scope"]
        if token.get("id_token"):
            rec["id_token"] = token["id_token"]
        if token.get("expires_in") is not None:
            rec["expires_in"] = token["expires_in"]
            try:
                rec["expires_at"] = time.time() + float(token["expires_in"])
            except (TypeError, ValueError):
                pass
        oauth_meta = dict(rec.get("oauth") or {})
        oauth_meta["refreshed_at"] = now_iso()
        rec["oauth"] = oauth_meta
        rec["token_updated_at"] = now_iso()
        self._save()
        return rec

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


def credential_expired(cred: dict[str, Any], skew_seconds: float = 30.0) -> bool:
    expires_at = cred.get("expires_at")
    if expires_at is None:
        expires_in = cred.get("expires_in")
        if expires_in is None:
            return False
        try:
            expires_at = float(expires_in) + datetime.fromisoformat(str(cred.get("created_at"))).timestamp()
        except Exception:
            return False
    try:
        return float(expires_at) <= time.time() + skew_seconds
    except (TypeError, ValueError):
        return False


def refresh_oauth_if_needed(
    store: CredentialStore,
    cred: dict[str, Any] | None,
    config: dict[str, Any],
) -> dict[str, Any] | None:
    """Refresh an expired OAuth credential when refresh metadata is available."""
    if not cred or cred.get("kind") not in ("oauth", "subscription"):
        return cred
    refresh_token = cred.get("refresh_token")
    if not refresh_token:
        return cred
    oauth_meta = dict(cred.get("oauth") or {})
    oauth_cfg = (config or {}).get("oauth", {}) if isinstance(config, dict) else {}
    providers = oauth_cfg.get("providers", {}) if isinstance(oauth_cfg, dict) else {}
    provider_meta = providers.get(cred.get("provider")) if isinstance(providers, dict) else None
    if not isinstance(provider_meta, dict):
        provider_meta = {}
    should_refresh = credential_expired(cred)
    missing_expiry = cred.get("expires_at") is None and cred.get("expires_in") is None
    if not should_refresh and missing_expiry:
        policy = oauth_cfg if isinstance(oauth_cfg, dict) else {}
        refresh_missing = (
            bool(policy.get("refresh_without_expiry"))
            or bool(provider_meta.get("refresh_without_expiry"))
            or bool(oauth_meta.get("refresh_without_expiry"))
        )
        interval = float(
            policy.get("refresh_interval_seconds")
            or provider_meta.get("refresh_interval_seconds")
            or oauth_meta.get("refresh_interval_seconds")
            or 300
        )
        last = oauth_meta.get("refreshed_at") or cred.get("token_updated_at") or cred.get("created_at")
        try:
            last_ts = datetime.fromisoformat(str(last).replace("Z", "+00:00")).timestamp() if last else 0.0
        except Exception:
            last_ts = 0.0
        if refresh_missing and (time.time() - last_ts) >= max(1.0, interval):
            should_refresh = True
    if not should_refresh:
        return cred
    token_endpoint = oauth_meta.get("token_endpoint") or provider_meta.get("token_endpoint")
    client_id = oauth_meta.get("client_id") or provider_meta.get("client_id")
    if not token_endpoint or not client_id:
        return cred
    from .oauth import OAuthError, refresh_access_token

    try:
        token = refresh_access_token(
            token_endpoint=str(token_endpoint),
            client_id=str(client_id),
            refresh_token=str(refresh_token),
            scope=cred.get("scope") or provider_meta.get("scope"),
            timeout=float(provider_meta.get("timeout", 30)),
        )
    except OAuthError as exc:
        raise CredentialError(
            f"OAuth token refresh failed for provider '{cred.get('provider')}': {exc}"
        ) from exc
    store.update_oauth_token(str(cred["id"]), token)
    return store.get(str(cred["id"])) or cred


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

    if cred is not None and store is not None:
        cred = refresh_oauth_if_needed(store, cred, config)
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
        "local_server_url": config.get("local_server_url") or (cred.get("local_server_url") if cred else None) or "",
        "local_chat_path": config.get("local_chat_path") or (cred.get("local_chat_path") if cred else None) or "",
        "timeout": config.get("agent", {}).get("timeout", 60),
        "resilience": dict(config.get("resilience") or {}) if isinstance(config.get("resilience"), dict) else {},
    }


def resolve_provider_chain(
    config: dict[str, Any], store: CredentialStore | None = None
) -> list[dict[str, Any]]:
    """Resolve primary provider plus configured fallback provider/model chain."""
    chain: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    primary = resolve_provider(config, store)
    key = (
        primary.get("provider"), primary.get("model"),
        primary.get("base_url"), primary.get("credential_id"),
    )
    chain.append(primary)
    seen.add(key)
    raw_fallbacks = config.get("fallbacks")
    if not isinstance(raw_fallbacks, list):
        raw_fallbacks = []
    for item in raw_fallbacks[:8]:
        if not isinstance(item, dict):
            continue
        sub = copy.deepcopy(config)
        sub.pop("fallbacks", None)
        for k, v in item.items():
            if v is not None:
                sub[k] = v
        try:
            resolved = resolve_provider(sub, store)
        except CredentialError:
            continue
        key = (
            resolved.get("provider"), resolved.get("model"),
            resolved.get("base_url"), resolved.get("credential_id"),
        )
        if key in seen:
            continue
        seen.add(key)
        resolved["fallback_of"] = primary.get("provider")
        chain.append(resolved)
    return chain
