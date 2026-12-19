from __future__ import annotations

import json
import re
import secrets
import time
from typing import Any

from .config import resolve_data_dir
from .credentials import CredentialError, CredentialStore, provider_ready, resolve_provider
from .provider import ProviderClient, ProviderError


def parse_json_response(text: str) -> dict[str, Any] | None:
    if not isinstance(text, str) or not text.strip():
        return None
    cleaned = text.strip()
    # Strip markdown code fences if present.
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        try:
            obj = json.loads(cleaned[start : end + 1])
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
    return None


class Agent:
    """Auditable LLM agent layer backed by an OpenCode-style provider subscription."""

    def __init__(
        self,
        config: dict[str, Any],
        store: Any,
        run_id: str | None = None,
        *,
        stage: str | None = None,
        enabled: bool | None = None,
        session_id: str | None = None,
    ):
        self.config = config
        self.store = store
        self.run_id = run_id
        self.stage = stage
        agent_cfg = config.get("agent", {}) if isinstance(config, dict) else {}
        self.enabled = bool(agent_cfg.get("enabled", True)) if enabled is None else bool(enabled)
        self.max_tokens = int(agent_cfg.get("max_tokens", 1500))
        self.temperature = float(agent_cfg.get("temperature", 0.2))
        if session_id:
            self.session_id = session_id
        elif run_id:
            self.session_id = "ses_" + re.sub(r"[^A-Za-z0-9]", "", run_id)[-20:]
        else:
            self.session_id = "ses_" + secrets.token_hex(8)
        self.resolved: dict[str, Any] | None = None
        self.credential_error: str | None = None
        try:
            cred_store = CredentialStore(resolve_data_dir(config))
            self.resolved = resolve_provider(config, cred_store)
        except CredentialError as exc:
            self.credential_error = str(exc)
        if not self.enabled:
            self.credential_error = self.credential_error or "agent disabled"

    def available(self) -> bool:
        return bool(self.enabled and provider_ready(self.resolved))

    def _audit(self, kind: str, payload: dict[str, Any], stage: str | None = None) -> None:
        self.store.append_audit(self.run_id, stage or self.stage, kind, payload)

    def complete_json(
        self,
        stage: str,
        system: str,
        prompt: str,
        *,
        purpose: str = "",
    ) -> dict[str, Any] | None:
        """Ask the LLM for a JSON object. Returns None if unavailable or invalid."""
        if not self.available():
            self._audit(
                "agent.skipped",
                {
                    "purpose": purpose,
                    "reason": self.credential_error or "no credential configured",
                    "enabled": self.enabled,
                    "provider": (self.resolved or {}).get("provider"),
                },
                stage=stage,
            )
            return None
        resolved = self.resolved or {}
        client = ProviderClient(resolved, session_id=self.session_id)
        meta = {
            "purpose": purpose,
            "provider": resolved.get("provider"),
            "model": resolved.get("model"),
            "base_url": resolved.get("base_url"),
            "style": resolved.get("style"),
            "credential_id": resolved.get("credential_id"),
            "session_id": self.session_id,
        }
        self._audit("agent.request", {**meta, "system": system, "prompt": prompt}, stage=stage)
        started = time.time()
        try:
            resp = client.complete(
                prompt,
                system=system,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
            )
        except ProviderError as exc:
            self._audit(
                "agent.error",
                {**meta, "error": str(exc), "duration_ms": int((time.time() - started) * 1000)},
                stage=stage,
            )
            return None
        duration_ms = int((time.time() - started) * 1000)
        text = resp.get("text", "")
        parsed = parse_json_response(text)
        self._audit(
            "agent.response",
            {
                **meta,
                "text": text,
                "usage": resp.get("usage"),
                "duration_ms": duration_ms,
                "parsed": parsed is not None,
            },
            stage=stage,
        )
        return parsed
