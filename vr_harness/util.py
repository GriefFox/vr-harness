from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def json_dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=False, default=str)


def read_json(path: str | Path) -> Any:
    with open(Path(path).expanduser(), "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str | Path, obj: Any, mode: int | None = None) -> None:
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False, default=str)
        fh.write("\n")
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, p)


ENV_REF_RE = re.compile(r"^\{env:([A-Za-z_][A-Za-z0-9_]*)\}$")


def resolve_env_ref(value: Any) -> Any:
    """Resolve OpenCode-style `{env:NAME}` references."""
    if isinstance(value, str):
        m = ENV_REF_RE.match(value)
        if m:
            return os.environ.get(m.group(1))
        return value
    if isinstance(value, list):
        return [resolve_env_ref(v) for v in value]
    if isinstance(value, dict):
        return {k: resolve_env_ref(v) for k, v in value.items()}
    return value


def deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"(?i)(x-api-key\s*[:=]\s*)([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{8,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{12,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
]


def redact_secrets(text: str, secrets: Iterable[str | None] | None = None) -> str:
    """Redact known secrets plus common token shapes from text."""
    out = str(text)
    for secret in secrets or []:
        if secret and len(str(secret)) >= 4:
            out = out.replace(str(secret), "[REDACTED]")
    for pat in SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(lambda m: m.group(1) + "[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def redact(text: str, secret: str | None) -> str:
    if secret and str(secret) in text:
        text = text.replace(str(secret), "[REDACTED]")
    return redact_secrets(text, [secret]) if secret else redact_secrets(text)


def redact_obj(value: Any, secrets: Iterable[str | None] | None = None) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, secrets)
    if isinstance(value, list):
        return [redact_obj(v, secrets) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() in ("secret", "api_key", "refresh_token", "id_token", "authorization"):
                out[k] = "[REDACTED]" if v else v
            elif str(k).lower() in ("password", "passphrase"):
                out[k] = "[REDACTED]" if v else v
            else:
                out[k] = redact_obj(v, secrets)
        return out
    return value
