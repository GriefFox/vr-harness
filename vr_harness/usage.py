"""Token-usage estimation and optional cost accounting."""
from __future__ import annotations

from typing import Any

from .util import now_iso


def _chars(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value)
    try:
        import json

        return len(json.dumps(value, default=str))
    except Exception:
        return len(str(value))


def estimate_tokens(text: Any) -> int:
    return max(0, (_chars(text) + 3) // 4)


def _price_table(config: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(config, dict):
        return {}
    pricing = config.get("pricing")
    if isinstance(pricing, dict):
        return pricing
    billing = config.get("billing")
    if isinstance(billing, dict) and isinstance(billing.get("pricing"), dict):
        return billing["pricing"]
    return {}


def price_for_model(model: str | None, config: dict[str, Any] | None) -> dict[str, float]:
    table = _price_table(config)
    if not table:
        return {"input_per_million": 0.0, "output_per_million": 0.0}
    key = str(model or "")
    entry = table.get(key)
    if entry is None and "/" in key:
        entry = table.get(key.split("/", 1)[1])
    if entry is None:
        entry = table.get("default")
    if isinstance(entry, (int, float)):
        return {"input_per_million": float(entry), "output_per_million": float(entry)}
    if isinstance(entry, dict):
        return {
            "input_per_million": float(
                entry.get("input_per_million", entry.get("input", 0.0)) or 0.0
            ),
            "output_per_million": float(
                entry.get("output_per_million", entry.get("output", 0.0)) or 0.0
            ),
        }
    return {"input_per_million": 0.0, "output_per_million": 0.0}


def normalize_usage(
    raw: dict[str, Any] | None,
    *,
    messages: list[dict[str, Any]] | None = None,
    output_text: str | None = None,
    model: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize provider usage or estimate from messages/output text."""
    raw = raw if isinstance(raw, dict) else {}
    prompt = raw.get("prompt_tokens", raw.get("input_tokens"))
    completion = raw.get("completion_tokens", raw.get("output_tokens"))
    total = raw.get("total_tokens", raw.get("total"))
    estimated = False
    if prompt is None:
        prompt = estimate_tokens(messages or [])
        estimated = True
    if completion is None:
        completion = estimate_tokens(output_text or "")
        estimated = True
    try:
        prompt_i = int(prompt or 0)
        completion_i = int(completion or 0)
    except (TypeError, ValueError):
        prompt_i = completion_i = 0
    total_i = int(total) if isinstance(total, (int, float)) else prompt_i + completion_i
    prices = price_for_model(model, config)
    cost = (
        prompt_i / 1_000_000.0 * prices["input_per_million"]
        + completion_i / 1_000_000.0 * prices["output_per_million"]
    )
    return {
        "prompt_tokens": prompt_i,
        "completion_tokens": completion_i,
        "total_tokens": total_i,
        "estimated_tokens": prompt_i + completion_i,
        "estimated": estimated,
        "cost_usd": round(cost, 8),
        "pricing": prices,
        "model": model,
        "recorded_at": now_iso(),
    }


def record_usage_audit(
    store: Any,
    usage: dict[str, Any],
    *,
    run_id: str | None = None,
    stage: str = "chat",
    provider: str | None = None,
    model: str | None = None,
    session_id: str | None = None,
) -> None:
    """Persist a dedicated usage.recorded audit row (best effort)."""
    try:
        store.append_audit(
            run_id,
            stage,
            "usage.recorded",
            {
                "provider": provider,
                "model": model or usage.get("model"),
                "session_id": session_id,
                "usage": usage,
            },
        )
    except Exception:
        pass
