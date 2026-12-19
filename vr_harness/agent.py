from __future__ import annotations

import json
import re
import secrets
import time
from typing import Any

from .config import resolve_data_dir
from .credentials import CredentialError, CredentialStore, provider_ready, resolve_provider, resolve_provider_chain
from .provider import ProviderClient, ProviderError
from .usage import normalize_usage, record_usage_audit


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
        self.fallback_resolved: list[dict[str, Any]] = []
        self.credential_error: str | None = None
        try:
            cred_store = CredentialStore(resolve_data_dir(config), config=config)
            chain = resolve_provider_chain(config, cred_store)
            self.resolved = chain[0]
            self.fallback_resolved = [r for r in chain[1:] if provider_ready(r)]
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
                "reasoning": resp.get("reasoning"),
                "usage": resp.get("usage"),
                "duration_ms": duration_ms,
                "parsed": parsed is not None,
            },
            stage=stage,
        )
        return parsed

    # ------------------------------------------------------- bounded tool loop
    def run_tool_loop(
        self,
        stage: str,
        system: str,
        prompt: str,
        *,
        tools: list[dict[str, Any]],
        handlers: dict[str, Any],
        purpose: str = "stage_tools",
        max_rounds: int | None = None,
        budget_seconds: float | None = None,
        approval_required: set[str] | None = None,
        approval_callback: Any = None,
    ) -> dict[str, Any]:
        """Run a bounded, audited tool-calling loop for a pipeline stage.

        `tools` are OpenAI-style function schemas. `handlers` maps tool names to
        callables accepting keyword arguments and returning a JSON-able dict.
        Every round and tool result is audited; the loop stops on final text,
        round budget, time budget, provider error or unavailable agent.
        """
        result: dict[str, Any] = {
            "available": False,
            "final_text": "",
            "turns": 0,
            "tool_trace": [],
            "reasoning": "",
            "stopped": None,
            "usage": {"tool_calls": 0, "estimated_tokens": 0},
            "approvals": [],
            "budgets": {},
        }
        if not self.available():
            self._audit(
                "agent.skipped",
                {
                    "purpose": purpose,
                    "reason": self.credential_error or "no credential configured",
                    "enabled": self.enabled,
                    "tool_loop": True,
                },
                stage=stage,
            )
            return result
        agent_cfg = (
            self.config.get("agent", {}) if isinstance(self.config, dict) else {}
        )
        rounds_limit = int(
            max_rounds if max_rounds is not None else agent_cfg.get("max_tool_rounds", 5)
        )
        rounds_limit = max(0, min(rounds_limit, 20))
        budget = float(
            budget_seconds
            if budget_seconds is not None
            else agent_cfg.get("budget_seconds", 120)
        )
        max_chars = int(agent_cfg.get("max_output_chars", 12000))
        # Restricted tool subset: agent.allowed_tools may be a list or per-stage dict.
        allowed_cfg = agent_cfg.get("allowed_tools")
        allowed_names: set[str] | None = None
        if isinstance(allowed_cfg, dict):
            allowed_cfg = allowed_cfg.get(stage, allowed_cfg.get("default"))
        if isinstance(allowed_cfg, list):
            allowed_names = {str(x) for x in allowed_cfg}
            tools = [
                t for t in tools
                if (t.get("function") or {}).get("name") in allowed_names
            ]
        max_tool_calls_cfg = agent_cfg.get("max_tool_calls", 12)
        max_tool_calls = int(max_tool_calls_cfg) if max_tool_calls_cfg not in (None, 0, "0") else 0
        token_budget_cfg = agent_cfg.get("token_budget", 0)
        token_budget = int(token_budget_cfg) if token_budget_cfg not in (None, 0, "0") else 0
        tool_call_count = 0
        estimated_tokens = 0
        approval_records: list[dict[str, Any]] = []
        approval_required = set(approval_required or set())
        auto_approve = bool(agent_cfg.get("auto_approve_target_actions", False))
        if agent_cfg.get("target_actions_require_approval", True) is False:
            approval_required = set()
        resolved = self.resolved or {}
        clients = [ProviderClient(resolved, session_id=self.session_id)] + [
            ProviderClient(item, session_id=self.session_id)
            for item in self.fallback_resolved
        ]
        meta = {
            "purpose": purpose,
            "provider": resolved.get("provider"),
            "model": resolved.get("model"),
            "base_url": resolved.get("base_url"),
            "style": resolved.get("style"),
            "credential_id": resolved.get("credential_id"),
            "session_id": self.session_id,
            "max_rounds": rounds_limit,
            "budget_seconds": budget,
            "max_tool_calls": max_tool_calls,
            "token_budget": token_budget,
            "approval_required": sorted(approval_required),
        }
        result["budgets"] = {
            "max_rounds": rounds_limit,
            "budget_seconds": budget,
            "max_tool_calls": max_tool_calls,
            "token_budget": token_budget,
            "allowed_tools": sorted(allowed_names) if allowed_names is not None else None,
        }
        self._audit("agent.loop.start", {**meta, "tools": [t["function"]["name"] for t in tools]}, stage=stage)
        result["available"] = True
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ]
        started = time.time()
        tool_trace: list[dict[str, Any]] = []
        reasoning_parts: list[str] = []
        final_text = ""
        stopped = "round_limit"
        turns = 0
        while turns < rounds_limit:
            if time.time() - started > budget:
                stopped = "time_budget"
                break
            if token_budget and estimated_tokens >= token_budget:
                stopped = "token_budget"
                break
            turns += 1
            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            round_reasoning: list[str] = []
            round_ok = False
            emitted_any = False
            last_exc: ProviderError | None = None
            for client_idx, client in enumerate(clients):
                emitted_this = False
                try:
                    for ev in client.chat_stream(
                        messages,
                        tools=tools or None,
                        max_tokens=self.max_tokens,
                        temperature=self.temperature,
                        timeout=max(5.0, budget - (time.time() - started)),
                        stream=False,
                    ):
                        emitted_this = True
                        emitted_any = True
                        etype = ev.get("type")
                        if etype == "text_delta":
                            text_parts.append(ev.get("text") or "")
                        elif etype == "reasoning_delta":
                            chunk = ev.get("text") or ""
                            round_reasoning.append(chunk)
                            reasoning_parts.append(chunk)
                        elif etype == "tool_calls":
                            tool_calls = ev.get("tool_calls") or []
                    round_ok = True
                    if client_idx > 0:
                        self._audit(
                            "agent.loop.fallback",
                            {
                                **meta,
                                "turn": turns,
                                "fallback_index": client_idx,
                                "provider": (client.resolved or {}).get("provider"),
                                "model": (client.resolved or {}).get("model"),
                            },
                            stage=stage,
                        )
                    break
                except ProviderError as exc:
                    last_exc = exc
                    if emitted_this or client_idx >= len(clients) - 1:
                        break
                    self._audit(
                        "agent.loop.retry",
                        {
                            **meta, "turn": turns, "error": str(exc)[:500],
                            "failed_provider": (client.resolved or {}).get("provider"),
                            "fallback_index": client_idx + 1,
                        },
                        stage=stage,
                    )
                    # reset partial state before trying the fallback
                    text_parts = []
                    round_reasoning = []
                    tool_calls = []
                    continue
            if not round_ok:
                self._audit(
                    "agent.loop.error",
                    {**meta, "turn": turns, "error": str(last_exc), "duration_ms": int((time.time() - started) * 1000)},
                    stage=stage,
                )
                stopped = "provider_error"
                result["error"] = str(last_exc or "provider error")
                break
            text = "".join(text_parts)
            round_chars = len(text) + sum(len(str(r)) for r in round_reasoning)
            estimated_tokens += max(1, round_chars // 4)
            if text:
                final_text = text
            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": text if text else None,
            }
            if tool_calls:
                assistant_msg["tool_calls"] = tool_calls
            else:
                assistant_msg["content"] = text
            messages.append(assistant_msg)
            self._audit(
                "agent.loop.turn",
                {
                    **meta,
                    "turn": turns,
                    "text": text,
                    "reasoning": "".join(round_reasoning) or None,
                    "tool_calls": [
                        {
                            "id": tc.get("id"),
                            "name": (tc.get("function") or {}).get("name"),
                            "arguments": (tc.get("function") or {}).get("arguments"),
                        }
                        for tc in tool_calls
                    ],
                },
                stage=stage,
            )
            if not tool_calls:
                stopped = "final"
                break
            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name") or ""
                raw_args = fn.get("arguments") or "{}"
                if time.time() - started > budget:
                    stopped = "time_budget"
                    break
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args if isinstance(raw_args, dict) else {})
                except Exception as exc:
                    args = None
                    err = f"invalid JSON arguments: {exc}"
                else:
                    err = None
                if max_tool_calls and tool_call_count >= max_tool_calls:
                    stopped = "tool_call_limit"
                    break
                if args is None or not isinstance(args, dict):
                    tool_result = {"error": err or "arguments must be a JSON object"}
                    ok = False
                elif name not in handlers or name not in {t["function"]["name"] for t in tools}:
                    tool_result = {"error": f"tool not available in this stage: {name}"}
                    ok = False
                elif name in approval_required:
                    approved = False
                    approver = "denied"
                    if approval_callback is not None:
                        try:
                            decision = approval_callback(stage, name, args)
                            approved = decision is True or (
                                isinstance(decision, dict) and bool(decision.get("approved"))
                            )
                            approver = "approval_handler"
                        except Exception as exc:
                            approved = False
                            approver = f"handler_error: {exc}"
                    elif auto_approve:
                        approved = True
                        approver = "auto_approve_target_actions"
                    else:
                        approved_actions = agent_cfg.get("approved_target_actions") or []
                        if isinstance(approved_actions, list) and name in approved_actions:
                            approved = True
                            approver = "config_allowlist"
                    record = {
                        "stage": stage,
                        "tool": name,
                        "arguments": args,
                        "approved": approved,
                        "approver": approver,
                        "at": time.time(),
                    }
                    approval_records.append(record)
                    result["approvals"].append(record)
                    self._audit("agent.loop.approval", {**meta, **record}, stage=stage)
                    if not approved:
                        tool_result = {
                            "error": (
                                f"target-side action '{name}' requires human approval; "
                                "denied by default (configure agent.approved_target_actions, "
                                "agent.auto_approve_target_actions, or an approval handler)"
                            ),
                            "approval_required": True,
                            "tool": name,
                        }
                        ok = False
                    else:
                        try:
                            tool_result = handlers[name](**args)
                            if not isinstance(tool_result, dict):
                                tool_result = {"result": tool_result}
                            ok = not bool(tool_result.get("error"))
                        except Exception as exc:
                            tool_result = {"error": f"{type(exc).__name__}: {exc}"}
                            ok = False
                else:
                    try:
                        tool_result = handlers[name](**args)
                        if not isinstance(tool_result, dict):
                            tool_result = {"result": tool_result}
                        ok = not bool(tool_result.get("error"))
                    except Exception as exc:
                        tool_result = {"error": f"{type(exc).__name__}: {exc}"}
                        ok = False
                entry = {
                    "turn": turns,
                    "name": name,
                    "arguments": args if isinstance(args, dict) else {},
                    "ok": ok,
                    "result_preview": json.dumps(tool_result, default=str)[:1000],
                }
                tool_trace.append(entry)
                self._audit(
                    "agent.loop.tool",
                    {
                        **meta,
                        **entry,
                        "result": json.loads(json.dumps(tool_result, default=str))
                        if len(json.dumps(tool_result, default=str)) <= max_chars
                        else {"truncated": True, "preview": json.dumps(tool_result, default=str)[:max_chars]},
                    },
                    stage=stage,
                )
                tool_call_count += 1
                content_raw = json.dumps(tool_result, default=str)
                estimated_tokens += max(1, len(content_raw) // 4)
                content = content_raw
                if len(content) > max_chars:
                    content = content[:max_chars] + "...[truncated]"
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id") or f"call_{turns}",
                        "name": name,
                        "content": content,
                    }
                )
            if stopped in ("time_budget", "tool_call_limit"):
                break
        norm_usage = normalize_usage(
            None,
            messages=messages,
            output_text=final_text,
            model=resolved.get("model"),
            config=self.config,
        )
        result.update(
            {
                "final_text": final_text,
                "turns": turns,
                "tool_trace": tool_trace,
                "reasoning": "".join(reasoning_parts),
                "stopped": stopped,
                "duration_ms": int((time.time() - started) * 1000),
                "usage": {
                    "tool_calls": tool_call_count,
                    "estimated_tokens": estimated_tokens,
                    "token_budget": token_budget,
                    "max_tool_calls": max_tool_calls,
                    "prompt_tokens": norm_usage["prompt_tokens"],
                    "completion_tokens": norm_usage["completion_tokens"],
                    "total_tokens": norm_usage["total_tokens"],
                    "cost_usd": norm_usage["cost_usd"],
                    "estimated": norm_usage["estimated"],
                },
                "approvals": approval_records,
            }
        )
        record_usage_audit(
            self.store, norm_usage,
            run_id=self.run_id, stage=stage,
            provider=resolved.get("provider"), model=resolved.get("model"),
            session_id=self.session_id,
        )
        self._audit(
            "agent.loop.finish",
            {
                **meta,
                "turns": turns,
                "stopped": stopped,
                "tool_calls": len(tool_trace),
                "duration_ms": result["duration_ms"],
                "usage": result["usage"],
                "approvals": len(approval_records),
                "final_text": final_text[:2000],
                "reasoning": result["reasoning"][:4000] or None,
            },
            stage=stage,
        )
        return result
