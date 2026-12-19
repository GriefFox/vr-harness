from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__
from .util import redact


class ProviderError(RuntimeError):
    pass


_LOCAL_MODEL_CACHE: dict[str, Any] = {"at": 0.0, "models": []}
_LOCAL_MODEL_LOCK = threading.Lock()
_LOCAL_MODEL_TTL = 60.0


class ProviderClient:
    """Minimal OpenAI Chat Completions / Anthropic Messages HTTP client.

    Built for OpenCode Console endpoints and compatible providers:
    - OpenAI-style base URL:  POST {base}/openai/v1/chat/completions
    - Anthropic style:        POST {base}/anthropic/v1/messages
    - Sends `x-opencode-session` to keep Console prompt cache routing stable.
    """

    def __init__(self, resolved: dict[str, Any], session_id: str | None = None):
        self.resolved = resolved
        self.session_id = session_id
        self.secret = resolved.get("secret")
        self.last_retry_info: list[dict[str, Any]] = []

    @property
    def style(self) -> str:
        return self.resolved.get("style", "openai")

    def is_local_server(self) -> bool:
        if self.resolved.get("local_server_url") and self.resolved.get("local_chat_path"):
            return False
        return self.style == "opencode-server" or self.resolved.get("provider") == "opencode-server"

    def _local_http_configured(self) -> bool:
        return bool(self.resolved.get("local_server_url") and self.resolved.get("local_chat_path"))

    # ------------------------------------------------ local OpenCode server
    def _opencode_cli_json(self, args: list[str], timeout: float | None = None) -> Any:
        binary = self.resolved.get("opencode_bin") or "opencode"
        cmd = [binary, "api", *args]
        timeout_s = float(timeout or self.resolved.get("timeout") or 120)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except FileNotFoundError as exc:
            raise ProviderError(
                "`opencode` CLI not found; install OpenCode and run `opencode auth login`"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise ProviderError(f"opencode api timed out after {timeout_s}s") from exc
        if proc.returncode != 0:
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            message = combined
            for text in (proc.stdout or "", proc.stderr or ""):
                i, j = text.find("{"), text.rfind("}")
                if i >= 0 and j > i:
                    try:
                        obj = json.loads(text[i : j + 1])
                        if isinstance(obj, dict):
                            err = obj.get("message") or obj.get("error") or obj
                            if isinstance(err, dict):
                                err = err.get("message") or json.dumps(err)
                            message = str(err)
                            break
                    except Exception:
                        pass
            message = redact(" ".join(message.split()), self.secret)[:800]
            hint = ""
            low = message.lower()
            if "balance" in low or "go subscription" in low or "rate_limit" in low:
                hint = (
                    " (tip: select an OpenCode Go model, e.g. `--model opencode-go/deepseek-v4.1-flash`; "
                    "models: `opencode api get /api/model`)"
                )
            raise ProviderError(f"opencode api failed (exit {proc.returncode}): {message}{hint}")
        raw = (proc.stdout or "").strip()
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            i, j = raw.find("{"), raw.rfind("}")
            if i >= 0 and j > i:
                try:
                    return json.loads(raw[i : j + 1])
                except json.JSONDecodeError:
                    pass
            raise ProviderError(
                f"opencode api returned non-JSON: {redact(raw[:400], self.secret)}"
            )

    def _local_models(self, timeout: float | None = None) -> list[dict[str, Any]]:
        now = time.monotonic()
        with _LOCAL_MODEL_LOCK:
            if _LOCAL_MODEL_CACHE["models"] and now - _LOCAL_MODEL_CACHE["at"] < _LOCAL_MODEL_TTL:
                return list(_LOCAL_MODEL_CACHE["models"])
        payload = self._opencode_cli_json(["get", "/api/model"], timeout=timeout)
        models: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, dict):
                data = data.get("models") or data.get("items") or []
            if isinstance(data, list):
                models = [m for m in data if isinstance(m, dict)]
        elif isinstance(payload, list):
            models = [m for m in payload if isinstance(m, dict)]
        with _LOCAL_MODEL_LOCK:
            _LOCAL_MODEL_CACHE["at"] = time.monotonic()
            _LOCAL_MODEL_CACHE["models"] = list(models)
        return models

    def _resolve_local_model(self, timeout: float | None = None) -> dict[str, Any] | None:
        model_str = self.resolved.get("model")
        if model_str:
            model_str = str(model_str).strip()
            variant = None
            if "#" in model_str:
                model_str, variant = model_str.split("#", 1)
            if "/" in model_str:
                provider_id, model_id = model_str.split("/", 1)
                ref: dict[str, Any] = {"id": model_id, "providerID": provider_id}
                if variant:
                    ref["variant"] = variant
                return ref
            for m in self._local_models(timeout):
                if m.get("id") == model_str or m.get("modelID") == model_str:
                    provider_id = str(m.get("providerID") or "opencode")
                    model_id = str(m.get("modelID") or m.get("id"))
                    ref = {"id": model_id, "providerID": provider_id}
                    if variant:
                        ref["variant"] = variant
                    self.resolved["model"] = f"{provider_id}/{model_str}"
                    return ref
            raise ProviderError(
                f"model '{model_str}' not found in the local OpenCode model list; "
                "use a provider/model id such as `opencode-go/deepseek-v4.1-flash` "
                "(list with `opencode api get /api/model`)"
            )
        # No model configured: prefer the OpenCode Go subscription models.
        try:
            models = self._local_models(timeout)
        except ProviderError:
            models = []
        go_models = [
            m
            for m in models
            if m.get("providerID") == "opencode-go"
            and m.get("enabled", True)
            and m.get("status") not in ("disabled", "unavailable")
        ]
        if go_models:
            pick = next(
                (m for m in go_models if m.get("id") == "deepseek-v4.1-flash"),
                next((m for m in go_models if m.get("id") == "kimi-k3.1-pro"), go_models[0]),
            )
            provider_id = str(pick.get("providerID") or "opencode-go")
            model_id = str(pick.get("modelID") or pick.get("id"))
            self.resolved["model"] = f"{provider_id}/{model_id}"
            return {"id": model_id, "providerID": provider_id}
        try:
            payload = self._opencode_cli_json(["get", "/api/model/default"], timeout=timeout)
        except ProviderError:
            payload = None
        default = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(default, dict) and default.get("id"):
            provider_id = str(default.get("providerID") or "opencode")
            model_id = str(default.get("modelID") or default.get("id"))
            self.resolved["model"] = f"{provider_id}/{model_id}"
            return {"id": model_id, "providerID": provider_id}
        return None

    def _local_generate(self, prompt: str, timeout: float | None = None) -> dict[str, Any]:
        ref = self._resolve_local_model(timeout)
        body: dict[str, Any] = {"prompt": prompt}
        if ref:
            body["model"] = ref
        payload = self._opencode_cli_json(
            [
                "post",
                "/api/experimental/generate/text",
                "--data",
                json.dumps(body),
            ],
            timeout=timeout,
        )
        text = None
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, dict) and isinstance(data.get("text"), str):
                text = data["text"]
            elif isinstance(payload.get("text"), str):
                text = payload["text"]
        if text is None:
            raise ProviderError(
                "unexpected response from OpenCode generate/text: "
                + redact(str(payload)[:400], self.secret)
            )
        return {
            "text": text,
            "usage": None,
            "model": ref.get("id") if isinstance(ref, dict) else None,
            "provider": "opencode-server",
            "raw": payload,
        }

    @staticmethod
    def _local_chat_prompt(
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        system: str | None,
    ) -> str:
        sys_parts: list[str] = []
        if system:
            sys_parts.append(system)
        convo: list[str] = []
        for msg in messages:
            role = msg.get("role")
            content = ProviderClient._content_to_text(msg.get("content"))
            if role == "system":
                if content:
                    sys_parts.append(content)
            elif role == "assistant":
                if content:
                    convo.append("ASSISTANT: " + content)
                calls = msg.get("tool_calls") or []
                if calls:
                    compact_calls = []
                    for c in calls:
                        fn = c.get("function") or {}
                        compact_calls.append(
                            {
                                "id": c.get("id"),
                                "name": fn.get("name"),
                                "arguments": fn.get("arguments"),
                            }
                        )
                    convo.append(
                        "ASSISTANT TOOL_CALLS: "
                        + json.dumps(compact_calls, ensure_ascii=False)
                    )
            elif role == "tool":
                name = msg.get("name") or msg.get("tool_call_id") or "tool"
                convo.append(f"TOOL_RESULT ({name}): {content}")
            else:
                convo.append("USER: " + content)

        parts: list[str] = []
        if sys_parts:
            parts.append("\n\n".join(sys_parts))
        parts.append("CONVERSATION:\n" + "\n\n".join(convo))
        if tools:
            schema_list = []
            for t in tools:
                fn = t.get("function") if isinstance(t, dict) else None
                if isinstance(fn, dict):
                    schema_list.append(
                        {
                            "name": fn.get("name"),
                            "description": fn.get("description", ""),
                            "parameters": fn.get("parameters", {}),
                        }
                    )
            parts.append(
                "Available tools (JSON schemas):\n"
                + json.dumps(schema_list, ensure_ascii=False)
            )
            parts.append(
                "Respond with ONLY one JSON object and no markdown fences or extra prose:\n"
                '{"text": "reply shown to the user (may be empty)", '
                '"tool_calls": [{"name": "tool_name", "arguments": {...}}]}\n'
                "Rules:\n"
                "- If no tool is needed, use \"tool_calls\": [] and put the answer in \"text\".\n"
                "- Use only tools from the list; arguments must match the schema.\n"
                "- After a TOOL_RESULT, either call another tool or give the final answer.\n"
                "- Do not include tool_calls and final user answer together unless needed."
            )
        else:
            parts.append("Reply normally as plain text.")
        return "\n\n".join(p for p in parts if p)

    @staticmethod
    def _parse_local_chat_output(
        text: str, tools_enabled: bool
    ) -> tuple[str, list[dict[str, Any]], str | None]:
        raw = text.strip()
        if not tools_enabled:
            return raw, [], None
        cleaned = raw
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        obj: dict[str, Any] | None = None
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            i, j = cleaned.find("{"), cleaned.rfind("}")
            if i >= 0 and j > i:
                try:
                    parsed = json.loads(cleaned[i : j + 1])
                    if isinstance(parsed, dict):
                        obj = parsed
                except json.JSONDecodeError:
                    obj = None
        if obj is None:
            return raw, [], None
        if not any(k in obj for k in ("text", "tool_calls", "tools", "reasoning", "thinking")):
            return raw, [], None
        text_out = obj.get("text") if isinstance(obj.get("text"), str) else ""
        reasoning_out = None
        for rkey in ("reasoning", "reasoning_content", "thinking"):
            rval = obj.get(rkey)
            if isinstance(rval, str) and rval.strip():
                reasoning_out = rval
                break
            if isinstance(rval, dict) and isinstance(rval.get("text"), str):
                reasoning_out = rval["text"]
                break
        raw_calls = obj.get("tool_calls") or obj.get("tools") or []
        if isinstance(raw_calls, dict):
            raw_calls = [raw_calls]
        calls: list[dict[str, Any]] = []
        if isinstance(raw_calls, list):
            for i, c in enumerate(raw_calls):
                if not isinstance(c, dict):
                    continue
                fn = c.get("function") if isinstance(c.get("function"), dict) else {}
                name = c.get("name") or fn.get("name")
                if not name:
                    continue
                args = c.get("arguments") if "arguments" in c else fn.get("arguments")
                if args is None:
                    args = c.get("input") if "input" in c else {}
                if isinstance(args, str):
                    args_str = args
                else:
                    args_str = json.dumps(args)
                calls.append(
                    {
                        "id": str(c.get("id") or f"call_local_{i + 1}"),
                        "type": "function",
                        "function": {"name": str(name), "arguments": args_str or "{}"},
                    }
                )
        return text_out, calls, reasoning_out

    def _chat_stream_local(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        system: str | None,
        max_tokens: int,
        temperature: float,
        timeout: float | None,
    ) -> Any:
        del max_tokens, temperature  # one-shot generate/text has no knobs
        prompt = self._local_chat_prompt(messages, tools, system)
        text = self._local_generate(prompt, timeout=timeout)["text"]
        text_out, calls, reasoning = self._parse_local_chat_output(text, bool(tools))
        if reasoning:
            yield {"type": "reasoning_delta", "text": reasoning}
        if text_out:
            yield {"type": "text_delta", "text": text_out}
        if calls:
            yield {"type": "tool_calls", "tool_calls": calls}
        yield {"type": "done", "stop_reason": "tool_calls" if calls else "stop"}

    def endpoint(self) -> str:
        if self._local_http_configured():
            base = str(self.resolved["local_server_url"]).rstrip("/")
            path = str(self.resolved["local_chat_path"])
            if not path.startswith("/"):
                path = "/" + path
            return base + path
        base = self.resolved["base_url"].rstrip("/")
        if self.style == "anthropic":
            path = self.resolved["messages_path"]
        else:
            path = self.resolved["chat_path"]
        if not path.startswith("/"):
            path = "/" + path
        return base + path

    def _headers(self, accept: str = "application/json") -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": accept,
            "User-Agent": f"vr-harness/{__version__}",
        }
        if self.session_id:
            headers["x-opencode-session"] = self.session_id
        if not self.secret and self._local_http_configured():
            return headers
        if not self.secret:
            raise ProviderError(
                "no LLM credential configured; run `vr-harness credentials add` or set OPENCODE_API_KEY"
            )
        if self.style == "anthropic":
            headers["x-api-key"] = self.secret
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = f"Bearer {self.secret}"
        return headers

    def _body(
        self,
        system: str | None,
        prompt: str,
        max_tokens: int,
        temperature: float,
    ) -> dict[str, Any]:
        model = self.resolved.get("model") or "gpt-5-mini"
        if self.style == "anthropic":
            body: dict[str, Any] = {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
            if system:
                body["system"] = system
            return body
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        field_name = self.resolved.get("max_tokens_field") or "max_tokens"
        return {
            "model": model,
            field_name: max_tokens,
            "temperature": temperature,
            "messages": messages,
        }

    def _resilience(self) -> dict[str, Any]:
        r = self.resolved.get("resilience") if isinstance(self.resolved.get("resilience"), dict) else {}
        try:
            max_retries = max(0, min(int(r.get("max_retries", 2)), 8))
        except (TypeError, ValueError):
            max_retries = 2
        try:
            backoff = max(0.0, min(float(r.get("backoff_seconds", 0.5)), 30.0))
        except (TypeError, ValueError):
            backoff = 0.5
        try:
            max_backoff = max(0.0, min(float(r.get("max_backoff_seconds", 8.0)), 60.0))
        except (TypeError, ValueError):
            max_backoff = 8.0
        statuses = r.get("retry_statuses") or [408, 425, 429, 500, 502, 503, 504]
        try:
            max_retry_after = max(0.0, min(float(r.get("max_retry_after", 30.0)), 120.0))
        except (TypeError, ValueError):
            max_retry_after = 30.0
        return {
            "max_retries": max_retries,
            "backoff_seconds": backoff,
            "max_backoff_seconds": max_backoff,
            "retry_statuses": {int(x) for x in statuses if str(x).isdigit()},
            "max_retry_after": max_retry_after,
            "respect_retry_after": bool(r.get("respect_retry_after", True)),
        }

    def _urlopen_with_retries(self, req: Any, url: str, timeout: float) -> Any:
        cfg = self._resilience()
        attempts = cfg["max_retries"] + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                return urllib.request.urlopen(req, timeout=float(timeout))
            except urllib.error.HTTPError as exc:
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                retryable = exc.code in cfg["retry_statuses"] or exc.code == 429
                if retryable and attempt < attempts - 1:
                    wait = min(cfg["max_backoff_seconds"], cfg["backoff_seconds"] * (2 ** attempt))
                    if cfg["respect_retry_after"]:
                        ra = exc.headers.get("Retry-After") if exc.headers else None
                        if ra:
                            try:
                                wait = min(cfg["max_retry_after"], max(wait, float(ra)))
                            except (TypeError, ValueError):
                                pass
                    self.last_retry_info.append({
                        "attempt": attempt + 1, "status": exc.code, "wait_s": round(wait, 3),
                        "url": url, "at": time.time(),
                    })
                    time.sleep(wait)
                    last_exc = exc
                    continue
                err_body = redact(err_body, self.secret)[:1000]
                raise ProviderError(f"HTTP {exc.code} from {url}: {err_body}") from exc
            except urllib.error.URLError as exc:
                reason = redact(str(exc.reason), self.secret)
                if attempt < attempts - 1:
                    wait = min(cfg["max_backoff_seconds"], cfg["backoff_seconds"] * (2 ** attempt))
                    self.last_retry_info.append({
                        "attempt": attempt + 1, "error": reason[:200],
                        "wait_s": round(wait, 3), "url": url, "at": time.time(),
                    })
                    time.sleep(wait)
                    last_exc = exc
                    continue
                raise ProviderError(f"request to {url} failed: {reason}") from exc
            except socket.timeout as exc:
                if attempt < attempts - 1:
                    wait = min(cfg["max_backoff_seconds"], cfg["backoff_seconds"] * (2 ** attempt))
                    self.last_retry_info.append({
                        "attempt": attempt + 1, "error": "timeout",
                        "wait_s": round(wait, 3), "url": url, "at": time.time(),
                    })
                    time.sleep(wait)
                    last_exc = exc
                    continue
                raise ProviderError(f"request to {url} timed out after {timeout}s") from exc
        if last_exc:
            raise ProviderError(f"request to {url} failed after retries: {last_exc}")
        raise ProviderError(f"request to {url} failed")

    def complete(
        self,
        prompt: str,
        *,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.2,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if self.is_local_server():
            full_prompt = f"{system}\n\n{prompt}" if system else prompt
            return self._local_generate(full_prompt, timeout=timeout)
        url = self.endpoint()
        headers = self._headers()
        resolved_timeout = timeout or self.resolved.get("timeout") or 60
        body = self._body(system, prompt, max_tokens or 1500, temperature)
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with self._urlopen_with_retries(req, url, float(resolved_timeout)) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProviderError(
                f"non-JSON response from {url}: {redact(raw[:500], self.secret)}"
            ) from exc

        text = self._extract_text(payload)
        usage = payload.get("usage") if isinstance(payload, dict) else None
        return {
            "text": text,
            "reasoning": self._extract_reasoning(payload),
            "usage": usage,
            "model": self.resolved.get("model"),
            "provider": self.resolved.get("provider"),
            "raw": payload,
        }

    # ------------------------------------------------------- chat / streaming
    @staticmethod
    def _content_to_text(content: Any) -> str:
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = []
            for part in content:
                if isinstance(part, str):
                    parts.append(part)
                elif isinstance(part, dict):
                    if isinstance(part.get("text"), str):
                        parts.append(part["text"])
                    elif isinstance(part.get("content"), str):
                        parts.append(part["content"])
            return "".join(parts)
        return ""

    @staticmethod
    def _iter_sse(resp: Any) -> Any:
        data_lines: list[str] = []
        for raw in resp:
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n") if isinstance(raw, bytes) else str(raw).rstrip("\r\n")
            if line == "":
                if data_lines:
                    yield "\n".join(data_lines)
                    data_lines = []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if data_lines:
            yield "\n".join(data_lines)

    def _open_chat_request(
        self,
        body: dict[str, Any],
        *,
        stream: bool,
        timeout: float | None,
    ) -> Any:
        url = self.endpoint()
        headers = self._headers("text/event-stream" if stream else "application/json")
        resolved_timeout = timeout or self.resolved.get("timeout") or 60
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        return self._urlopen_with_retries(req, url, float(resolved_timeout))

    @staticmethod
    def _anthropic_messages(messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str | None]:
        system_parts: list[str] = []
        out: list[dict[str, Any]] = []

        def append_blocks(role: str, blocks: list[dict[str, Any]]) -> None:
            if not blocks:
                return
            if out and out[-1]["role"] == role and isinstance(out[-1]["content"], list):
                out[-1]["content"].extend(blocks)
            else:
                out.append({"role": role, "content": blocks})

        for msg in messages:
            role = msg.get("role")
            content = msg.get("content")
            if role == "system":
                text = ProviderClient._content_to_text(content)
                if text:
                    system_parts.append(text)
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                text = ProviderClient._content_to_text(content)
                if text:
                    blocks.append({"type": "text", "text": text})
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    raw_args = fn.get("arguments") or "{}"
                    try:
                        args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    except Exception:
                        args = {}
                    if not isinstance(args, dict):
                        args = {}
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.get("id") or "call_0",
                            "name": fn.get("name") or "",
                            "input": args,
                        }
                    )
                append_blocks("assistant", blocks)
            elif role == "tool":
                append_blocks(
                    "user",
                    [
                        {
                            "type": "tool_result",
                            "tool_use_id": msg.get("tool_call_id") or "",
                            "content": ProviderClient._content_to_text(content),
                        }
                    ],
                )
            else:  # user
                text = ProviderClient._content_to_text(content)
                append_blocks("user", [{"type": "text", "text": text}])
        system = "\n\n".join(system_parts) if system_parts else None
        return out, system

    def _chat_body(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        system: str | None,
        max_tokens: int,
        temperature: float,
        stream: bool,
    ) -> dict[str, Any]:
        model = self.resolved.get("model") or "gpt-5-mini"
        if self.style == "anthropic":
            converted, msg_system = self._anthropic_messages(messages)
            full_system = "\n\n".join(x for x in (system, msg_system) if x) or None
            body: dict[str, Any] = {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "stream": stream,
                "messages": converted,
            }
            if full_system:
                body["system"] = full_system
            if tools:
                body["tools"] = [
                    {
                        "name": t["function"]["name"],
                        "description": t["function"].get("description", ""),
                        "input_schema": t["function"].get(
                            "parameters", {"type": "object", "properties": {}}
                        ),
                    }
                    for t in tools
                ]
                body["tool_choice"] = {"type": "auto"}
            return body
        body = {
            "model": model,
            "messages": messages,
            "stream": stream,
            "temperature": temperature,
        }
        field_name = self.resolved.get("max_tokens_field") or "max_tokens"
        body[field_name] = max_tokens
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        return body

    @staticmethod
    def _normalize_tool_calls(raw_calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for i, tc in enumerate(raw_calls):
            fn = tc.get("function") or {}
            args = fn.get("arguments") or ""
            if not isinstance(args, str):
                args = json.dumps(args)
            out.append(
                {
                    "id": tc.get("id") or f"call_{i}",
                    "type": "function",
                    "function": {"name": fn.get("name") or "", "arguments": args or "{}"},
                }
            )
        return out

    def _parse_nonstream_chat(
        self, payload: Any
    ) -> tuple[str, list[dict[str, Any]], str | None, str | None]:
        if not isinstance(payload, dict):
            return str(payload), [], None, None
        reasoning = self._extract_reasoning(payload)
        if "choices" in payload and payload["choices"]:
            choice = payload["choices"][0]
            msg = choice.get("message") or {}
            text = self._content_to_text(msg.get("content"))
            calls = self._normalize_tool_calls(msg.get("tool_calls") or [])
            return text, calls, choice.get("finish_reason"), reasoning
        if "content" in payload and isinstance(payload["content"], list):
            texts: list[str] = []
            calls: list[dict[str, Any]] = []
            for block in payload["content"]:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text":
                    texts.append(block.get("text") or "")
                elif block.get("type") == "tool_use":
                    calls.append(
                        {
                            "id": block.get("id") or f"call_{len(calls)}",
                            "type": "function",
                            "function": {
                                "name": block.get("name") or "",
                                "arguments": json.dumps(block.get("input") or {}),
                            },
                        }
                    )
            return "".join(texts), calls, payload.get("stop_reason"), reasoning
        return self._extract_text(payload), [], None, reasoning

    @classmethod
    def _extract_reasoning(cls, payload: Any) -> str | None:
        """Extract only provider-exposed reasoning/thinking fields (never hidden CoT)."""
        if not isinstance(payload, dict):
            return None
        parts: list[str] = []

        def add(val: Any) -> None:
            if isinstance(val, str) and val.strip():
                parts.append(val)
            elif isinstance(val, dict):
                for key in ("text", "content", "thinking", "reasoning"):
                    if isinstance(val.get(key), str) and val[key].strip():
                        parts.append(val[key])
                        break

        msg: Any = payload.get("message")
        if isinstance(msg, dict):
            for key in ("reasoning_content", "reasoning", "thinking"):
                add(msg.get(key))
        if not parts and "choices" in payload and payload.get("choices"):
            choice = payload["choices"][0]
            if isinstance(choice, dict):
                for key in ("reasoning_content", "reasoning", "thinking"):
                    add(choice.get(key))
                cmsg = choice.get("message") or {}
                if isinstance(cmsg, dict):
                    for key in ("reasoning_content", "reasoning", "thinking"):
                        add(cmsg.get(key))
        for key in ("reasoning_content", "reasoning", "thinking"):
            add(payload.get(key))
        content = payload.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") in ("thinking", "reasoning"):
                    add(block.get("thinking") or block.get("text") or block.get("reasoning"))
        if parts:
            # De-duplicate identical values from top-level/message mirrors.
            seen: list[str] = []
            for part in parts:
                if part not in seen:
                    seen.append(part)
            return "\n".join(seen)
        return None

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.2,
        timeout: float | None = None,
        stream: bool = True,
    ) -> Any:
        """Stream a chat completion with optional tool calls.

        Yields events:
        - {"type": "text_delta", "text": "..."}
        - {"type": "tool_calls", "tool_calls": [...]}  (once, at end, if any)
        - {"type": "done", "stop_reason": "..."}
        """
        if self.is_local_server():
            yield from self._chat_stream_local(
                messages,
                tools,
                system,
                max_tokens or int(self.resolved.get("chat_max_tokens", 2000)),
                temperature,
                timeout,
            )
            return
        body = self._chat_body(
            messages,
            tools,
            system,
            max_tokens or int(self.resolved.get("chat_max_tokens", 2000)),
            temperature,
            stream,
        )
        resp = self._open_chat_request(body, stream=stream, timeout=timeout)
        try:
            content_type = ""
            try:
                content_type = (resp.headers.get("Content-Type") or "").lower()
            except Exception:
                content_type = ""
            if not stream or "application/json" in content_type:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ProviderError(
                        f"non-JSON response: {redact(raw[:500], self.secret)}"
                    ) from exc
                text, calls, finish, reasoning = self._parse_nonstream_chat(payload)
                if reasoning:
                    yield {"type": "reasoning_delta", "text": reasoning}
                if text:
                    yield {"type": "text_delta", "text": text}
                if calls:
                    yield {"type": "tool_calls", "tool_calls": calls}
                yield {"type": "done", "stop_reason": finish or ("tool_calls" if calls else "stop")}
                return

            finish_reason: str | None = None
            if self.style == "anthropic":
                blocks: dict[int, dict[str, Any]] = {}
                for data in self._iter_sse(resp):
                    if not data:
                        continue
                    try:
                        chunk = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(chunk, dict):
                        continue
                    ctype = chunk.get("type")
                    if ctype == "error":
                        err = chunk.get("error") or chunk
                        raise ProviderError(
                            redact(f"provider stream error: {err}", self.secret)
                        )
                    if ctype == "content_block_start":
                        idx = int(chunk.get("index", 0))
                        cb = chunk.get("content_block") or {}
                        if cb.get("type") == "tool_use":
                            blocks[idx] = {
                                "id": cb.get("id") or f"call_{idx}",
                                "name": cb.get("name") or "",
                                "arguments": "",
                            }
                        elif cb.get("type") == "text" and cb.get("text"):
                            yield {"type": "text_delta", "text": cb["text"]}
                        elif cb.get("type") in ("thinking", "reasoning"):
                            initial = cb.get("thinking") or cb.get("text") or ""
                            if initial:
                                yield {"type": "reasoning_delta", "text": initial}
                    elif ctype == "content_block_delta":
                        idx = int(chunk.get("index", 0))
                        delta = chunk.get("delta") or {}
                        dtype = delta.get("type")
                        if dtype == "text_delta":
                            text = delta.get("text") or ""
                            if text:
                                yield {"type": "text_delta", "text": text}
                        elif dtype in ("thinking_delta", "reasoning_delta"):
                            thought = delta.get("thinking") or delta.get("text") or delta.get("reasoning") or ""
                            if thought:
                                yield {"type": "reasoning_delta", "text": thought}
                        elif dtype == "input_json_delta":
                            acc = blocks.setdefault(
                                idx, {"id": f"call_{idx}", "name": "", "arguments": ""}
                            )
                            acc["arguments"] += delta.get("partial_json") or ""
                    elif ctype == "message_delta":
                        delta = chunk.get("delta") or {}
                        if delta.get("stop_reason"):
                            finish_reason = delta["stop_reason"]
                raw_calls = []
                for idx in sorted(blocks):
                    acc = blocks[idx]
                    args = (acc.get("arguments") or "").strip() or "{}"
                    if not acc.get("name"):
                        continue
                    raw_calls.append(
                        {
                            "id": acc.get("id") or f"call_{idx}",
                            "type": "function",
                            "function": {"name": acc["name"], "arguments": args},
                        }
                    )
                if raw_calls:
                    yield {"type": "tool_calls", "tool_calls": raw_calls}
                yield {
                    "type": "done",
                    "stop_reason": finish_reason or ("tool_calls" if raw_calls else "stop"),
                }
                return

            # OpenAI-compatible SSE stream.
            tool_acc: dict[int, dict[str, Any]] = {}
            for data in self._iter_sse(resp):
                if not data:
                    continue
                if data.strip() == "[DONE]":
                    break
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if not isinstance(chunk, dict):
                    continue
                if chunk.get("error"):
                    raise ProviderError(
                        redact(f"provider stream error: {chunk.get('error')}", self.secret)
                    )
                choices = chunk.get("choices") or []
                if not choices:
                    continue
                choice = choices[0]
                if choice.get("finish_reason"):
                    finish_reason = choice["finish_reason"]
                delta = choice.get("delta") or choice.get("message") or {}
                thought = self._extract_reasoning(delta)
                if thought:
                    yield {"type": "reasoning_delta", "text": thought}
                text = self._content_to_text(delta.get("content"))
                if text:
                    yield {"type": "text_delta", "text": text}
                for tc in delta.get("tool_calls") or []:
                    idx = int(tc.get("index", 0))
                    acc = tool_acc.setdefault(
                        idx, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
                    )
                    if tc.get("id"):
                        acc["id"] = tc["id"]
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        acc["function"]["name"] += fn["name"]
                    if fn.get("arguments"):
                        acc["function"]["arguments"] += fn["arguments"]
            raw_calls = [
                {
                    "id": acc.get("id") or f"call_{idx}",
                    "type": "function",
                    "function": {
                        "name": acc["function"]["name"],
                        "arguments": acc["function"]["arguments"] or "{}",
                    },
                }
                for idx, acc in sorted(tool_acc.items())
                if acc["function"].get("name")
            ]
            if raw_calls:
                yield {"type": "tool_calls", "tool_calls": raw_calls}
            yield {
                "type": "done",
                "stop_reason": finish_reason or ("tool_calls" if raw_calls else "stop"),
            }
        finally:
            try:
                resp.close()
            except Exception:
                pass

    @staticmethod
    def _extract_text(payload: Any) -> str:
        if not isinstance(payload, dict):
            return str(payload)
        if "choices" in payload and payload["choices"]:
            choice = payload["choices"][0]
            message = choice.get("message") if isinstance(choice, dict) else None
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str):
                    return content
                if isinstance(content, list):
                    parts = []
                    for part in content:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            parts.append(part["text"])
                    return "".join(parts)
            if isinstance(choice, dict) and isinstance(choice.get("text"), str):
                return choice["text"]
        if "content" in payload:
            content = payload["content"]
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                parts = []
                for part in content:
                    if isinstance(part, dict):
                        if isinstance(part.get("text"), str):
                            parts.append(part["text"])
                        elif part.get("type") == "text" and isinstance(part.get("content"), str):
                            parts.append(part["content"])
                return "".join(parts)
        if "output_text" in payload and isinstance(payload["output_text"], str):
            return payload["output_text"]
        return json.dumps(payload)
