"""Chat session persistence helpers: listing, trace export, resume data."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .store import Store
from .util import now_iso, write_json


def export_chat_session(store: Store, session_id: str) -> dict[str, Any] | None:
    session = store.get_chat_session(session_id)
    if not session:
        return None
    messages = store.list_chat_messages(session_id)
    all_audits = store.list_audits()
    audits = [
        a
        for a in all_audits
        if isinstance(a.get("payload"), dict)
        and a["payload"].get("session_id") == session_id
    ]
    # Some chat audits store session id nested under context/request metadata.
    if not audits:
        audits = [
            a
            for a in all_audits
            if a.get("stage") == "chat"
            and isinstance(a.get("payload"), dict)
            and a["payload"].get("chat_session_id") == session_id
        ]
    tool_trace: list[dict[str, Any]] = []
    for msg in messages:
        meta = msg.get("meta") or {}
        if meta.get("tool_trace"):
            tool_trace.extend(meta["tool_trace"])
        content = msg.get("content")
        if isinstance(content, dict) and content.get("role") == "tool":
            preview = str(content.get("content") or "")
            tool_trace.append(
                {
                    "type": "tool_result",
                    "name": content.get("name"),
                    "tool_call_id": content.get("tool_call_id"),
                    "result_preview": preview[:2000],
                    "truncated": len(preview) > 2000,
                }
            )
        if isinstance(content, dict) and content.get("tool_calls"):
            for tc in content.get("tool_calls") or []:
                fn = tc.get("function") or {}
                tool_trace.append(
                    {
                        "type": "tool_call",
                        "id": tc.get("id"),
                        "name": fn.get("name"),
                        "arguments": fn.get("arguments"),
                    }
                )
        if meta.get("reasoning"):
            tool_trace.append(
                {
                    "type": "reasoning",
                    "seq": msg.get("seq"),
                    "text": meta.get("reasoning"),
                }
            )
    return {
        "schema": "vr-harness-chat-session/1",
        "exported_at": now_iso(),
        "session": session,
        "messages": messages,
        "audits": audits,
        "tool_trace": tool_trace,
    }


def write_chat_session_export(
    store: Store, session_id: str, path: str | Path
) -> dict[str, Any]:
    data = export_chat_session(store, session_id)
    if not data:
        raise ValueError(f"chat session not found: {session_id}")
    out = Path(path).expanduser()
    write_json(out, data)
    return {
        "session_id": session_id,
        "path": str(out.resolve()),
        "messages": len(data.get("messages") or []),
        "audits": len(data.get("audits") or []),
    }


def resolve_session_id(store: Store, partial: str | None) -> str | None:
    """Resolve an exact or unique-prefix chat session id (latest if empty)."""
    sessions = store.list_chat_sessions()
    if not partial:
        return sessions[0]["id"] if sessions else None
    for sess in sessions:
        if sess["id"] == partial:
            return sess["id"]
    matches = [s["id"] for s in sessions if s["id"].startswith(partial)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(f"ambiguous chat session id prefix: {partial} ({', '.join(matches[:5])})")
    return None
