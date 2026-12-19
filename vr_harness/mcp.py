"""Optional MCP (stdio JSON-RPC) and local plugin tool bridge for chat."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .util import now_iso


class McpError(RuntimeError):
    pass


def _split_command(spec: dict[str, Any]) -> list[str]:
    command = spec.get("command")
    if isinstance(command, list):
        argv = [str(x) for x in command]
    elif isinstance(command, str):
        argv = shlex.split(command)
    else:
        argv = []
    argv.extend(str(a) for a in (spec.get("args") or []))
    return argv


def _send(proc: subprocess.Popen, obj: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def _read_until_id(proc: subprocess.Popen, req_id: int, deadline: float) -> dict[str, Any]:
    assert proc.stdout is not None
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and msg.get("id") == req_id:
            if "error" in msg and msg["error"]:
                raise McpError(str(msg["error"]))
            return msg.get("result") or {}
    raise McpError(f"MCP server did not answer request {req_id} before timeout")


def _mcp_session(spec: dict[str, Any], fn: Any, timeout: float) -> Any:
    argv = _split_command(spec)
    if not argv:
        raise McpError("MCP server requires command/args")
    env = dict(os.environ)
    for k, v in (spec.get("env") or {}).items():
        env[str(k)] = str(v)
    cwd = spec.get("cwd")
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(cwd) if cwd else None,
            env=env,
        )
    except FileNotFoundError as exc:
        raise McpError(f"MCP command not found: {argv[0]}") from exc
    deadline = time.time() + max(1.0, float(timeout))
    try:
        _send(proc, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": spec.get("protocol_version") or "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "vr-harness", "version": "0.1"},
            },
        })
        try:
            _read_until_id(proc, 1, deadline)
        except McpError:
            # Some minimal servers skip the initialize handshake.
            pass
        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return fn(proc, deadline)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass


def list_server_tools(spec: dict[str, Any], *, timeout: float = 10.0) -> list[dict[str, Any]]:
    def op(proc: subprocess.Popen, deadline: float) -> list[dict[str, Any]]:
        _send(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
        })
        result = _read_until_id(proc, 2, deadline)
        tools = result.get("tools") if isinstance(result, dict) else []
        return [t for t in tools or [] if isinstance(t, dict) and t.get("name")]

    return _mcp_session(spec, op, timeout)


def call_server_tool(
    spec: dict[str, Any],
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    timeout: float = 30.0,
) -> dict[str, Any]:
    def op(proc: subprocess.Popen, deadline: float) -> dict[str, Any]:
        _send(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        })
        result = _read_until_id(proc, 3, deadline)
        return result if isinstance(result, dict) else {"result": result}

    return _mcp_session(spec, op, timeout)


def call_local_plugin(
    spec: dict[str, Any],
    arguments: dict[str, Any] | None = None,
    *,
    timeout: float = 30.0,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    argv = _split_command(spec)
    if not argv:
        raise McpError("plugin requires command/args")
    env = dict(os.environ)
    for k, v in (spec.get("env") or {}).items():
        env[str(k)] = str(v)
    started = time.time()
    try:
        proc = subprocess.run(
            argv,
            input=json.dumps(arguments or {}, default=str),
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(cwd or spec.get("cwd") or "."),
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {
            "error": f"plugin timeout after {timeout}s",
            "plugin": spec.get("name"),
            "duration_ms": int((time.time() - started) * 1000),
        }
    text = (proc.stdout or "").strip()
    parsed: Any = None
    if text:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
    return {
        "returncode": proc.returncode,
        "success": proc.returncode == 0,
        "result": parsed if parsed is not None else text[:8000],
        "stderr": (proc.stderr or "")[:2000],
        "plugin": spec.get("name"),
        "duration_ms": int((time.time() - started) * 1000),
    }


def collect_external_tools(
    config: dict[str, Any] | None,
    *,
    timeout: float = 10.0,
) -> dict[str, dict[str, Any]]:
    """Return chat-ready tool descriptors for configured MCP servers/plugins."""
    cfg = config or {}
    tools: dict[str, dict[str, Any]] = {}
    plugins = cfg.get("plugins")
    plugin_list = plugins if isinstance(plugins, list) else (plugins or {}).get("items", []) if isinstance(plugins, dict) else []
    for spec in plugin_list or []:
        if not isinstance(spec, dict):
            continue
        name = str(spec.get("name") or "").strip()
        if not name:
            continue
        schema = spec.get("schema") if isinstance(spec.get("schema"), dict) else {
            "type": "object", "properties": {}, "required": [],
        }
        tool_name = f"plugin_{name}"
        tools[tool_name] = {
            "schema": {
                "type": "function",
                "function": {
                    "name": tool_name,
                    "description": str(spec.get("description") or f"Local plugin {name}"),
                    "parameters": schema,
                },
            },
            "mutating": bool(spec.get("mutating", spec.get("approval", True))),
            "source": "plugin",
            "name": name,
            "spec": spec,
        }
    mcp_cfg = cfg.get("mcp")
    if isinstance(mcp_cfg, dict) and mcp_cfg.get("enabled", bool(mcp_cfg.get("servers"))):
        servers = mcp_cfg.get("servers")
        if not isinstance(servers, dict):
            servers = {}
        for server_name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("enabled", True) is False:
                continue
            allowed = spec.get("allowed_tools")
            try:
                server_tools = list_server_tools(spec, timeout=float(spec.get("timeout", timeout)))
            except Exception:
                server_tools = []
            for tool in server_tools:
                tname = str(tool.get("name"))
                if isinstance(allowed, list) and allowed and tname not in allowed:
                    continue
                schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {
                    "type": "object", "properties": {}, "required": [],
                }
                tool_name = f"mcp_{server_name}_{tname}"
                tools[tool_name] = {
                    "schema": {
                        "type": "function",
                        "function": {
                            "name": tool_name,
                            "description": str(
                                tool.get("description") or f"MCP tool {server_name}/{tname}"
                            ),
                            "parameters": schema,
                        },
                    },
                    "mutating": bool(spec.get("approval", True)),
                    "source": "mcp",
                    "server": server_name,
                    "name": tname,
                    "spec": spec,
                }
    return tools


def execute_external_tool(
    descriptor: dict[str, Any], arguments: dict[str, Any], *, cwd: str | Path | None = None
) -> dict[str, Any]:
    spec = descriptor.get("spec") or {}
    source = descriptor.get("source")
    timeout = float(spec.get("timeout", 30))
    if source == "mcp":
        result = call_server_tool(
            spec, str(descriptor.get("name")), arguments, timeout=timeout
        )
        return {"source": "mcp", "server": descriptor.get("server"), "tool": descriptor.get("name"), "result": result}
    if source == "plugin":
        result = call_local_plugin(spec, arguments, timeout=timeout, cwd=cwd)
        return {"source": "plugin", **result}
    raise McpError("unknown external tool source")
