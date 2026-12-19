"""Live lab adapters (local/ssh/container/VM) and hostile peer scaffolding.

The adapter is intentionally small and explicit: it builds shell commands for a
configured backend, runs them with timeouts, and records every command/result
as structured evidence. Optional snapshot/reset/build/deploy hooks let an
exploit stage drive a real target or VM without hiding what ran.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .util import now_iso

BACKENDS = ("local", "ssh", "vm", "docker", "podman")


def _substitute(template: str, values: dict[str, str]) -> str:
    out = str(template)
    for key, value in values.items():
        out = out.replace("{" + key + "}", value or "")
    return out


class LabAdapter:
    """Build and execute commands against a local, SSH/VM, or container lab."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        run_dir: str | Path | None = None,
        target: str | Path | None = None,
    ):
        lab_cfg = config.get("lab", {}) if isinstance(config, dict) else {}
        if not isinstance(lab_cfg, dict):
            lab_cfg = {}
        self.config = lab_cfg
        self.full_config = config if isinstance(config, dict) else {"lab": lab_cfg}
        self.backend = str(lab_cfg.get("backend") or "local").lower()
        if self.backend == "container":
            self.backend = "docker"
        if self.backend not in BACKENDS:
            self.backend = "local"
        self.run_dir = Path(run_dir).expanduser().resolve() if run_dir else None
        self.target = Path(target).expanduser().resolve() if target else None
        self.workdir = str(lab_cfg.get("workdir") or ".")
        self.timeout = float(lab_cfg.get("timeout", 120))
        self.container = lab_cfg.get("container") or lab_cfg.get("container_name")
        self.image = lab_cfg.get("image")
        self.network = lab_cfg.get("network")
        self._started_ephemeral = False
        self.report: dict[str, Any] = {
            "backend": self.backend,
            "commands": [],
            "started_at": now_iso(),
        }
        self._counter = 0

    # ------------------------------------------------------------ utilities
    def _binary(self) -> str:
        if self.backend in ("ssh", "vm"):
            return "ssh"
        if self.backend in ("docker", "podman"):
            return self.backend
        return "sh"

    def available(self) -> tuple[bool, str | None]:
        binary = self._binary()
        if not shutil.which(binary):
            return False, f"lab backend '{self.backend}' requires `{binary}` on PATH"
        if self.backend in ("ssh", "vm"):
            if not (self.config.get("host")):
                return False, "ssh/vm lab backend requires lab.host"
        if self.backend in ("docker", "podman"):
            if not self.container and not self.image:
                return False, f"{self.backend} lab backend requires lab.container or lab.image"
        return True, None

    def _values(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        values = {
            "target": str(self.target or ""),
            "run_dir": str(self.run_dir or ""),
            "workdir": self.workdir,
            "container": str(self.container or ""),
            "image": str(self.image or ""),
            "host": str(self.config.get("host") or ""),
            "user": str(self.config.get("user") or ""),
            "port": str(self.config.get("port") or ""),
            "name": "snapshot",
        }
        if extra:
            values.update(extra)
        return values

    def _ssh_base(self) -> list[str]:
        args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
        if self.config.get("port"):
            args.extend(["-p", str(self.config["port"])])
        if self.config.get("key"):
            args.extend(["-i", os.path.expanduser(str(self.config["key"]))])
        for opt in self.config.get("ssh_options") or []:
            args.extend(["-o", str(opt)])
        user = self.config.get("user")
        host = str(self.config.get("host") or "")
        args.append(f"{user}@{host}" if user else host)
        return args

    def _wrap_command(self, command: str) -> list[str]:
        if self.backend in ("ssh", "vm"):
            return [*self._ssh_base(), command]
        if self.backend in ("docker", "podman"):
            if self.container:
                return [self.backend, "exec", "-i", str(self.container), "sh", "-lc", command]
            args = [self.backend, "run", "--rm"]
            if self.network:
                args.extend(["--network", str(self.network)])
            if self.target:
                args.extend(["-v", f"{self.target}:{self.config.get('target_mount') or '/work'}:rw"])
            args.extend(["-w", self.config.get("target_mount") or "/work", str(self.image)])
            args.extend(["sh", "-lc", command])
            return args
        return ["sh", "-lc", command]

    # ------------------------------------------------------------- lifecycle
    def start(self) -> dict[str, Any]:
        """Optionally start a detached container for docker/podman image labs."""
        if self.backend not in ("docker", "podman") or self.container:
            return {"started": False, "reason": "no ephemeral container requested"}
        if not self.image:
            return {"started": False, "reason": "no lab.image configured"}
        ok, err = self.available()
        if not ok:
            return {"started": False, "error": err}
        name = self.config.get("container_name") or f"vr-lab-{os.getpid()}-{int(time.time())}"
        args = [self.backend, "run", "-d", "--name", name]
        if self.network:
            args.extend(["--network", str(self.network)])
        if self.target:
            mount = self.config.get("target_mount") or "/work"
            args.extend(["-v", f"{self.target}:{mount}:rw", "-w", mount])
        args.append(str(self.image))
        args.extend(str(a) for a in (self.config.get("container_args") or ["sleep", "infinity"]))
        result = self._exec(args, display=" ".join(shlex.quote(a) for a in args), timeout=self.timeout)
        if result.get("success"):
            self.container = result["output_excerpt"].strip().splitlines()[-1]
            self._started_ephemeral = True
            self.report["container"] = self.container
            result["container"] = self.container
        return result

    def setup(self, extra: dict[str, str] | None = None) -> dict[str, Any] | None:
        if self.backend in ("docker", "podman") and self.image and not self.container:
            started = self.start()
            self.report["start"] = started
            if started.get("error"):
                return started
        if self.config.get("setup_command"):
            return self.run(
                str(self.config["setup_command"]),
                extra=extra,
                timeout=float(self.config.get("setup_timeout", self.timeout)),
                purpose="setup",
            )
        return None

    def snapshot(self, name: str = "snapshot", extra: dict[str, str] | None = None) -> dict[str, Any]:
        template = self.config.get("snapshot_command")
        if not template:
            return {"success": False, "error": "no lab.snapshot_command configured"}
        return self.run(str(template), extra={"name": name, **(extra or {})}, purpose="snapshot")

    def reset(self, name: str = "snapshot", extra: dict[str, str] | None = None) -> dict[str, Any]:
        template = self.config.get("restore_command") or self.config.get("reset_command")
        if not template:
            return {"success": False, "error": "no lab.restore_command/reset_command configured"}
        return self.run(str(template), extra={"name": name, **(extra or {})}, purpose="reset")

    def build(self, extra: dict[str, str] | None = None) -> dict[str, Any] | None:
        template = self.config.get("build_command")
        if not template:
            return None
        return self.run(
            str(template),
            extra=extra,
            timeout=float(self.config.get("build_timeout", max(self.timeout, 300))),
            purpose="build",
        )

    def deploy(self, extra: dict[str, str] | None = None) -> dict[str, Any] | None:
        template = self.config.get("deploy_command")
        if not template:
            return None
        return self.run(str(template), extra=extra, purpose="deploy")

    def network_up(self, extra: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """Run optional network topology setup commands (lab.topology_commands or network_setup_command)."""
        results: list[dict[str, Any]] = []
        cmds: list[Any] = []
        if self.config.get("network_setup_command"):
            cmds.append(self.config["network_setup_command"])
        topo = self.config.get("topology") if isinstance(self.config.get("topology"), dict) else {}
        if isinstance(topo.get("setup"), list):
            cmds.extend(topo["setup"])
        elif isinstance(self.config.get("topology_commands"), list):
            cmds.extend(self.config["topology_commands"])
        for cmd in cmds:
            results.append(self.run(str(cmd), extra=extra, purpose="network_setup"))
        return results

    def teardown(self) -> dict[str, Any] | None:
        topo = self.config.get("topology") if isinstance(self.config.get("topology"), dict) else {}
        topo_results: list[dict[str, Any]] = []
        cmds: list[Any] = []
        if topo.get("teardown") if isinstance(topo, dict) else None:
            teardown = topo.get("teardown")
            cmds.extend(teardown if isinstance(teardown, list) else [teardown])
        if self.config.get("network_teardown_command"):
            cmds.append(self.config["network_teardown_command"])
        for cmd in cmds:
            topo_results.append(self.run(str(cmd), purpose="network_teardown"))
        template = self.config.get("teardown_command")
        if template:
            res = self.run(str(template), purpose="teardown")
            if topo_results:
                res["topology_teardown"] = topo_results
            return res
        if topo_results:
            return {"success": all(r.get("success") for r in topo_results), "topology_teardown": topo_results}
        if self._started_ephemeral and self.container and self.config.get("keep_container") is not True:
            args = [self.backend, "rm", "-f", str(self.container)]
            res = self._exec(args, display=" ".join(args), timeout=30)
            self._started_ephemeral = False
            return res
        return None

    def put_file(self, local_path: str | Path, remote_path: str) -> dict[str, Any]:
        local = Path(local_path).expanduser().resolve()
        values = self._values({"local": str(local), "remote": remote_path})
        if self.backend in ("ssh", "vm"):
            scp = shutil.which("scp")
            if not scp:
                return {"success": False, "error": "scp not found"}
            args = [scp, "-q"]
            if self.config.get("port"):
                args.extend(["-P", str(self.config["port"])])
            if self.config.get("key"):
                args.extend(["-i", os.path.expanduser(str(self.config["key"]))])
            user = self.config.get("user")
            host = str(self.config.get("host") or "")
            dest = f"{user}@{host}:{remote_path}" if user else f"{host}:{remote_path}"
            args.extend([str(local), dest])
            return self._exec(args, display=" ".join(args), purpose="put_file")
        if self.backend in ("docker", "podman") and self.container:
            args = [self.backend, "cp", str(local), f"{self.container}:{remote_path}"]
            return self._exec(args, display=" ".join(args), purpose="put_file")
        if self.backend == "local":
            dest = Path(_substitute(remote_path, values))
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(local, dest)
            return {"success": True, "command": f"cp {local} {dest}", "output_excerpt": "", "returncode": 0}
        return {"success": False, "error": f"put_file unsupported for backend {self.backend}"}

    def get_file(self, remote_path: str, local_path: str | Path) -> dict[str, Any]:
        local = Path(local_path).expanduser().resolve()
        local.parent.mkdir(parents=True, exist_ok=True)
        if self.backend in ("ssh", "vm"):
            scp = shutil.which("scp")
            if not scp:
                return {"success": False, "error": "scp not found"}
            args = [scp, "-q"]
            if self.config.get("port"):
                args.extend(["-P", str(self.config["port"])])
            if self.config.get("key"):
                args.extend(["-i", os.path.expanduser(str(self.config["key"]))])
            user = self.config.get("user")
            host = str(self.config.get("host") or "")
            src = f"{user}@{host}:{remote_path}" if user else f"{host}:{remote_path}"
            args.extend([src, str(local)])
            return self._exec(args, display=" ".join(args), purpose="get_file")
        if self.backend in ("docker", "podman") and self.container:
            args = [self.backend, "cp", f"{self.container}:{remote_path}", str(local)]
            return self._exec(args, display=" ".join(args), purpose="get_file")
        if self.backend == "local":
            src = Path(_substitute(remote_path, self._values()))
            shutil.copy2(src, local)
            return {"success": True, "command": f"cp {src} {local}", "output_excerpt": "", "returncode": 0}
        return {"success": False, "error": f"get_file unsupported for backend {self.backend}"}

    # ------------------------------------------------------------- execution
    def _exec(self, args: list[str], *, display: str, timeout: float, env: dict[str, str] | None = None) -> dict[str, Any]:
        cwd = None
        if self.backend == "local":
            cwd = self.workdir
            if cwd and cwd != "." and self.target and not os.path.isabs(cwd):
                cwd = str((self.target / cwd).resolve())
            elif cwd == "." and self.target:
                cwd = str(self.target)
        started = time.time()
        try:
            proc = subprocess.run(
                args,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=float(timeout),
                env={**os.environ, **(env or {})},
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            result = {
                "command": display,
                "returncode": proc.returncode,
                "success": proc.returncode == 0,
                "output_excerpt": combined[-4000:],
                "duration_ms": int((time.time() - started) * 1000),
            }
        except subprocess.TimeoutExpired as exc:
            result = {
                "command": display,
                "returncode": None,
                "success": False,
                "timeout": True,
                "output_excerpt": f"timeout after {timeout}s: {exc}",
                "duration_ms": int((time.time() - started) * 1000),
            }
        except Exception as exc:
            result = {
                "command": display,
                "returncode": None,
                "success": False,
                "error": str(exc),
                "output_excerpt": str(exc),
                "duration_ms": int((time.time() - started) * 1000),
            }
        return result

    def run(
        self,
        command: str,
        *,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        extra: dict[str, str] | None = None,
        purpose: str = "exec",
    ) -> dict[str, Any]:
        values = self._values(extra)
        rendered = _substitute(str(command), values)
        sandbox_cfg = self.full_config.get("sandbox") if isinstance(self.full_config, dict) else None
        if self.backend == "local" and isinstance(sandbox_cfg, dict) and sandbox_cfg.get("enabled"):
            from .sandbox import run_sandboxed

            sb = run_sandboxed(
                rendered,
                self.full_config,
                cwd=self.target if self.target else self.workdir,
                target_root=self.target,
                timeout=float(timeout if timeout is not None else self.timeout),
                env=env,
            )
            result = {
                "command": sb.get("command"),
                "returncode": sb.get("returncode"),
                "success": bool(sb.get("success")),
                "output_excerpt": (sb.get("output_excerpt") or "")[-4000:],
                "duration_ms": sb.get("duration_ms"),
                "sandboxed": sb.get("sandboxed"),
                "sandbox_backend": sb.get("backend"),
                "profile": sb.get("profile"),
            }
            if sb.get("timeout"):
                result["timeout"] = True
            if sb.get("error"):
                result["error"] = sb.get("error")
        else:
            args = self._wrap_command(rendered)
            display = " ".join(shlex.quote(a) for a in args) if self.backend != "local" else rendered
            result = self._exec(
                args,
                display=display,
                timeout=float(timeout if timeout is not None else self.timeout),
                env=env,
            )
        result["purpose"] = purpose
        result["backend"] = self.backend
        result["at"] = now_iso()
        self._counter += 1
        result["index"] = self._counter
        self.report["commands"].append(result)
        return result

    def status(self) -> dict[str, Any]:
        ok, err = self.available()
        out = {
            "backend": self.backend,
            "available": ok,
            "error": err,
            "container": self.container,
            "image": self.image,
            "host": self.config.get("host"),
            "workdir": self.workdir,
            "started_ephemeral": self._started_ephemeral,
        }
        if self.backend in ("docker", "podman") and self.container and shutil.which(self.backend):
            proc = subprocess.run(
                [self.backend, "inspect", "-f", "{{.State.Status}}", str(self.container)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            out["container_status"] = (proc.stdout or "").strip() if proc.returncode == 0 else "missing"
        return out

    def finalize(self) -> dict[str, Any]:
        self.report["finished_at"] = now_iso()
        self.report["status"] = self.status()
        return self.report


# ---------------------------------------------------------------------------
# Hostile peer / network harness scaffolding
# ---------------------------------------------------------------------------

HOSTILE_SERVER_TEMPLATE = '''#!/usr/bin/env python3
"""Generated hostile/peer server harness ({kind}) for vr-harness lab work.

Listens for one or more peer/client connections, logs every byte to
capture.jsonl, and can replay scripted response chunks. Uses only stdlib.
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
from pathlib import Path

SCRIPT = {script_json}
DEFAULT_MODE = {default_mode!r}
TLS_CERT = {tls_cert!r}
TLS_KEY = {tls_key!r}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default={bind!r})
    ap.add_argument("--port", type=int, default={port!r})
    ap.add_argument("--capture", default="capture.jsonl")
    ap.add_argument("--max-connections", type=int, default=3)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--tls", action="store_true", default={tls!r})
    args = ap.parse_args()

    actions = SCRIPT.get(DEFAULT_MODE) or SCRIPT.get("default") or []
    capture = Path(args.capture)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(max(1, args.max_connections))
    srv.settimeout(args.timeout)
    ctx = None
    if args.tls:
        if not TLS_CERT or not TLS_KEY:
            print("tls requested but TLS_CERT/TLS_KEY are not configured", file=sys.stderr)
            return 2
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
    print(f"listening on {{args.bind}}:{{args.port}}", flush=True)
    try:
        for idx in range(args.max_connections):
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                break
            if ctx is not None:
                conn = ctx.wrap_socket(conn, server_side=True)
            conn.settimeout(2.0)
            with capture.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"event": "accept", "peer": list(addr), "at": time.time()}}) + "\\n")
            sent = 0
            try:
                for action in actions:
                    if action.get("wait_for"):
                        needle = action["wait_for"].encode("utf-8", "replace")
                        buf = b""
                        while needle not in buf:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            buf += chunk
                            with capture.open("a", encoding="utf-8") as fh:
                                fh.write(json.dumps({{"event": "recv", "hex": chunk.hex(), "at": time.time()}}) + "\\n")
                    if action.get("send"):
                        data = bytes.fromhex(action["send"])
                    elif action.get("send_text") is not None:
                        data = str(action["send_text"]).encode("utf-8")
                    else:
                        data = b""
                    if data:
                        conn.sendall(data)
                        sent += len(data)
                        with capture.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps({{"event": "send", "hex": data.hex(), "at": time.time()}}) + "\\n")
                    if action.get("delay"):
                        time.sleep(float(action["delay"]))
            except (OSError, ValueError) as exc:
                with capture.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({{"event": "error", "error": str(exc)}}) + "\\n")
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            print(f"connection {{idx + 1}} done, sent={{sent}} bytes", flush=True)
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''

CLIENT_SH_TEMPLATE = '''#!/bin/sh
# Generated client runner for a vr-harness peer lab.
# Usage: ./client.sh <client-command> [args...]
set -eu
HOST="${VR_LAB_HOST:-%s}"
PORT="${VR_LAB_PORT:-%s}"
if [ "$#" -lt 1 ]; then
  echo "usage: $0 <target-client-command> [args...]" >&2
  exit 2
fi
exec "$@" "$HOST:$PORT"
'''

RUN_PEER_SH_TEMPLATE = '''#!/bin/sh
# Start the generated peer server and (optionally) a target client command.
set -eu
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PORT="${VR_LAB_PORT:-%s}"
python3 "$DIR/server.py" --port "$PORT" --capture "$DIR/capture.jsonl" &
PEER_PID=$!
echo "peer server pid=$PEER_PID port=$PORT"
if [ "$#" -gt 0 ]; then
  sleep 0.3
  VR_LAB_PORT="$PORT" "$DIR/client.sh" "$@" || true
fi
wait "$PEER_PID" || true
'''


def scaffold_peer_harness(
    output_dir: str | Path,
    *,
    kind: str = "hostile-server",
    port: int = 3389,
    bind: str = "127.0.0.1",
    tls: bool = False,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    script: dict[str, list[dict[str, Any]]] | None = None,
    backend: str = "local",
) -> dict[str, Any]:
    """Write a hostile-server/peer harness scaffold plus lab config template.

    `script` maps a mode name to a list of actions, each either
    `{"wait_for": "text"}`, `{"send": "<hex>"}`, `{"send_text": "..."}` or
    `{"delay": seconds}`. A default RDP-redirection-inspired exchange is
    provided when no script is supplied.
    """
    out = Path(output_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    if script is None:
        script = {
            "default": [
                {"wait_for": "CONNECT"},
                {"send_text": "REDIRECT-OK\r\n"},
            ],
            "rdp-redirect": [
                {"wait_for": "TPKT"},
                {"send": "030000130ed000001234000201080002000000"},
            ],
            "rdp-client": [
                {"wait_for": "CONNECT"},
                {"send": "030000130ed000001234000201080002000000"},
                {"send_text": "RDP-PEER-READY\r\n"},
            ],
        }
    (out / "server.py").write_text(
        HOSTILE_SERVER_TEMPLATE.format(
            kind=kind,
            script_json=json.dumps(script, indent=2),
            default_mode="rdp-client" if kind == "rdp-client" else "default",
            bind=bind,
            port=int(port),
            tls=bool(tls),
            tls_cert=tls_cert or "",
            tls_key=tls_key or "",
        ),
        encoding="utf-8",
    )
    (out / "client.sh").write_text(CLIENT_SH_TEMPLATE % (bind, port), encoding="utf-8")
    (out / "run_peer.sh").write_text(RUN_PEER_SH_TEMPLATE % port, encoding="utf-8")
    (out / "script.json").write_text(json.dumps(script, indent=2) + "\n", encoding="utf-8")
    for script_name in ("server.py", "client.sh", "run_peer.sh"):
        try:
            (out / script_name).chmod(0o755)
        except OSError:
            pass
    lab_config = {
        "lab": {
            "backend": backend,
            "workdir": ".",
            "setup_command": None,
            "build_command": None,
            "deploy_command": None,
            "snapshot_command": None,
            "restore_command": None,
            "teardown_command": None,
            "peer": {
                "dir": str(out),
                "kind": kind,
                "bind": bind,
                "port": int(port),
                "tls": bool(tls),
                "server_command": f"python3 {out / 'server.py'} --port {int(port)} --capture {{run_dir}}/lab/capture.jsonl",
                "client_wrapper": str(out / "client.sh"),
            },
        }
    }
    (out / "lab.json").write_text(json.dumps(lab_config, indent=2) + "\n", encoding="utf-8")
    readme = (
        f"# Peer lab harness ({kind})\n\n"
        f"Generated by `vr-harness lab scaffold`.\n\n"
        f"- `server.py` — hostile/peer listener on `{bind}:{port}` logging bytes to `capture.jsonl`.\n"
        f"- `client.sh <command> [args...]` — invokes a target client with `HOST:PORT`.\n"
        f"- `run_peer.sh [client command...]` — starts the peer and optional client.\n"
        f"- `script.json` — scripted response chunks per mode (edit freely).\n"
        f"- `lab.json` — copy/merge into the target `harness.json` under `lab`.\n\n"
        "This scaffold is a lab aid only: only run it against targets and systems you are authorized to test.\n"
    )
    (out / "README.md").write_text(readme, encoding="utf-8")
    return {
        "dir": str(out),
        "kind": kind,
        "port": int(port),
        "bind": bind,
        "files": [
            str(out / name)
            for name in ("server.py", "client.sh", "run_peer.sh", "script.json", "lab.json", "README.md")
        ],
    }


def lab_from_config(config: dict[str, Any], *, run_dir: str | Path | None = None, target: str | Path | None = None) -> LabAdapter:
    return LabAdapter(config, run_dir=run_dir, target=target)
