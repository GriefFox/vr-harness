from __future__ import annotations

import copy
import json
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import STAGES, __version__
from .config import load_config, resolve_data_dir
from .credentials import (
    PROVIDER_PRESETS,
    CredentialError,
    CredentialStore,
)
from .pipeline import Pipeline, PipelineError, run_detail
from .store import Store
from .util import deep_merge, read_json, resolve_env_ref


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class ApiState:
    def __init__(self, config: dict[str, Any], config_path: str | None = None):
        self.base_config = config
        self.config_path = config_path
        self.data_dir = resolve_data_dir(config)
        self.store = Store(self.data_dir)

    def config_for_target(self, target: str | None) -> dict[str, Any]:
        if self.config_path:
            try:
                return load_config(self.config_path, target_dir=target)
            except Exception:
                return self.base_config
        cfg = copy.deepcopy(self.base_config)
        if target:
            for name in ("harness.json", ".vr-harness.json"):
                path = Path(target) / name
                if path.is_file():
                    try:
                        data = resolve_env_ref(read_json(path))
                        if isinstance(data, dict):
                            cfg = deep_merge(cfg, data)
                    except Exception:
                        pass
                    break
        return cfg

    def credentials(self) -> CredentialStore:
        return CredentialStore(self.data_dir)


class HarnessHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"vr-harness/{__version__}"

    @property
    def state(self) -> ApiState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):  # type: ignore[attr-defined]
            return
        super().log_message(fmt, *args)

    # ------------------------------------------------------------- helpers
    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > 10 * 1024 * 1024:
            raise ApiError(413, "request body too large")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ApiError(400, f"invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "JSON body must be an object")
        return data

    def _parts(self) -> tuple[list[str], dict[str, list[str]]]:
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/") if p]
        query = parse_qs(parsed.query)
        return parts, query

    def _q1(self, query: dict[str, list[str]], key: str, default: str | None = None) -> str | None:
        vals = query.get(key)
        return vals[0] if vals else default

    # --------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        try:
            self._dispatch_get()
        except ApiError as exc:
            self._safe_error(exc.status, exc.message)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            self._safe_error(500, str(exc))

    def _safe_error(self, status: int, message: str) -> None:
        try:
            self._send_json(status, {"error": message})
        except Exception:
            pass

    def _dispatch_get(self) -> None:
        parts, query = self._parts()
        store = self.state.store

        if parts == ["api", "info"]:
            self._send_json(
                200,
                {
                    "name": "vr-harness",
                    "version": __version__,
                    "stages": STAGES,
                    "data_dir": str(self.state.data_dir),
                    "event_stream": "/api/event",
                    "subscription_hint": (
                        "Provider subscriptions are configured via /api/credentials "
                        "or `vr-harness credentials add`; events stream via GET /api/event."
                    ),
                },
            )
            return

        if parts == ["api", "event"]:
            self._handle_sse(query)
            return

        if parts == ["api", "runs"]:
            runs = store.list_runs()
            for r in runs:
                r.pop("config", None)
            self._send_json(200, {"runs": runs})
            return

        if len(parts) >= 3 and parts[:2] == ["api", "runs"]:
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            if len(parts) == 3:
                self._send_json(200, run_detail(store, run_id))
                return
            tail = parts[3]
            if tail == "artefacts" and len(parts) == 4:
                arts = store.list_artefacts(
                    run_id, kind=self._q1(query, "kind"), stage=self._q1(query, "stage")
                )
                self._send_json(200, {"artefacts": arts})
                return
            if tail == "artefacts" and len(parts) == 5:
                art = store.get_artefact(run_id, parts[4])
                if not art:
                    raise ApiError(404, f"artefact not found: {parts[4]}")
                self._send_json(200, {"artefact": art})
                return
            kind_map = {
                "findings": "finding",
                "clusters": "cluster",
                "pocs": "poc",
                "chains": "chain",
            }
            if tail in kind_map and len(parts) == 4:
                arts = store.list_artefacts(run_id, kind=kind_map[tail])
                self._send_json(200, {tail: arts})
                return
            if tail == "exploit" and len(parts) == 4:
                art = store.get_artefact(run_id, "exploit")
                self._send_json(200, {"exploit": art["data"] if art else None})
                return
            if tail == "audit" and len(parts) == 4:
                audits = store.list_audits(run_id, stage=self._q1(query, "stage"))
                self._send_json(200, {"audits": audits})
                return
            raise ApiError(404, "unknown run route")

        if parts == ["api", "audit"]:
            audits = store.list_audits(
                self._q1(query, "run"), stage=self._q1(query, "stage")
            )
            self._send_json(200, {"audits": audits})
            return

        if parts == ["api", "credentials"]:
            cred_store = self.state.credentials()
            providers = {
                k: {
                    "description": v.get("description"),
                    "base_url": v.get("base_url"),
                    "style": v.get("style"),
                    "env": v.get("env"),
                }
                for k, v in PROVIDER_PRESETS.items()
            }
            self._send_json(
                200,
                {"credentials": cred_store.list(), "providers": providers},
            )
            return

        if parts == ["api", "providers"]:
            providers = {
                k: {
                    "description": v.get("description"),
                    "base_url": v.get("base_url"),
                    "style": v.get("style"),
                    "env": v.get("env"),
                }
                for k, v in PROVIDER_PRESETS.items()
            }
            self._send_json(200, {"providers": providers})
            return

        raise ApiError(404, "not found")

    def _handle_sse(self, query: dict[str, list[str]]) -> None:
        store = self.state.store
        try:
            since = int(self._q1(query, "since", "0") or 0)
        except ValueError:
            raise ApiError(400, "since must be an integer")
        run_id = self._q1(query, "run")
        types_raw = self._q1(query, "types")
        types = [t.strip() for t in types_raw.split(",") if t.strip()] if types_raw else None
        latest = store.latest_seq()

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        httpd = self.server
        with httpd.state_cond:  # type: ignore[attr-defined]
            httpd.active_streams += 1  # type: ignore[attr-defined]
        gen = None
        try:
            self.wfile.write(f"retry: 1000\n\n: connected latest_seq={latest}\n\n".encode("utf-8"))
            self.wfile.flush()
            gen = store.iter_events(
                since=since, run_id=run_id, types=types, heartbeat=15.0, poll_interval=0.35
            )
            for ev in gen:
                if httpd.stopping.is_set():  # type: ignore[attr-defined]
                    break
                if ev is None:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                payload = json.dumps(ev, default=str)
                frame = f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {payload}\n\n"
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            if gen is not None:
                try:
                    gen.close()
                except Exception:
                    pass
            with httpd.state_cond:  # type: ignore[attr-defined]
                httpd.active_streams -= 1  # type: ignore[attr-defined]
                httpd.state_cond.notify_all()  # type: ignore[attr-defined]

    # -------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        try:
            self._dispatch_post()
        except ApiError as exc:
            self._safe_error(exc.status, exc.message)
        except PipelineError as exc:
            self._safe_error(400, str(exc))
        except CredentialError as exc:
            self._safe_error(400, str(exc))
        except (KeyError, ValueError) as exc:
            self._safe_error(400, str(exc))
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            self._safe_error(500, str(exc))

    def _dispatch_post(self) -> None:
        parts, _ = self._parts()
        store = self.state.store
        body = self._read_json()

        if parts == ["api", "runs"]:
            target = body.get("target")
            if not target:
                raise ApiError(400, "target is required")
            target_path = Path(str(target)).expanduser()
            if not target_path.is_absolute():
                target_path = (Path.cwd() / target_path).resolve()
            cfg = self.state.config_for_target(str(target_path))
            pipeline = Pipeline(store, cfg)
            run = pipeline.start_run(
                target_path,
                from_stage=body.get("from_stage", "graph"),
                hypotheses=body.get("hypotheses"),
                slice_ids=body.get("slice_ids"),
                max_slices=body.get("max_slices"),
                findings=body.get("findings"),
                artefacts=body.get("artefacts"),
                auto=bool(body.get("auto", False)),
                agent_enabled=body.get("agent_enabled"),
            )
            self._send_json(201, run_detail(store, run["id"]))
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "checkpoint":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            result = pipeline.resume_run(
                run_id,
                action=body.get("action", "approve"),
                note=body.get("note", ""),
                auto=bool(body.get("auto", False)),
                activate_gate=body.get("activate_gate"),
            )
            self._send_json(200, run_detail(store, result["id"]))
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "findings":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            if isinstance(body.get("findings"), list):
                injected = [pipeline.inject_finding(run_id, f) for f in body["findings"] if isinstance(f, dict)]
                self._send_json(201, {"findings": injected})
                return
            finding = pipeline.inject_finding(run_id, body)
            self._send_json(201, {"finding": finding})
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "artefacts":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            if isinstance(body.get("artefacts"), list):
                injected = []
                for item in body["artefacts"]:
                    if not isinstance(item, dict) or not item.get("kind"):
                        raise ApiError(400, "each artefact requires 'kind'")
                    data = item.get("data")
                    if not isinstance(data, dict):
                        data = {
                            k: v
                            for k, v in item.items()
                            if k not in ("kind", "stage", "artefact_id")
                        }
                    injected.append(
                        pipeline.inject_artefact(
                            run_id,
                            str(item["kind"]),
                            data,
                            stage=item.get("stage"),
                            artefact_id=item.get("artefact_id") or item.get("id"),
                        )
                    )
                self._send_json(201, {"artefacts": injected})
                return
            kind = body.get("kind")
            if not kind:
                raise ApiError(400, "kind is required")
            data = body.get("data")
            if not isinstance(data, dict):
                data = {
                    k: v
                    for k, v in body.items()
                    if k not in ("kind", "stage", "artefact_id")
                }
            art = pipeline.inject_artefact(
                run_id,
                str(kind),
                data,
                stage=body.get("stage"),
                artefact_id=body.get("artefact_id") or body.get("id"),
            )
            self._send_json(201, {"artefact": art})
            return

        convenience = {
            "clusters": ("cluster", "triage", "cluster"),
            "pocs": ("poc", "poc", "poc"),
            "chains": ("chain", "chain", "chain"),
            "slices": ("slices", "slicing", "slices"),
            "recon": ("recon", "recon", "recon"),
            "exploit": ("exploit", "exploit", "exploit"),
        }
        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] in convenience:
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            kind, default_stage, response_key = convenience[parts[3]]
            wrapped = (
                isinstance(body.get("data"), dict)
                and set(body.keys()) <= {"data", "stage", "artefact_id", "kind"}
            )
            data = body["data"] if wrapped else body
            stage = body.get("stage") if wrapped else None
            aid = (body.get("artefact_id") if wrapped else None) or (
                data.get("artefact_id") if isinstance(data, dict) else None
            )
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            art = pipeline.inject_artefact(
                run_id,
                kind,
                data,
                stage=stage or default_stage,
                artefact_id=aid,
            )
            self._send_json(201, {"artefact": art, response_key: art["data"]})
            return

        if (
            len(parts) == 5
            and parts[:2] == ["api", "runs"]
            and parts[3] == "gates"
        ):
            run_id, gate_id = parts[2], parts[4]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            exploit = pipeline.update_gate(
                run_id,
                gate_id,
                body.get("status", ""),
                body.get("evidence"),
                actor=body.get("actor", "researcher"),
            )
            self._send_json(200, {"exploit": exploit})
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "interventions":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = Pipeline(store, run.get("config") or self.state.base_config)
            exploit = pipeline.add_intervention(
                run_id, body.get("note", ""), actor=body.get("actor", "researcher")
            )
            self._send_json(200, {"exploit": exploit})
            return

        if parts == ["api", "credentials"]:
            cred_store = self.state.credentials()
            secret = body.get("secret") or body.get("api_key") or body.get("token")
            view = cred_store.add(
                body.get("provider", "opencode"),
                secret,
                kind=body.get("kind", "api_key"),
                label=body.get("label"),
                base_url=body.get("base_url"),
                plan=body.get("plan"),
                style=body.get("style") or body.get("api_style"),
                model=body.get("model"),
                secret_env=body.get("secret_env"),
                chat_path=body.get("chat_path"),
                messages_path=body.get("messages_path"),
                max_tokens_field=body.get("max_tokens_field"),
            )
            store.append_event(None, "credential.updated", {"credential": view})
            self._send_json(201, {"credential": view})
            return

        if len(parts) == 4 and parts[:2] == ["api", "credentials"] and parts[3] == "activate":
            cred_store = self.state.credentials()
            view = cred_store.activate(parts[2])
            store.append_event(None, "credential.updated", {"credential": view})
            self._send_json(200, {"credential": view})
            return

        raise ApiError(404, "not found")

    # ------------------------------------------------------------ DELETE
    def do_DELETE(self) -> None:  # noqa: N802
        try:
            parts, _ = self._parts()
            if len(parts) == 3 and parts[:2] == ["api", "credentials"]:
                cred_store = self.state.credentials()
                if not cred_store.remove(parts[2]):
                    raise ApiError(404, f"credential not found: {parts[2]}")
                self.state.store.append_event(
                    None, "credential.updated", {"credential_id": parts[2], "removed": True}
                )
                self._send_json(200, {"removed": True, "id": parts[2]})
                return
            raise ApiError(404, "not found")
        except ApiError as exc:
            self._safe_error(exc.status, exc.message)
        except Exception as exc:  # pragma: no cover
            self._safe_error(500, str(exc))


class HarnessServer:
    def __init__(
        self,
        config: dict[str, Any],
        *,
        config_path: str | None = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        quiet: bool = False,
    ):
        self.state = ApiState(config, config_path=config_path)
        self.httpd = ThreadingHTTPServer((host, port), HarnessHandler)
        self.httpd.daemon_threads = True
        self.httpd.state = self.state  # type: ignore[attr-defined]
        self.httpd.quiet = quiet  # type: ignore[attr-defined]
        self.httpd.stopping = threading.Event()  # type: ignore[attr-defined]
        self.httpd.state_cond = threading.Condition()  # type: ignore[attr-defined]
        self.httpd.active_streams = 0  # type: ignore[attr-defined]
        self.host = host
        self.port = self.httpd.server_address[1]

    def serve_forever(self) -> None:
        self.httpd.serve_forever()

    def shutdown(self) -> None:
        self.httpd.stopping.set()  # type: ignore[attr-defined]
        self.httpd.shutdown()
        self.httpd.server_close()
        with self.httpd.state_cond:  # type: ignore[attr-defined]
            if self.httpd.active_streams:  # type: ignore[attr-defined]
                self.httpd.state_cond.wait(timeout=1.5)  # type: ignore[attr-defined]
        self.state.store.close()

    def start_background(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread
