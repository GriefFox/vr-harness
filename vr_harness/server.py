from __future__ import annotations

import copy
import hmac
import json
import os
import secrets
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import STAGES, __version__
from .config import load_config, resolve_data_dir
from .chat import ChatSession
from .credentials import (
    PROVIDER_ALIASES,
    PROVIDER_PRESETS,
    CredentialError,
    CredentialStore,
    provider_ready,
    resolve_provider,
)
from .jobs import JobQueue
from .models import discover_models
from .observability import collect_metrics, prometheus_metrics
from .oauth import (
    OAuthError,
    device_authorization_poll,
    device_authorization_start,
    oauth_metadata,
)
from .pipeline import Pipeline, PipelineError, new_run_id, run_detail
from .sessions import export_chat_session
from .store import Store
from .util import deep_merge, now_iso, read_json, redact_obj, resolve_env_ref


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
        self.cancel_events: dict[str, threading.Event] = {}
        self.run_locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()
        self.oauth_pending: dict[str, dict[str, Any]] = {}
        self.oauth_lock = threading.Lock()
        self.server_cfg = config.get("server", {}) if isinstance(config, dict) else {}
        if not isinstance(self.server_cfg, dict):
            self.server_cfg = {}
        self.recovery = self.store.recover_interrupted()
        workers = int(self.server_cfg.get("job_workers", 2) or 2)
        self.job_queue = JobQueue(
            self.store, self._run_job, workers=workers, data_dir=str(self.data_dir)
        )
        self.job_queue.start()

    def run_lock(self, run_id: str) -> threading.RLock:
        with self._locks_guard:
            lock = self.run_locks.get(run_id)
            if lock is None:
                lock = threading.RLock()
                self.run_locks[run_id] = lock
            return lock

    def _run_job(self, job: dict[str, Any], cancel_ev: threading.Event) -> dict[str, Any]:
        kind = str(job.get("kind") or "run")
        payload = job.get("payload") or {}
        if kind != "run":
            raise ApiError(400, f"unsupported job kind: {kind}")
        target = payload.get("target")
        if not target:
            raise ApiError(400, "target is required")
        target_path = Path(str(target)).expanduser()
        if not target_path.is_absolute():
            target_path = (Path.cwd() / target_path).resolve()
        cfg = self.config_for_target(str(target_path))
        run_id = str(payload.get("run_id") or job.get("run_id") or new_run_id())
        pipeline = Pipeline(
            self.store,
            cfg,
            cancel_event=cancel_ev,
            cancel_events={run_id: cancel_ev},
        )
        run = pipeline.start_run(
            target_path,
            run_id=run_id,
            from_stage=payload.get("from_stage", "graph"),
            hypotheses=payload.get("hypotheses"),
            slice_ids=payload.get("slice_ids"),
            max_slices=payload.get("max_slices"),
            findings=payload.get("findings"),
            artefacts=payload.get("artefacts"),
            weights=payload.get("weights") or payload.get("slice_weights"),
            changed_only=bool(payload.get("changed_only", False)),
            git_base=payload.get("git_base"),
            auto=bool(payload.get("auto", False)),
            agent_enabled=payload.get("agent_enabled"),
        )
        self.cancel_events.pop(run_id, None)
        return {
            "run_id": run["id"],
            "run": run_detail(self.store, run["id"]),
        }

    def submit_run_job(self, payload: dict[str, Any]) -> dict[str, Any]:
        run_id = new_run_id()
        job_payload = dict(payload)
        job_payload["run_id"] = run_id
        job = self.job_queue.submit("run", job_payload, run_id=run_id)
        return {"job": job, "job_id": job["id"], "run_id": run_id, "status": "queued"}

    def auth_token(self) -> str | None:
        token = self.server_cfg.get("auth_token")
        env_name = self.server_cfg.get("auth_env") or "VR_HARNESS_API_TOKEN"
        if not token and env_name:
            token = os.environ.get(str(env_name))
        token = resolve_env_ref(token) if token else None
        return str(token) if token else None

    def run_timeout(self) -> float:
        try:
            return float(self.server_cfg.get("run_timeout") or 0)
        except (TypeError, ValueError):
            return 0.0

    def cancel_event(self, run_id: str) -> threading.Event:
        ev = self.cancel_events.get(run_id)
        if ev is None:
            ev = threading.Event()
            self.cancel_events[run_id] = ev
        return ev

    def pipeline_for(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
    ) -> Pipeline:
        timeout = self.run_timeout()
        deadline = time.time() + timeout if timeout > 0 else None
        ev = self.cancel_event(run_id) if run_id else threading.Event()
        return Pipeline(
            self.store,
            cfg,
            cancel_event=ev,
            deadline=deadline,
            cancel_events=self.cancel_events,
        )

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
        return CredentialStore(self.data_dir, config=self.base_config)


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
    def _check_auth(self) -> None:
        token = self.state.auth_token()
        if not token:
            return
        supplied = None
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
        if not supplied:
            supplied = self.headers.get("X-API-Key")
        if not supplied:
            _, query = self._parts()
            supplied = self._q1(query, "token")
        if not supplied or not hmac.compare_digest(str(supplied), token):
            raise ApiError(401, "unauthorized: provide Authorization: Bearer <token>")

    def _check_csrf(self) -> None:
        origin = self.headers.get("Origin")
        origins = self.state.server_cfg.get("cors_origins") or []
        if origin and isinstance(origins, list) and origins:
            if origin not in origins and "*" not in origins:
                raise ApiError(403, f"origin not allowed: {origin}")
        token = self.state.server_cfg.get("csrf_token")
        if token:
            supplied = self.headers.get("X-CSRF-Token")
            if not supplied or not hmac.compare_digest(str(supplied), str(token)):
                raise ApiError(403, "invalid or missing X-CSRF-Token")

    def _paginate(self, items: list[Any], query: dict[str, list[str]]) -> tuple[list[Any], dict[str, Any]]:
        try:
            offset = max(0, int(self._q1(query, "offset", "0") or 0))
            limit = int(self._q1(query, "limit", "0") or 0)
        except ValueError:
            raise ApiError(400, "limit/offset must be integers")
        total = len(items)
        sliced = items[offset:]
        if limit > 0:
            sliced = sliced[:limit]
        return sliced, {"total": total, "offset": offset, "limit": limit}

    def _cors_headers(self) -> dict[str, str]:
        origins = self.state.server_cfg.get("cors_origins") or []
        origin = self.headers.get("Origin")
        if origin and isinstance(origins, list) and (origin in origins or "*" in origins):
            return {
                "Access-Control-Allow-Origin": origin if origin != "*" else "*",
                "Access-Control-Allow-Headers": "Authorization, Content-Type, X-API-Key",
                "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
            }
        return {}

    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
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
    def do_OPTIONS(self) -> None:  # noqa: N802
        headers = self._cors_headers()
        if not headers:
            self._safe_error(404, "not found")
            return
        self.send_response(204)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._check_auth()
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
                    "auth_required": bool(self.state.auth_token()),
                    "subscription_hint": (
                        "Provider subscriptions are configured via /api/credentials "
                        "or `vr-harness credentials add`; events stream via GET /api/event."
                    ),
                },
            )
            return

        if parts == ["api", "health"]:
            integ = store.integrity_check()
            self._send_json(
                200 if integ.get("ok", True) else 503,
                {
                    "status": "ok" if integ.get("ok", True) else "degraded",
                    "runs": len(store.list_runs()),
                    "latest_seq": store.latest_seq(),
                    "auth_required": bool(self.state.auth_token()),
                    "db": {"ok": integ.get("ok", True), "schema_version": integ.get("schema_version")},
                    "jobs": self.state.job_queue.status(),
                    "recovered": self.state.recovery,
                    "version": __version__,
                    "time": now_iso(),
                },
            )
            return
        if parts == ["api", "metrics"]:
            metrics = collect_metrics(store)
            fmt = (self._q1(query, "format", "json") or "json").lower()
            if fmt in ("prometheus", "prom"):
                body = prometheus_metrics(metrics).encode("utf-8")
                self._send_bytes(200, body, "text/plain; version=0.0.4; charset=utf-8")
                return
            self._send_json(200, metrics)
            return
        if parts == ["api", "models"]:
            target = self._q1(query, "target")
            cfg = self.state.config_for_target(target)
            cred_store = CredentialStore(self.state.data_dir, config=self.state.base_config)
            try:
                resolved = resolve_provider(cfg, cred_store)
            except CredentialError as exc:
                self._send_json(200, {"models": [], "error": str(exc)})
                return
            refresh = (self._q1(query, "refresh", "0") or "0").lower() in ("1", "true", "yes")
            try:
                data = discover_models(self.state.data_dir, cfg, resolved, refresh=refresh)
            except Exception as exc:
                data = {"models": [], "error": str(exc)}
            self._send_json(200, data)
            return
        if parts == ["api", "jobs"]:
            jobs, meta = self._paginate(store.list_jobs(limit=1000), query)
            self._send_json(200, {"jobs": jobs, "queue": self.state.job_queue.status(), **meta})
            return
        if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
            job = store.get_job(parts[2])
            if not job:
                raise ApiError(404, f"job not found: {parts[2]}")
            data: dict[str, Any] = {"job": job}
            if job.get("run_id") and store.get_run(job["run_id"]):
                data["run"] = run_detail(store, job["run_id"])
            self._send_json(200, data)
            return
        if parts == ["api", "audit", "verify"]:
            self._send_json(200, store.verify_audit_chain())
            return
        if parts == ["api", "oauth", "providers"]:
            cfg = self.state.base_config
            oauth_cfg = cfg.get("oauth", {}) if isinstance(cfg, dict) else {}
            providers = (oauth_cfg.get("providers") if isinstance(oauth_cfg, dict) else {}) or {}
            self._send_json(200, {"providers": providers})
            return

        if parts == ["api", "chat", "sessions"]:
            sessions = store.list_chat_sessions(
                limit=int(self._q1(query, "limit", "100") or 100)
            )
            sessions, meta = self._paginate(sessions, query)
            self._send_json(200, {"sessions": sessions, **meta})
            return
        if len(parts) == 4 and parts[:3] == ["api", "chat", "sessions"]:
            session_id = parts[3]
            session = store.get_chat_session(session_id)
            if not session:
                raise ApiError(404, f"chat session not found: {session_id}")
            self._send_json(
                200,
                {
                    "session": session,
                    "messages": store.list_chat_messages(session_id),
                },
            )
            return
        if len(parts) == 5 and parts[:3] == ["api", "chat", "sessions"] and parts[4] == "export":
            data = export_chat_session(store, parts[3])
            if not data:
                raise ApiError(404, f"chat session not found: {parts[3]}")
            body = json.dumps(data, indent=2, default=str).encode("utf-8")
            self._send_bytes(
                200,
                body,
                "application/json; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="{parts[3]}-trace.json"'
                },
            )
            return

        if parts == ["api", "event"]:
            self._handle_sse(query)
            return

        if parts == ["api", "runs"]:
            runs = store.list_runs()
            try:
                offset = max(0, int(self._q1(query, "offset", "0") or 0))
                limit = int(self._q1(query, "limit", "0") or 0)
            except ValueError:
                raise ApiError(400, "limit/offset must be integers")
            total = len(runs)
            if offset:
                runs = runs[offset:]
            if limit > 0:
                runs = runs[:limit]
            for r in runs:
                r.pop("config", None)
            self._send_json(200, {"runs": runs, "total": total, "offset": offset, "limit": limit})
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
                arts, meta = self._paginate(arts, query)
                self._send_json(200, {"artefacts": arts, **meta})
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
                "fuzz": "fuzz",
            }
            if tail in kind_map and len(parts) == 4:
                arts = store.list_artefacts(run_id, kind=kind_map[tail])
                arts, meta = self._paginate(arts, query)
                self._send_json(200, {tail: arts, **meta})
                return
            if tail == "exploit" and len(parts) == 4:
                art = store.get_artefact(run_id, "exploit")
                self._send_json(200, {"exploit": art["data"] if art else None})
                return
            if tail == "audit" and len(parts) == 4:
                audits = store.list_audits(run_id, stage=self._q1(query, "stage"))
                audits, meta = self._paginate(audits, query)
                self._send_json(200, {"audits": audits, **meta})
                return
            if tail == "report" and len(parts) == 4:
                from .report import render_report

                fmt = (self._q1(query, "format", "md") or "md").lower()
                try:
                    text = render_report(store, run_id, fmt)
                except ValueError as exc:
                    raise ApiError(400, str(exc)) from exc
                content_type = (
                    "text/markdown; charset=utf-8"
                    if fmt in ("md", "markdown")
                    else "application/sarif+json; charset=utf-8"
                    if fmt == "sarif"
                    else "application/json; charset=utf-8"
                )
                self._send_bytes(
                    200,
                    text.encode("utf-8"),
                    content_type,
                    headers={
                        "Content-Disposition": f'attachment; filename="{run_id}.{fmt if fmt != "markdown" else "md"}"'
                    },
                )
                return
            if tail == "export" and len(parts) == 4:
                from .report import build_bundle_bytes

                with_graph = (self._q1(query, "with_graph", "0") or "0").lower() in ("1", "true", "yes")
                payload = build_bundle_bytes(store, run_id, include_graph=with_graph)
                self._send_bytes(
                    200,
                    payload,
                    "application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{run_id}-bundle.zip"'},
                )
                return
            raise ApiError(404, "unknown run route")

        if parts == ["api", "audit"]:
            audits = store.list_audits(
                self._q1(query, "run"), stage=self._q1(query, "stage")
            )
            audits, meta = self._paginate(audits, query)
            self._send_json(200, {"audits": audits, **meta})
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

    def _handle_chat(self, body: dict[str, Any]) -> None:
        message = body.get("message") or body.get("prompt") or body.get("text")
        if not message or not str(message).strip():
            raise ApiError(400, "message is required")
        stream = body.get("stream")
        if stream is None:
            stream = bool(self.state.server_cfg.get("chat_stream", False))
        target = body.get("cwd") or body.get("target")
        cfg = self.state.config_for_target(str(target) if target else None)
        cwd = body.get("cwd")
        if cwd:
            cwd_path = Path(str(cwd)).expanduser()
            if not cwd_path.is_absolute():
                cwd_path = (Path.cwd() / cwd_path).resolve()
        else:
            cwd_path = Path.cwd()
        auto_approve = bool(body.get("auto_approve", False))
        try:
            session = ChatSession(
                cfg,
                self.state.store,
                cwd=cwd_path,
                model=body.get("model"),
                provider=body.get("provider"),
                auto_approve=auto_approve,
                stream=True if stream else False,
                resume_session_id=body.get("session_id") or body.get("resume_session_id"),
                new_session=not bool(body.get("session_id") or body.get("resume_session_id")),
            )
        except Exception as exc:
            raise ApiError(400, str(exc)) from exc
        if not stream:
            text = session.ask(str(message))
            self._send_json(
                200,
                {
                    "response": text,
                    "session_id": session.chat_session_db_id,
                    "provider": (session.resolved or {}).get("provider"),
                    "model": (session.resolved or {}).get("model"),
                    "auto_approve": auto_approve,
                },
            )
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        self.end_headers()
        self.close_connection = True

        def emit(kind: str, payload: dict[str, Any]) -> None:
            try:
                frame = f"event: {kind}\ndata: {json.dumps(payload, default=str)}\n\n"
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def sink(kind: str, payload: dict[str, Any]) -> None:
            if kind == "error":
                payload = redact_obj(payload)
            emit(kind, payload)

        session.event_sink = sink
        try:
            text = session.ask(str(message))
            emit(
                "done",
                {
                    "text": text,
                    "session_id": session.chat_session_db_id,
                    "provider": (session.resolved or {}).get("provider"),
                    "model": (session.resolved or {}).get("model"),
                },
            )
        except Exception as exc:
            emit("error", {"text": f"{type(exc).__name__}: {exc}"})
        return

    # -------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        try:
            self._check_auth()
            self._check_csrf()
            self._dispatch_post()
        except ApiError as exc:
            self._safe_error(exc.status, exc.message)
        except PipelineError as exc:
            self._safe_error(400, str(exc))
        except CredentialError as exc:
            self._safe_error(400, str(exc))
        except OAuthError as exc:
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
            if body.get("async") or body.get("background"):
                queued = self.state.submit_run_job({**body, "target": str(target_path)})
                self._send_json(202, queued)
                return
            cfg = self.state.config_for_target(str(target_path))
            pipeline = self.state.pipeline_for(cfg)
            run = pipeline.start_run(
                target_path,
                from_stage=body.get("from_stage", "graph"),
                hypotheses=body.get("hypotheses"),
                slice_ids=body.get("slice_ids"),
                max_slices=body.get("max_slices"),
                findings=body.get("findings"),
                artefacts=body.get("artefacts"),
                weights=body.get("weights") or body.get("slice_weights"),
                changed_only=bool(body.get("changed_only", False)),
                git_base=body.get("git_base"),
                auto=bool(body.get("auto", False)),
                agent_enabled=body.get("agent_enabled"),
            )
            self._send_json(201, run_detail(store, run["id"]))
            return
        if parts == ["api", "jobs"]:
            kind = str(body.get("kind") or "run")
            if kind != "run":
                raise ApiError(400, f"unsupported job kind: {kind}")
            if not body.get("target"):
                raise ApiError(400, "target is required")
            target_path = Path(str(body["target"])).expanduser()
            if not target_path.is_absolute():
                target_path = (Path.cwd() / target_path).resolve()
            queued = self.state.submit_run_job({**body, "target": str(target_path)})
            self._send_json(202, queued)
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
            job_id = parts[2]
            job = store.get_job(job_id)
            if not job:
                raise ApiError(404, f"job not found: {job_id}")
            cancelled = self.state.job_queue.cancel(
                job_id, str(body.get("reason") or "cancelled via API")
            ) or job
            rid = job.get("run_id")
            if rid and store.get_run(rid):
                run = store.get_run(rid) or {}
                with self.state.run_lock(rid):
                    pipeline = self.state.pipeline_for(
                        run.get("config") or self.state.base_config, run_id=rid
                    )
                    self.state.cancel_event(rid).set()
                    pipeline.cancel_run(rid, reason=str(body.get("reason") or "job cancelled"))
            self._send_json(200, {"job": cancelled, "cancelled": True})
            return
        if parts == ["api", "chat"]:
            self._handle_chat(body)
            return
        if parts == ["api", "oauth", "device", "start"]:
            provider_raw = str(body.get("provider") or "opencode")
            canonical = PROVIDER_ALIASES.get(provider_raw, provider_raw)
            cfg = self.state.config_for_target(None)
            meta = oauth_metadata(cfg, canonical) or oauth_metadata(cfg, provider_raw)
            client_id = body.get("client_id") or meta.get("client_id") or os.environ.get("VR_HARNESS_OAUTH_CLIENT_ID")
            device_url = body.get("device_url") or meta.get("device_authorization_endpoint")
            token_url = body.get("token_url") or meta.get("token_endpoint")
            if not client_id or not device_url or not token_url:
                raise ApiError(
                    400,
                    "client_id, device_url and token_url are required "
                    "(pass them or configure oauth.providers.<provider>)",
                )
            start = device_authorization_start(
                client_id=str(client_id),
                device_authorization_endpoint=str(device_url),
                scope=body.get("scope") or meta.get("scope"),
            )
            flow_id = "oauth_" + secrets.token_hex(8)
            with self.state.oauth_lock:
                self.state.oauth_pending[flow_id] = {
                    "provider": canonical,
                    "client_id": str(client_id),
                    "token_url": str(token_url),
                    "scope": body.get("scope") or meta.get("scope"),
                    "device_code": start["device_code"],
                    "user_code": start["user_code"],
                    "verification_uri": start["verification_uri"],
                    "interval": start["interval"],
                    "expires_at": time.time() + float(start["expires_in"]),
                    "base_url": body.get("base_url"),
                    "model": body.get("model"),
                    "style": body.get("style"),
                    "plan": body.get("plan"),
                }
            self._send_json(
                201,
                {
                    "flow_id": flow_id,
                    "provider": canonical,
                    "user_code": start["user_code"],
                    "verification_uri": start["verification_uri"],
                    "verification_uri_complete": start.get("verification_uri_complete"),
                    "interval": start["interval"],
                    "expires_in": start["expires_in"],
                },
            )
            return
        if parts == ["api", "oauth", "device", "poll"]:
            flow_id = body.get("flow_id")
            with self.state.oauth_lock:
                pending = self.state.oauth_pending.get(str(flow_id)) if flow_id else None
            if not pending:
                raise ApiError(404, "unknown or expired oauth flow_id")
            if time.time() > float(pending.get("expires_at") or 0):
                with self.state.oauth_lock:
                    self.state.oauth_pending.pop(str(flow_id), None)
                raise ApiError(400, "oauth device authorization expired")
            token = device_authorization_poll(
                client_id=pending["client_id"],
                device_code=pending["device_code"],
                token_endpoint=pending["token_url"],
            )
            if token.get("pending"):
                self._send_json(
                    202,
                    {
                        "status": "pending",
                        "error": token.get("error"),
                        "interval": token.get("interval") or pending.get("interval"),
                    },
                )
                return
            extra: dict[str, Any] = {
                "token_type": token.get("token_type"),
                "scope": token.get("scope") or pending.get("scope"),
                "expires_in": token.get("expires_in"),
                "id_token": token.get("id_token"),
                "oauth": {
                    "flow": token.get("_oauth_flow"),
                    "token_endpoint": pending.get("token_url"),
                    "client_id": pending.get("client_id"),
                    "via": "http-device-flow",
                },
            }
            if token.get("expires_in") is not None:
                try:
                    extra["expires_at"] = time.time() + float(token["expires_in"])
                except (TypeError, ValueError):
                    pass
            if token.get("refresh_token"):
                extra["refresh_token"] = token["refresh_token"]
            cred_store = self.state.credentials()
            view = cred_store.add(
                pending["provider"],
                str(token["access_token"]),
                kind="oauth",
                label=body.get("label") or f"{pending['provider']} oauth",
                base_url=pending.get("base_url"),
                plan=pending.get("plan"),
                style=pending.get("style"),
                model=pending.get("model"),
                extra=extra,
            )
            with self.state.oauth_lock:
                self.state.oauth_pending.pop(str(flow_id), None)
            store.append_event(None, "credential.updated", {"credential": view})
            self._send_json(200, {"status": "authorized", "credential": view})
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "checkpoint":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
            result = pipeline.resume_run(
                run_id,
                action=body.get("action", "approve"),
                note=body.get("note", ""),
                auto=bool(body.get("auto", False)),
                activate_gate=body.get("activate_gate"),
            )
            self._send_json(200, run_detail(store, result["id"]))
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "cancel":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            self.state.cancel_event(run_id).set()
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
            pipeline.cancel_run(run_id, reason=str(body.get("reason") or "cancelled via API"))
            self._send_json(200, run_detail(store, run_id))
            return

        if (
            len(parts) == 4
            and parts[:2] == ["api", "runs"]
            and parts[3] == "rerun"
        ) or (
            len(parts) == 6
            and parts[:2] == ["api", "runs"]
            and parts[3] == "stages"
            and parts[5] == "rerun"
        ):
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            stage = body.get("stage") if len(parts) == 4 else parts[4]
            if not stage:
                raise ApiError(400, "stage is required")
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
            result = pipeline.rerun_stage(
                run_id,
                str(stage),
                auto=bool(body.get("auto", True)),
                clear_downstream=bool(body.get("clear_downstream", True)),
                keep_artefacts=bool(body.get("keep_artefacts", False)),
            )
            self._send_json(200, run_detail(store, result["id"]))
            return

        if len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "findings":
            run_id = parts[2]
            run = store.get_run(run_id)
            if not run:
                raise ApiError(404, f"run not found: {run_id}")
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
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
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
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
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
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
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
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
            pipeline = self.state.pipeline_for(
                run.get("config") or self.state.base_config, run_id=run_id
            )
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

    # ------------------------------------------------------------- PATCH
    def do_PATCH(self) -> None:  # noqa: N802
        try:
            self._check_auth()
            self._check_csrf()
            parts, _ = self._parts()
            body = self._read_json()
            store = self.state.store
            if len(parts) == 5 and parts[:2] == ["api", "runs"] and parts[3] == "artefacts":
                run_id, artefact_id = parts[2], parts[4]
                run = store.get_run(run_id)
                if not run:
                    raise ApiError(404, f"run not found: {run_id}")
                art = store.get_artefact(run_id, artefact_id)
                if not art:
                    raise ApiError(404, f"artefact not found: {artefact_id}")
                with self.state.run_lock(run_id):
                    data = copy.deepcopy(art.get("data") or {})
                    incoming = body.get("data") if isinstance(body.get("data"), dict) else body
                    if body.get("replace") is True:
                        data = dict(incoming)
                    else:
                        data.update(incoming)
                    updated = store.put_artefact(
                        run_id, art.get("stage") or "researcher", art.get("kind") or "artefact",
                        artefact_id, data,
                    )
                    store.append_audit(
                        run_id, "researcher", "artefact.patched",
                        {
                            "id": artefact_id,
                            "kind": art.get("kind"),
                            "keys": sorted(incoming.keys()) if isinstance(incoming, dict) else [],
                        },
                    )
                self._send_json(200, {"artefact": updated, "patched": True})
                return
            raise ApiError(404, "not found")
        except ApiError as exc:
            self._safe_error(exc.status, exc.message)
        except (KeyError, ValueError) as exc:
            self._safe_error(400, str(exc))
        except Exception as exc:  # pragma: no cover
            traceback.print_exc()
            self._safe_error(500, str(exc))

    # ------------------------------------------------------------ DELETE
    def do_DELETE(self) -> None:  # noqa: N802
        try:
            self._check_auth()
            self._check_csrf()
            parts, _ = self._parts()
            if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
                job_id = parts[2]
                if not self.state.store.get_job(job_id):
                    raise ApiError(404, f"job not found: {job_id}")
                cancelled = self.state.job_queue.cancel(job_id, "cancelled via API DELETE")
                self._send_json(200, {"cancelled": True, "job": cancelled})
                return
            if len(parts) == 3 and parts[:2] == ["api", "runs"]:
                run_id = parts[2]
                if not self.state.store.get_run(run_id):
                    raise ApiError(404, f"run not found: {run_id}")
                self.state.cancel_event(run_id).set()
                removed = self.state.store.delete_run(run_id)
                self._send_json(200, {"removed": bool(removed), "run_id": run_id})
                return
            if len(parts) == 5 and parts[:2] == ["api", "runs"] and parts[3] == "artefacts":
                run_id, artefact_id = parts[2], parts[4]
                if not self.state.store.get_run(run_id):
                    raise ApiError(404, f"run not found: {run_id}")
                deleted = self.state.store.delete_artefact(run_id, artefact_id)
                if not deleted:
                    raise ApiError(404, f"artefact not found: {artefact_id}")
                self.state.store.append_audit(
                    run_id,
                    "researcher",
                    "artefact.deleted",
                    {"id": artefact_id, "kind": deleted.get("kind"), "stage": deleted.get("stage")},
                )
                self._send_json(
                    200,
                    {
                        "removed": True,
                        "id": artefact_id,
                        "kind": deleted.get("kind"),
                        "stage": deleted.get("stage"),
                    },
                )
                return
            if len(parts) == 4 and parts[:2] == ["api", "chat"] and parts[2] == "sessions":
                if not self.state.store.delete_chat_session(parts[3]):
                    raise ApiError(404, f"chat session not found: {parts[3]}")
                self._send_json(200, {"removed": True, "id": parts[3]})
                return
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

    def shutdown(self) -> dict[str, Any] | None:
        self.httpd.stopping.set()  # type: ignore[attr-defined]
        for ev in list(self.state.cancel_events.values()):
            try:
                ev.set()
            except Exception:
                pass
        queue_info = self.state.job_queue.stop(cancel_running=True, timeout=2.0)
        self.httpd.shutdown()
        self.httpd.server_close()
        with self.httpd.state_cond:  # type: ignore[attr-defined]
            if self.httpd.active_streams:  # type: ignore[attr-defined]
                self.httpd.state_cond.wait(timeout=1.5)  # type: ignore[attr-defined]
        self.state.store.close()
        return queue_info

    def start_background(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread
