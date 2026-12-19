"""Persistent background job queue used by the HTTP server."""
from __future__ import annotations

import queue
import threading
import time
import traceback
from typing import Any, Callable

from .util import now_iso


class JobQueue:
    def __init__(
        self,
        store: Any,
        handler: Callable[[dict[str, Any], threading.Event], dict[str, Any]],
        *,
        workers: int = 2,
        data_dir: str | None = None,
    ):
        self.store = store
        self.handler = handler
        self.workers = max(1, min(int(workers or 2), 8))
        self.data_dir = data_dir
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self.started = False

    def start(self) -> None:
        if self.started:
            return
        self.started = True
        self._stop.clear()
        for i in range(self.workers):
            thread = threading.Thread(
                target=self._worker, name=f"vr-job-worker-{i}", daemon=True
            )
            thread.start()
            self._threads.append(thread)
        # Requeue jobs that were queued but not started before a restart.
        try:
            for job in self.store.list_jobs(limit=500):
                if job.get("status") == "queued":
                    self._queue.put(job["id"])
        except Exception:
            pass

    def stop(self, *, cancel_running: bool = True, timeout: float = 3.0) -> dict[str, Any]:
        self._stop.set()
        cancelled: list[str] = []
        if cancel_running:
            with self._lock:
                items = list(self._cancel_events.items())
            for job_id, ev in items:
                ev.set()
                cancelled.append(job_id)
        for _ in self._threads:
            self._queue.put(None)
        deadline = time.time() + max(0.5, timeout)
        for thread in self._threads:
            thread.join(timeout=max(0.1, deadline - time.time()))
        alive = sum(1 for t in self._threads if t.is_alive())
        self.started = False
        self._threads.clear()
        return {"cancelled_jobs": cancelled, "alive_workers": alive}

    def submit(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        run_id: str | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        import secrets

        jid = job_id or ("job_" + secrets.token_hex(6))
        job = self.store.create_job(jid, kind, payload, run_id=run_id)
        self._queue.put(jid)
        return job

    def cancel(self, job_id: str, reason: str = "cancelled by request") -> dict[str, Any] | None:
        job = self.store.get_job(job_id)
        if not job:
            return None
        with self._lock:
            ev = self._cancel_events.get(job_id)
            if ev:
                ev.set()
        if job.get("status") in ("queued", "running"):
            self.store.update_job(
                job_id,
                status="cancelled",
                error=reason,
                finished_at=now_iso(),
            )
        return self.store.get_job(job_id)

    def cancel_event(self, job_id: str) -> threading.Event:
        with self._lock:
            ev = self._cancel_events.get(job_id)
            if ev is None:
                ev = threading.Event()
                self._cancel_events[job_id] = ev
            return ev

    def status(self) -> dict[str, Any]:
        return {
            "started": self.started,
            "workers": self.workers,
            "queued": self._queue.qsize(),
            "active": len([t for t in self._threads if t.is_alive()]),
        }

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                job_id = self._queue.get(timeout=0.3)
            except queue.Empty:
                continue
            if job_id is None:
                break
            try:
                job = self.store.get_job(job_id)
            except Exception:
                continue
            if not job:
                continue
            if job.get("status") != "queued":
                continue
            if job.get("status") == "cancelled" or self._stop.is_set():
                continue
            ev = self.cancel_event(job_id)
            if ev.is_set():
                self.store.update_job(
                    job_id, status="cancelled", error="cancelled", finished_at=now_iso()
                )
                continue
            started = now_iso()
            self.store.update_job(job_id, status="running", started_at=started)
            try:
                result = self.handler(job, ev) or {}
                current = self.store.get_job(job_id) or job
                if current.get("status") == "cancelled" or ev.is_set():
                    self.store.update_job(
                        job_id,
                        status="cancelled",
                        result=result,
                        run_id=result.get("run_id") or current.get("run_id"),
                        finished_at=now_iso(),
                    )
                else:
                    self.store.update_job(
                        job_id,
                        status="completed",
                        result=result,
                        run_id=result.get("run_id") or current.get("run_id"),
                        finished_at=now_iso(),
                    )
            except Exception as exc:
                traceback.print_exc()
                status = "cancelled" if ev.is_set() else "failed"
                self.store.update_job(
                    job_id,
                    status=status,
                    error=f"{type(exc).__name__}: {exc}",
                    finished_at=now_iso(),
                )
            finally:
                with self._lock:
                    self._cancel_events.pop(job_id, None)
                try:
                    self.store.append_event(
                        None,
                        "job.updated",
                        {"job_id": job_id, "status": (self.store.get_job(job_id) or {}).get("status")},
                    )
                except Exception:
                    pass
