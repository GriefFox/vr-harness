from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Iterator

from .util import now_iso


SCHEMA_VERSION = 2


def _audit_hash(prev_hash: str, run_id: str | None, stage: str | None, kind: str, payload_json: str, created_at: str) -> str:
    blob = json.dumps(
        [prev_hash, run_id, stage, kind, payload_json, created_at],
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class Store:
    """SQLite persistence for runs, events, artefacts, jobs and audits."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir).expanduser()
        self.runs_dir = self.data_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "harness.db"
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA busy_timeout=5000")
            self._create_schema()
            self.migrate()

    def _create_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                config_json TEXT NOT NULL,
                status TEXT NOT NULL,
                current_stage TEXT,
                stages_json TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(type, seq);
            CREATE TABLE IF NOT EXISTS artefacts (
                run_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                kind TEXT NOT NULL,
                artefact_id TEXT NOT NULL,
                data_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (run_id, artefact_id)
            );
            CREATE INDEX IF NOT EXISTS idx_artefacts_kind ON artefacts(run_id, kind);
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                stage TEXT,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                prev_hash TEXT,
                entry_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                result_json TEXT,
                error TEXT,
                run_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at);
            CREATE TABLE IF NOT EXISTS chat_sessions (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                provider TEXT,
                model TEXT,
                cwd TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                role TEXT NOT NULL,
                content_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(session_id, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_chat_messages_session ON chat_messages(session_id, seq);
            """
        )
        self.conn.commit()

    def migrate(self) -> dict[str, Any]:
        """Apply lightweight in-place schema migrations and backfill audit hashes."""
        applied: list[str] = []
        with self._lock:
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(audits)").fetchall()}
            if "prev_hash" not in cols:
                self.conn.execute("ALTER TABLE audits ADD COLUMN prev_hash TEXT")
                applied.append("audits.prev_hash")
            if "entry_hash" not in cols:
                self.conn.execute("ALTER TABLE audits ADD COLUMN entry_hash TEXT")
                applied.append("audits.entry_hash")
            self.conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS jobs ("
                "id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,"
                " payload_json TEXT NOT NULL, result_json TEXT, error TEXT, run_id TEXT,"
                " created_at TEXT NOT NULL, updated_at TEXT NOT NULL,"
                " started_at TEXT, finished_at TEXT)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at)"
            )
            # Backfill any legacy audit rows lacking chain hashes.
            rows = self.conn.execute(
                "SELECT id, run_id, stage, kind, payload_json, created_at, prev_hash, entry_hash"
                " FROM audits ORDER BY id ASC"
            ).fetchall()
            prev = "genesis"
            changed = False
            for row in rows:
                expected = _audit_hash(
                    prev, row["run_id"], row["stage"], row["kind"],
                    row["payload_json"], row["created_at"],
                )
                if row["prev_hash"] != prev or row["entry_hash"] != expected:
                    self.conn.execute(
                        "UPDATE audits SET prev_hash=?, entry_hash=? WHERE id=?",
                        (prev, expected, row["id"]),
                    )
                    changed = True
                prev = expected
            if changed:
                applied.append("audits.hash_chain_backfill")
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            self.conn.commit()
        return {"schema_version": SCHEMA_VERSION, "applied": applied}

    def schema_version(self) -> int:
        try:
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            return int(row["value"]) if row else 0
        except Exception:
            return 0

    def integrity_check(self) -> dict[str, Any]:
        with self._lock:
            rows = self.conn.execute("PRAGMA integrity_check").fetchall()
        messages = [str(r[0]) for r in rows]
        ok = messages == ["ok"]
        return {"ok": ok, "messages": messages, "schema_version": self.schema_version()}

    def backup(self, output_path: str | Path) -> dict[str, Any]:
        out = Path(output_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dest = sqlite3.connect(str(out))
            try:
                self.conn.backup(dest)
            finally:
                dest.close()
        return {
            "path": str(out),
            "bytes": out.stat().st_size if out.is_file() else 0,
            "schema_version": self.schema_version(),
            "created_at": now_iso(),
        }

    def recover_interrupted(self) -> dict[str, Any]:
        """Mark runs/jobs left running by a previous process as interrupted."""
        recovered_runs: list[str] = []
        recovered_jobs: list[str] = []
        now = now_iso()
        with self._lock:
            for row in self.conn.execute(
                "SELECT id, stages_json, current_stage FROM runs WHERE status IN ('running', 'awaiting_checkpoint')"
            ).fetchall():
                stages = json.loads(row["stages_json"] or "[]")
                changed = False
                for st in stages:
                    if st.get("status") == "running":
                        st["status"] = "failed"
                        st["error"] = st.get("error") or "interrupted (process restart)"
                        st["finished_at"] = st.get("finished_at") or now
                        changed = True
                if row["status"] == "running" or changed:
                    self.conn.execute(
                        "UPDATE runs SET status='failed', stages_json=?, updated_at=?, notes=?"
                        " WHERE id=?",
                        (
                            json.dumps(stages),
                            now,
                            "recovered after process restart",
                            row["id"],
                        ),
                    )
                    recovered_runs.append(row["id"])
            for row in self.conn.execute(
                "SELECT id FROM jobs WHERE status='running'"
            ).fetchall():
                self.conn.execute(
                    "UPDATE jobs SET status='interrupted', error=?, updated_at=?, finished_at=?"
                    " WHERE id=?",
                    ("interrupted (process restart)", now, now, row["id"]),
                )
                recovered_jobs.append(row["id"])
            self.conn.commit()
        if recovered_runs or recovered_jobs:
            try:
                self.append_event(
                    None,
                    "server.recovered",
                    {
                        "runs": recovered_runs,
                        "jobs": recovered_jobs,
                        "at": now,
                    },
                )
            except Exception:
                pass
        return {"runs": recovered_runs, "jobs": recovered_jobs}

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ------------------------------------------------------------------ runs
    def create_run(self, run_id: str, target: str, config: dict[str, Any], stages: list[dict[str, Any]]) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "INSERT INTO runs (id, target, config_json, status, current_stage, stages_json, notes, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    target,
                    json.dumps(config, default=str),
                    "running",
                    stages[0]["name"] if stages else None,
                    json.dumps(stages),
                    "",
                    now,
                    now,
                ),
            )
            self.conn.commit()
        return self.get_run(run_id)  # type: ignore[return-value]

    def save_run(self, run: dict[str, Any]) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "UPDATE runs SET target=?, config_json=?, status=?, current_stage=?, stages_json=?, notes=?, updated_at=? WHERE id=?",
                (
                    run["target"],
                    json.dumps(run.get("config", {}), default=str),
                    run["status"],
                    run.get("current_stage"),
                    json.dumps(run.get("stages", [])),
                    run.get("notes", ""),
                    now,
                    run["id"],
                ),
            )
            self.conn.commit()
        run["updated_at"] = now
        return run

    def _row_to_run(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "target": row["target"],
            "config": json.loads(row["config_json"]),
            "status": row["status"],
            "current_stage": row["current_stage"],
            "stages": json.loads(row["stages_json"]),
            "notes": row["notes"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        return self._row_to_run(row) if row else None

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM runs ORDER BY created_at DESC, id DESC").fetchall()
        return [self._row_to_run(r) for r in rows]

    def run_dir(self, run_id: str) -> Path:
        d = self.runs_dir / run_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ---------------------------------------------------------------- events
    def append_event(self, run_id: str | None, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        now = now_iso()
        with self._cond:
            cur = self.conn.execute(
                "INSERT INTO events (run_id, type, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (run_id, event_type, json.dumps(payload), now),
            )
            self.conn.commit()
            seq = cur.lastrowid
            self._cond.notify_all()
        return {
            "seq": seq,
            "run_id": run_id,
            "type": event_type,
            "payload": payload,
            "created_at": now,
        }

    def _event_rows(
        self,
        since: int,
        run_id: str | None = None,
        types: Iterable[str] | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses = ["seq > ?"]
        params: list[Any] = [since]
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        if types:
            type_list = list(types)
            clauses.append("type IN (" + ",".join("?" for _ in type_list) + ")")
            params.extend(type_list)
        sql = (
            "SELECT * FROM events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY seq ASC LIMIT ?"
        )
        params.append(limit)
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [
            {
                "seq": r["seq"],
                "run_id": r["run_id"],
                "type": r["type"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def list_events(
        self,
        since: int = 0,
        run_id: str | None = None,
        types: Iterable[str] | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        return self._event_rows(since, run_id, types, limit)

    def latest_seq(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM events").fetchone()
        return int(row["m"])

    def iter_events(
        self,
        since: int = 0,
        run_id: str | None = None,
        types: Iterable[str] | None = None,
        heartbeat: float = 15.0,
        poll_interval: float = 0.5,
    ) -> Iterator[dict[str, Any] | None]:
        """Yield events with seq > since; yields None on heartbeat timeout."""
        last = since
        type_list = list(types) if types else None
        while True:
            with self._cond:
                batch = self._event_rows(last, run_id, type_list)
                if not batch:
                    self._cond.wait(timeout=poll_interval)
                    batch = self._event_rows(last, run_id, type_list)
            if batch:
                for ev in batch:
                    last = max(last, ev["seq"])
                    yield ev
                continue
            yield None

    # ------------------------------------------------------------- artefacts
    def put_artefact(
        self,
        run_id: str,
        stage: str,
        kind: str,
        artefact_id: str,
        data: dict[str, Any],
        *,
        emit_event: bool = True,
    ) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "INSERT INTO artefacts (run_id, stage, kind, artefact_id, data_json, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(run_id, artefact_id) DO UPDATE SET"
                " stage=excluded.stage, kind=excluded.kind, data_json=excluded.data_json",
                (run_id, stage, kind, artefact_id, json.dumps(data), now),
            )
            self.conn.commit()
        if emit_event:
            event_map = {
                "finding": "finding.created",
                "cluster": "cluster.created",
                "poc": "poc.created",
                "chain": "chain.created",
                "exploit": "exploit.updated",
            }
            ev_type = event_map.get(kind)
            if ev_type:
                self.append_event(
                    run_id,
                    ev_type,
                    {"id": artefact_id, "stage": stage, "kind": kind},
                )
        return {
            "run_id": run_id,
            "stage": stage,
            "kind": kind,
            "id": artefact_id,
            "data": data,
            "created_at": now,
        }

    def get_artefact(self, run_id: str, artefact_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM artefacts WHERE run_id=? AND artefact_id=?",
                (run_id, artefact_id),
            ).fetchone()
        if not row:
            return None
        return {
            "run_id": row["run_id"],
            "stage": row["stage"],
            "kind": row["kind"],
            "id": row["artefact_id"],
            "data": json.loads(row["data_json"]),
            "created_at": row["created_at"],
        }

    def list_artefacts(
        self,
        run_id: str,
        kind: str | None = None,
        stage: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["run_id=?"]
        params: list[Any] = [run_id]
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if stage:
            clauses.append("stage=?")
            params.append(stage)
        sql = "SELECT * FROM artefacts WHERE " + " AND ".join(clauses) + " ORDER BY created_at ASC, artefact_id ASC"
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [
            {
                "run_id": r["run_id"],
                "stage": r["stage"],
                "kind": r["kind"],
                "id": r["artefact_id"],
                "data": json.loads(r["data_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def delete_artefact(self, run_id: str, artefact_id: str) -> dict[str, Any] | None:
        """Delete one artefact; returns the deleted record or None."""
        art = self.get_artefact(run_id, artefact_id)
        if not art:
            return None
        with self._lock:
            self.conn.execute(
                "DELETE FROM artefacts WHERE run_id=? AND artefact_id=?",
                (run_id, artefact_id),
            )
            self.conn.commit()
        self.append_event(
            run_id,
            "artefact.deleted",
            {"id": artefact_id, "kind": art.get("kind"), "stage": art.get("stage")},
        )
        return art

    def delete_run(self, run_id: str) -> bool:
        """Delete a run and all of its DB rows + run directory."""
        run = self.get_run(run_id)
        if not run:
            return False
        with self._lock:
            self.conn.execute("DELETE FROM artefacts WHERE run_id=?", (run_id,))
            self.conn.execute("DELETE FROM audits WHERE run_id=?", (run_id,))
            self.conn.execute("DELETE FROM events WHERE run_id=?", (run_id,))
            self.conn.execute("DELETE FROM runs WHERE id=?", (run_id,))
            self.conn.execute("DELETE FROM jobs WHERE run_id=?", (run_id,))
            self.conn.commit()
        run_dir = self.runs_dir / run_id
        if run_dir.exists():
            import shutil

            shutil.rmtree(run_dir, ignore_errors=True)
        self.append_event(None, "run.deleted", {"run_id": run_id, "target": run.get("target")})
        return True

    # ------------------------------------------------------------ chat history
    def create_chat_session(
        self,
        session_id: str,
        *,
        title: str = "",
        provider: str | None = None,
        model: str | None = None,
        cwd: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO chat_sessions"
                " (id, title, provider, model, cwd, metadata_json, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_id,
                    title or "",
                    provider,
                    model,
                    cwd,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            self.conn.commit()
        return self.get_chat_session(session_id) or {"id": session_id}

    def get_chat_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM chat_sessions WHERE id=?", (session_id,)
            ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "title": row["title"],
            "provider": row["provider"],
            "model": row["model"],
            "cwd": row["cwd"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def update_chat_session(self, session_id: str, **fields: Any) -> dict[str, Any] | None:
        cur = self.get_chat_session(session_id)
        if not cur:
            return None
        title = fields.get("title", cur.get("title"))
        provider = fields.get("provider", cur.get("provider"))
        model = fields.get("model", cur.get("model"))
        cwd = fields.get("cwd", cur.get("cwd"))
        metadata = fields.get("metadata", cur.get("metadata"))
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "UPDATE chat_sessions SET title=?, provider=?, model=?, cwd=?,"
                " metadata_json=?, updated_at=? WHERE id=?",
                (
                    title or "",
                    provider,
                    model,
                    cwd,
                    json.dumps(metadata or {}),
                    now,
                    session_id,
                ),
            )
            self.conn.commit()
        return self.get_chat_session(session_id)

    def list_chat_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM chat_sessions ORDER BY updated_at DESC, id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        out = []
        for row in rows:
            out.append(
                {
                    "id": row["id"],
                    "title": row["title"],
                    "provider": row["provider"],
                    "model": row["model"],
                    "cwd": row["cwd"],
                    "metadata": json.loads(row["metadata_json"] or "{}"),
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                }
            )
        return out

    def append_chat_message(
        self,
        session_id: str,
        role: str,
        content: Any,
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            row = self.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS m FROM chat_messages WHERE session_id=?",
                (session_id,),
            ).fetchone()
            seq = int(row["m"]) + 1
            payload: dict[str, Any] = {"content": content}
            if meta:
                payload["meta"] = meta
            self.conn.execute(
                "INSERT INTO chat_messages (session_id, seq, role, content_json, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (session_id, seq, role, json.dumps(payload, default=str), now),
            )
            self.conn.execute(
                "UPDATE chat_sessions SET updated_at=? WHERE id=?", (now, session_id)
            )
            self.conn.commit()
        return {
            "session_id": session_id,
            "seq": seq,
            "role": role,
            "content": content,
            "meta": meta or {},
            "created_at": now,
        }

    def list_chat_messages(self, session_id: str, since_seq: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM chat_messages WHERE session_id=? AND seq>? ORDER BY seq ASC",
                (session_id, int(since_seq)),
            ).fetchall()
        out = []
        for row in rows:
            payload = json.loads(row["content_json"] or "{}")
            out.append(
                {
                    "session_id": row["session_id"],
                    "seq": row["seq"],
                    "role": row["role"],
                    "content": payload.get("content"),
                    "meta": payload.get("meta") or {},
                    "created_at": row["created_at"],
                }
            )
        return out

    def delete_chat_session(self, session_id: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))
            self.conn.execute(
                "DELETE FROM chat_messages WHERE session_id=?", (session_id,)
            )
            self.conn.commit()
        return cur.rowcount > 0

    # ----------------------------------------------------------------- audit
    def append_audit(self, run_id: str | None, stage: str | None, kind: str, payload: dict[str, Any]) -> int:
        now = now_iso()
        payload_json = json.dumps(payload, default=str)
        with self._lock:
            row = self.conn.execute(
                "SELECT entry_hash FROM audits ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = (row["entry_hash"] if row and row["entry_hash"] else "genesis")
            entry_hash = _audit_hash(prev_hash, run_id, stage, kind, payload_json, now)
            cur = self.conn.execute(
                "INSERT INTO audits (run_id, stage, kind, payload_json, created_at, prev_hash, entry_hash)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, stage, kind, payload_json, now, prev_hash, entry_hash),
            )
            self.conn.commit()
            audit_id = int(cur.lastrowid)
        try:
            from .observability import structured_log

            structured_log(
                self.data_dir, "INFO", "audit", kind,
                audit_id=audit_id, run_id=run_id, stage=stage,
            )
        except Exception:
            pass
        self.append_event(
            run_id,
            "audit.recorded",
            {"audit_id": audit_id, "stage": stage, "kind": kind},
        )
        return audit_id

    def verify_audit_chain(self) -> dict[str, Any]:
        """Recompute the tamper-evident audit hash chain."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, run_id, stage, kind, payload_json, created_at, prev_hash, entry_hash"
                " FROM audits ORDER BY id ASC"
            ).fetchall()
        prev = "genesis"
        for row in rows:
            expected = _audit_hash(
                prev, row["run_id"], row["stage"], row["kind"],
                row["payload_json"], row["created_at"],
            )
            if row["prev_hash"] != prev or row["entry_hash"] != expected:
                return {
                    "valid": False,
                    "checked": len(rows),
                    "broken_at": row["id"],
                    "expected_hash": expected,
                    "stored_hash": row["entry_hash"],
                    "expected_prev": prev,
                    "stored_prev": row["prev_hash"],
                }
            prev = expected
        return {
            "valid": True,
            "checked": len(rows),
            "head": prev if rows else "genesis",
        }

    # ------------------------------------------------------------------ jobs
    def create_job(
        self,
        job_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            self.conn.execute(
                "INSERT INTO jobs (id, kind, status, payload_json, result_json, error, run_id,"
                " created_at, updated_at, started_at, finished_at)"
                " VALUES (?, ?, 'queued', ?, '{}', NULL, ?, ?, ?, NULL, NULL)",
                (job_id, kind, json.dumps(payload, default=str), run_id, now, now),
            )
            self.conn.commit()
        return self.get_job(job_id) or {"id": job_id}

    def _row_to_job(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "kind": row["kind"],
            "status": row["status"],
            "payload": json.loads(row["payload_json"] or "{}"),
            "result": json.loads(row["result_json"] or "{}") if row["result_json"] else {},
            "error": row["error"],
            "run_id": row["run_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
        }

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return self._row_to_job(row) if row else None

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC, id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [self._row_to_job(r) for r in rows]

    def update_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        cur = self.get_job(job_id)
        if not cur:
            return None
        now = now_iso()
        status = fields.get("status", cur.get("status"))
        payload = fields.get("payload", cur.get("payload"))
        result = fields.get("result", cur.get("result"))
        error = fields.get("error", cur.get("error"))
        run_id = fields.get("run_id", cur.get("run_id"))
        started_at = fields.get("started_at", cur.get("started_at"))
        finished_at = fields.get("finished_at", cur.get("finished_at"))
        with self._lock:
            self.conn.execute(
                "UPDATE jobs SET status=?, payload_json=?, result_json=?, error=?, run_id=?,"
                " started_at=?, finished_at=?, updated_at=? WHERE id=?",
                (
                    status,
                    json.dumps(payload or {}, default=str),
                    json.dumps(result or {}, default=str),
                    error,
                    run_id,
                    started_at,
                    finished_at,
                    now,
                    job_id,
                ),
            )
            self.conn.commit()
        return self.get_job(job_id)

    def list_audits(self, run_id: str | None = None, stage: str | None = None) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if run_id:
            clauses.append("run_id=?")
            params.append(run_id)
        if stage:
            clauses.append("stage=?")
            params.append(stage)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM audits" + where + " ORDER BY id ASC", params
            ).fetchall()
        return [
            {
                "id": r["id"],
                "run_id": r["run_id"],
                "stage": r["stage"],
                "kind": r["kind"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
                "prev_hash": r["prev_hash"] if "prev_hash" in r.keys() else None,
                "entry_hash": r["entry_hash"] if "entry_hash" in r.keys() else None,
            }
            for r in rows
        ]
