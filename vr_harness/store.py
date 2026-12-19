from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Iterator

from .util import now_iso


class Store:
    """SQLite persistence for runs, events, artefacts and agent audits."""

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
            self._create_schema()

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
                created_at TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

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
                    json.dumps(config),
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
                    json.dumps(run.get("config", {})),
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

    # ----------------------------------------------------------------- audit
    def append_audit(self, run_id: str | None, stage: str | None, kind: str, payload: dict[str, Any]) -> int:
        now = now_iso()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO audits (run_id, stage, kind, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (run_id, stage, kind, json.dumps(payload), now),
            )
            self.conn.commit()
            audit_id = int(cur.lastrowid)
        self.append_event(
            run_id,
            "audit.recorded",
            {"audit_id": audit_id, "stage": stage, "kind": kind},
        )
        return audit_id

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
            }
            for r in rows
        ]
