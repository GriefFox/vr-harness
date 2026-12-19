"""Operational maintenance: run retention and PoC binary cleanup."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .store import Store


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _run_dir_size(path: Path) -> int:
    total = 0
    if not path.is_dir():
        return 0
    for child in path.rglob("*"):
        try:
            if child.is_file():
                total += child.stat().st_size
        except OSError:
            continue
    return total


def _remove_poc_binaries(run_dir: Path, *, dry_run: bool) -> tuple[list[str], int]:
    removed: list[str] = []
    freed = 0
    pocs_dir = run_dir / "pocs"
    if not pocs_dir.is_dir():
        return removed, freed
    for child in sorted(pocs_dir.iterdir()):
        if not child.is_file():
            continue
        # Compiled harness binaries have no suffix (sources are poc-*.c).
        if child.suffix:
            continue
        try:
            size = child.stat().st_size
            if not dry_run:
                child.unlink()
            removed.append(str(child))
            freed += size
        except OSError:
            continue
    return removed, freed


def cleanup_runs(
    store: Store,
    config: dict[str, Any] | None = None,
    *,
    max_age_days: int | None = None,
    max_runs: int | None = None,
    binaries_only: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Apply retention policy and clean compiled PoC binaries from run dirs."""
    cfg = (config or {}).get("retention", {}) if isinstance(config, dict) else {}
    if max_age_days is None:
        max_age_days = int(cfg.get("max_age_days", 0) or 0)
    if max_runs is None:
        max_runs = int(cfg.get("max_runs", 0) or 0)
    keep_binaries = bool(cfg.get("keep_poc_binaries", False))
    runs = store.list_runs()
    now = datetime.now(timezone.utc)
    delete_ids: list[str] = []
    if not binaries_only:
        for run in runs:
            created = _parse_ts(run.get("created_at"))
            if max_age_days > 0 and created is not None:
                if (now - created).total_seconds() > max_age_days * 86400:
                    delete_ids.append(run["id"])
        if max_runs > 0:
            kept_after_age = [r for r in runs if r["id"] not in delete_ids]
            for run in kept_after_age[max_runs:]:
                if run["id"] not in delete_ids:
                    delete_ids.append(run["id"])
    deleted_runs: list[str] = []
    binaries: list[str] = []
    freed = 0
    for run in runs:
        run_id = run["id"]
        run_dir = store.runs_dir / run_id
        if run_id in delete_ids:
            freed += _run_dir_size(run_dir)
            if not dry_run:
                store.delete_run(run_id)
            deleted_runs.append(run_id)
            continue
        if not keep_binaries:
            removed, run_freed = _remove_poc_binaries(run_dir, dry_run=dry_run)
            binaries.extend(removed)
            freed += run_freed
    return {
        "runs_total": len(runs),
        "deleted_runs": deleted_runs,
        "deleted_count": len(deleted_runs),
        "removed_binaries": binaries,
        "removed_binaries_count": len(binaries),
        "freed_bytes": freed,
        "dry_run": bool(dry_run),
        "binaries_only": bool(binaries_only),
    }
