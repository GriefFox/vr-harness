"""Git diff context for changed-only incremental analysis."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _git(root: Path, args: list[str], timeout: float = 20.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        return 1, "", str(exc)


def _parse_unified_diff(text: str) -> tuple[dict[str, dict[str, Any]], list[str]]:
    files: dict[str, dict[str, Any]] = {}
    deleted: list[str] = []
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            raw = line[4:].strip().split("\t")[0]
            if raw == "/dev/null":
                current = None
                continue
            if raw.startswith("b/"):
                raw = raw[2:]
            current = raw
            files.setdefault(current, {"status": "modified", "ranges": []})
        elif line.startswith("--- "):
            raw = line[4:].strip().split("\t")[0]
            if raw == "/dev/null":
                # New file; status updated when +++ is parsed below if needed.
                pass
        elif line.startswith("new file mode") and current is None:
            pass
        elif line.startswith("deleted file mode"):
            # Remember pending deletion via previous --- header if available.
            pass
        elif line.startswith("rename to "):
            new_name = line[len("rename to ") :].strip()
            files.setdefault(new_name, {"status": "renamed", "ranges": [], "all": True})
            current = new_name
        elif line.startswith("rename from "):
            pass
        elif line.startswith("@@") and current:
            m = HUNK_RE.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count <= 0:
                    files[current]["ranges"].append([start, start])
                else:
                    files[current]["ranges"].append([start, start + count - 1])
        elif line.startswith("Binary files ") and " differ" in line and current:
            files[current]["binary"] = True
            files[current]["all"] = True
    return files, deleted


def _diff_has_new_file_marker(diff_text: str, rel_path: str) -> bool:
    marker = f"+++ b/{rel_path}"
    if marker not in diff_text:
        marker = f"+++ {rel_path}"
    if marker not in diff_text:
        return False
    idx = diff_text.find(marker)
    before = diff_text[max(0, idx - 400) : idx]
    return "new file mode" in before or "--- /dev/null" in before


def git_changed_context(
    root: str | Path,
    *,
    base: str | None = None,
    include_working: bool = True,
) -> dict[str, Any]:
    """Collect changed file paths and new-file line ranges from git.

    When `base` is given, commits in `base..HEAD` are included; with
    `include_working` the current working-tree diff and untracked files are
    included as well. Missing git/tooling returns a structured error.
    """
    root_path = Path(root).expanduser().resolve()
    code, out, err = _git(root_path, ["rev-parse", "--is-inside-work-tree"])
    if code != 0 or out.strip() != "true":
        return {
            "git": True,
            "error": f"not a git work tree: {err.strip() or out.strip() or root_path}",
            "root": str(root_path),
            "base": base,
            "files": {},
            "changed_files": [],
            "deleted_files": [],
            "changed_function_ids": [],
        }
    code, commit_out, _ = _git(root_path, ["rev-parse", "HEAD"])
    commit = commit_out.strip() if code == 0 else None
    files: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    diff_texts: list[str] = []

    def run_diff(args: list[str], status: str = "modified") -> None:
        c, o, e = _git(root_path, args)
        if c != 0:
            if e.strip():
                errors.append(e.strip()[:300])
            return
        diff_texts.append(o)
        parsed, deleted = _parse_unified_diff(o)
        for path, info in parsed.items():
            info["status"] = status
            entry = files.setdefault(path, {"status": status, "ranges": []})
            entry["status"] = status
            entry["ranges"].extend(info.get("ranges") or [])
            if info.get("all"):
                entry["all"] = True
            if info.get("binary"):
                entry["binary"] = True

    if base:
        run_diff(["diff", "--unified=0", "--no-color", f"{base}..HEAD"], "committed")
    if include_working:
        if commit:
            run_diff(["diff", "--unified=0", "--no-color", "HEAD"], "working")
            run_diff(["diff", "--unified=0", "--no-color", "--cached"], "staged")
        else:
            run_diff(["diff", "--unified=0", "--no-color", "--cached"], "staged")
        # Untracked files count as entirely changed.
        c, o, _ = _git(root_path, ["ls-files", "--others", "--exclude-standard"])
        if c == 0:
            for line in o.splitlines():
                rel = line.strip()
                if rel:
                    files.setdefault(rel, {"status": "untracked", "ranges": [], "all": True})
    # Deleted files from numstat/status (diff headers may omit deletions).
    c, o, _ = _git(root_path, ["diff", "--name-status", "--no-color", *( [f"{base}..HEAD"] if base else ["HEAD"] )])
    deleted: list[str] = []
    if c == 0:
        for line in o.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0].startswith("D"):
                deleted.append(parts[-1])
                files.pop(parts[-1], None)
    # New files detected from diff markers -> whole file changed.
    full_diff = "\n".join(diff_texts)
    for path, info in list(files.items()):
        if info.get("status") == "untracked":
            info["all"] = True
        if not info.get("ranges") and info.get("status") in ("modified", "staged", "working"):
            # Diff may list only mode/binary changes -> treat whole file.
            info["all"] = True
        if _diff_has_new_file_marker(full_diff, path):
            info["status"] = "added"
            info["all"] = True
    files = {k: v for k, v in files.items() if k not in deleted}
    return {
        "git": True,
        "root": str(root_path),
        "base": base,
        "commit": commit,
        "include_working": include_working,
        "files": files,
        "changed_files": sorted(files),
        "deleted_files": sorted(deleted),
        "errors": errors,
        "summary": (
            f"git {base + '..' if base else ''}{commit[:10] if commit else 'no-commit'}: "
            f"{len(files)} changed file(s), {len(deleted)} deleted"
        ),
    }


def changed_functions_from_graph(graph: Any, context: dict[str, Any]) -> list[dict[str, Any]]:
    """Return graph function dicts intersecting git changed files/line ranges."""
    if not context or context.get("error"):
        return []
    files = context.get("files") or {}
    out: list[dict[str, Any]] = []
    seen: set[int] = set()
    for fn in graph.all_functions():
        rel = str(fn.get("file") or "")
        info = files.get(rel)
        if not info:
            continue
        ranges = info.get("ranges") or []
        hit = bool(info.get("all"))
        if not hit and not ranges:
            hit = True
        if not hit:
            fs = int(fn.get("start_line") or 0)
            fe = int(fn.get("end_line") or fs)
            for start, end in ranges:
                if not (fe < start or fs > end):
                    hit = True
                    break
        if hit and fn["id"] not in seen:
            seen.add(fn["id"])
            out.append(
                {
                    "id": fn["id"],
                    "name": fn["name"],
                    "qualname": fn.get("qualname") or fn["name"],
                    "file": fn["file"],
                    "start_line": fn.get("start_line"),
                    "end_line": fn.get("end_line"),
                    "change_status": info.get("status"),
                }
            )
    return out
