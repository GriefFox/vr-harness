from __future__ import annotations

import copy
import hashlib
import re
from pathlib import Path
from typing import Any

from .packs import (
    DEFAULT_PACK_NAMES,
    builtin_pack_vocab,
    import_knowledge_pack,
    knowledge_pack_to_vocab,
)

DEFAULT_VOCAB: dict[str, Any] = {
    "sources": [
        "recv",
        "recvfrom",
        "recvmsg",
        "read",
        "fread",
        "fgets",
        "gets",
        "scanf",
        "sscanf",
        "getenv",
        "getchar",
        "fgetc",
        "getc",
        # C++ input/stream sources
        "getline",
        "std::getline",
        "cin",
        "operator>>",
        "fread_s",
    ],
    "sinks": [
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "snprintf",
        "gets",
        "scanf",
        "sscanf",
        "memcpy",
        "memmove",
        "system",
        "popen",
        "execl",
        "execv",
        "execlp",
        "Stream_Write",
        # C++ copy/stream sinks
        "copy",
        "copy_n",
        "std::copy",
        "std::copy_n",
        "strncpy",
        "operator<<",
    ],
    "unsafe": {
        "strcpy": "CWE-120",
        "strcat": "CWE-120",
        "sprintf": "CWE-120",
        "vsprintf": "CWE-120",
        "gets": "CWE-120",
        "scanf": "CWE-120",
        "sscanf": "CWE-120",
    },
    "rules": [],
}

SOURCE_NAME_HINTS = (
    "recv",
    "read",
    "fread",
    "fgets",
    "gets",
    "scanf",
    "getenv",
    "getchar",
    "getc",
    "stream_read",
    "Stream_Read",
    "getline",
    "cin",
)


def normalize_vocab(vocab: dict[str, Any] | None) -> dict[str, Any]:
    v = vocab or {}
    out: dict[str, Any] = {
        "sources": [],
        "sinks": [],
        "unsafe": dict(DEFAULT_VOCAB["unsafe"]),
        "rules": [],
    }
    for key in ("sources", "sinks"):
        for item in v.get(key, []) or []:
            if isinstance(item, str) and item.strip():
                name = item.strip()
                if name not in out[key]:
                    out[key].append(name)
    if isinstance(v.get("unsafe"), dict):
        out["unsafe"].update(v["unsafe"])
    seen_rules: set[str] = set()
    for rule in v.get("rules", []) or []:
        if not isinstance(rule, dict):
            continue
        rule_id = str(rule.get("id") or rule.get("title") or "")
        if not rule_id or rule_id in seen_rules:
            continue
        patterns = rule.get("patterns") or ([rule["pattern"]] if rule.get("pattern") else [])
        if isinstance(patterns, str):
            patterns = [patterns]
        valid_patterns: list[str] = []
        for p in patterns:
            if not isinstance(p, str) or not p:
                continue
            try:
                re.compile(p)
            except re.error:
                continue
            if p not in valid_patterns:
                valid_patterns.append(p)
        if not valid_patterns:
            continue
        seen_rules.add(rule_id)
        out["rules"].append(
            {
                "id": rule_id,
                "title": str(rule.get("title") or rule_id),
                "cwe": str(rule.get("cwe") or ""),
                "cve": str(rule.get("cve") or ""),
                "patterns": valid_patterns,
                "confidence": float(rule.get("confidence", 0.35)),
                "pack": str(rule.get("pack") or ""),
                "tags": list(rule.get("tags") or []),
            }
        )
    return out


def merge_vocab(*vocabs: dict[str, Any] | None) -> dict[str, Any]:
    merged: dict[str, Any] = {
        "sources": [],
        "sinks": [],
        "unsafe": {},
        "rules": [],
    }
    rule_ids: set[str] = set()
    for vocab in vocabs:
        if not vocab:
            continue
        for key in ("sources", "sinks"):
            for item in vocab.get(key, []) or []:
                if isinstance(item, str) and item not in merged[key]:
                    merged[key].append(item)
        if isinstance(vocab.get("unsafe"), dict):
            merged["unsafe"].update(vocab["unsafe"])
        for rule in vocab.get("rules", []) or []:
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or rule.get("title") or "")
            if rid and rid not in rule_ids:
                rule_ids.add(rid)
                merged["rules"].append(copy.deepcopy(rule))
    return merged


def _target_vocab_paths(target_dir: str | Path, config: dict[str, Any] | None) -> list[Path]:
    tdir = Path(target_dir).expanduser().resolve()
    paths: list[Path] = []
    try:
        from ..config import resolve_data_dir

        data_dir = resolve_data_dir(config or {})
    except Exception:
        data_dir = None
    if data_dir is not None:
        digest = hashlib.sha1(str(tdir).encode("utf-8")).hexdigest()[:12]
        paths.append(Path(data_dir) / "vocabs" / f"{tdir.name}-{digest}.json")
    paths.append(tdir / ".vr-harness-vocab.json")
    return paths


def load_saved_target_vocab(
    target_dir: str | Path, config: dict[str, Any] | None = None
) -> dict[str, Any]:
    merged: dict[str, Any] = {"sources": [], "sinks": [], "rules": [], "packs": []}
    for path in _target_vocab_paths(target_dir, config):
        if not path.is_file():
            continue
        try:
            import json

            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for key in ("sources", "sinks"):
            for item in data.get(key) or []:
                if isinstance(item, str) and item not in merged[key]:
                    merged[key].append(item)
        for rule in data.get("rules") or []:
            if isinstance(rule, dict):
                merged["rules"].append(rule)
        for pack in data.get("packs") or []:
            if isinstance(pack, str) and pack not in merged["packs"]:
                merged["packs"].append(pack)
        if isinstance(data.get("knowledge_pack"), dict):
            kp = knowledge_pack_to_vocab(data["knowledge_pack"])
            merged["sources"].extend(kp["sources"])
            merged["sinks"].extend(kp["sinks"])
            merged["rules"].extend(kp["rules"])
    return merged


def save_target_vocab(
    target_dir: str | Path,
    vocab: dict[str, Any],
    config: dict[str, Any] | None = None,
    *,
    merge_existing: bool = True,
) -> dict[str, Any]:
    """Persist learned per-target sources/sinks/rules for reproducible runs."""
    import json

    tdir = Path(target_dir).expanduser().resolve()
    existing = (
        load_saved_target_vocab(tdir, config)
        if merge_existing
        else {"sources": [], "sinks": [], "rules": [], "packs": []}
    )
    norm = normalize_vocab({"sources": existing.get("sources"), "sinks": existing.get("sinks"), "rules": existing.get("rules")})
    add = normalize_vocab(vocab)
    merged = merge_vocab(norm, add)
    data = {
        "schema": "vr-harness-target-vocab/1",
        "target": str(tdir),
        "sources": merged.get("sources") or [],
        "sinks": merged.get("sinks") or [],
        "rules": merged.get("rules") or [],
        "packs": existing.get("packs") or list(vocab.get("packs") or []),
    }
    path = _target_vocab_paths(tdir, config)[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    written = [str(path)]
    analysis_cfg = (config or {}).get("analysis", {}) if isinstance(config, dict) else {}
    if analysis_cfg.get("save_vocab_in_target"):
        target_path = tdir / ".vr-harness-vocab.json"
        target_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        written.append(str(target_path))
    return {"path": str(path), "written": written, "vocab": data}


def build_vocab(
    config: dict[str, Any],
    extra: dict[str, Any] | None = None,
    target_dir: str | Path | None = None,
) -> dict[str, Any]:
    analysis_cfg = config.get("analysis", {}) if isinstance(config, dict) else {}
    base = normalize_vocab(DEFAULT_VOCAB)
    pack_names = analysis_cfg.get("packs")
    if pack_names is None:
        pack_names = list(DEFAULT_PACK_NAMES)
    pack_vocab = builtin_pack_vocab(pack_names)
    knowledge: dict[str, Any] = {"sources": [], "sinks": [], "rules": []}
    for item in analysis_cfg.get("knowledge_packs") or []:
        try:
            pack = import_knowledge_pack(item)
            kv = knowledge_pack_to_vocab(pack)
            knowledge["sources"].extend(kv["sources"])
            knowledge["sinks"].extend(kv["sinks"])
            knowledge["rules"].extend(kv["rules"])
        except Exception:
            continue
    additions = {
        "sources": list(analysis_cfg.get("sources") or []),
        "sinks": list(analysis_cfg.get("sinks") or []),
        "rules": list(analysis_cfg.get("rules") or []),
    }
    target = analysis_cfg.get("target_vocab") or {}
    additions["sources"].extend(target.get("sources") or [])
    additions["sinks"].extend(target.get("sinks") or [])
    additions["rules"].extend(target.get("rules") or [])
    if extra:
        additions["sources"].extend(extra.get("sources") or [])
        additions["sinks"].extend(extra.get("sinks") or [])
        additions["rules"].extend(extra.get("rules") or [])
    tdir = target_dir or (config.get("_target_dir") if isinstance(config, dict) else None)
    saved: dict[str, Any] = {}
    if tdir and analysis_cfg.get("load_saved_vocab", True) is not False:
        saved = load_saved_target_vocab(tdir, config)
    return merge_vocab(
        base,
        normalize_vocab(pack_vocab),
        normalize_vocab(knowledge),
        normalize_vocab(saved),
        additions,
    )
