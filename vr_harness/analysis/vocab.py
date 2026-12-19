from __future__ import annotations

import copy
import re
from typing import Any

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
    ],
    "sinks": [
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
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
        patterns = [p for p in patterns if isinstance(p, str) and p]
        if not patterns:
            continue
        # Validate regex up front.
        for p in patterns:
            try:
                re.compile(p)
            except re.error:
                continue
        seen_rules.add(rule_id)
        out["rules"].append(
            {
                "id": rule_id,
                "title": str(rule.get("title") or rule_id),
                "cwe": str(rule.get("cwe") or ""),
                "patterns": patterns,
                "confidence": float(rule.get("confidence", 0.35)),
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


def build_vocab(config: dict[str, Any], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    analysis_cfg = config.get("analysis", {}) if isinstance(config, dict) else {}
    base = normalize_vocab(DEFAULT_VOCAB)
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
    return merge_vocab(base, additions)
