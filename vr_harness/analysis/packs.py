"""Built-in CWE/CVE pattern packs and offline knowledge-pack import."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _rule(
    rule_id: str,
    title: str,
    cwe: str,
    patterns: list[str],
    *,
    pack: str,
    confidence: float = 0.38,
    cve: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": rule_id,
        "title": title,
        "cwe": cwe,
        "patterns": patterns,
        "confidence": confidence,
        "pack": pack,
        "cve": cve,
        "tags": tags or [],
    }


BUILTIN_PACKS: dict[str, dict[str, Any]] = {
    "memory-safety": {
        "description": "C/C++ memory and string handling CWE patterns",
        "rules": [
            _rule(
                "cwe-120-gets",
                "unbounded gets()-style input",
                "CWE-120",
                [r"\bgets\s*\("],
                pack="memory-safety",
                confidence=0.55,
            ),
            _rule(
                "cwe-120-dynamic-strcpy",
                "strcpy/strcat with non-literal source",
                "CWE-120",
                [r"\b(?:strcpy|strcat)\s*\([^;\n]*,\s*[A-Za-z_]\w*\s*\)"],
                pack="memory-safety",
                confidence=0.42,
            ),
            _rule(
                "cwe-134-format-call",
                "sprintf/vsprintf with non-literal format",
                "CWE-134",
                [r"\b(?:sprintf|vsprintf)\s*\([^;\n]*,\s*[A-Za-z_]\w*\s*[,)]"],
                pack="memory-safety",
                confidence=0.45,
            ),
            _rule(
                "cwe-787-unbounded-copy",
                "memcpy/memmove with variable length",
                "CWE-787",
                [r"\bmem(?:cpy|move)\s*\([^;\n]*,\s*[^;\n]*,\s*(?!sizeof\b)[A-Za-z_]\w*\s*\)"],
                pack="memory-safety",
                confidence=0.34,
                tags=["recall"],
            ),
            _rule(
                "cwe-125-overread-strlen",
                "string length call on untrusted pointer expression",
                "CWE-125",
                [r"\bstrlen\s*\(\s*(?:argv\[|input|packet|buf\b)"],
                pack="memory-safety",
                confidence=0.3,
            ),
        ],
    },
    "injection": {
        "description": "Command/format/injection CWE patterns",
        "rules": [
            _rule(
                "cwe-78-system",
                "shell command execution via system/popen",
                "CWE-78",
                [r"\b(?:system|popen)\s*\("],
                pack="injection",
                confidence=0.45,
            ),
            _rule(
                "cwe-78-exec",
                "process execution via exec family",
                "CWE-78",
                [r"\bexec(?:l|le|lp|v|ve|vp|vpe)\s*\("],
                pack="injection",
                confidence=0.4,
            ),
            _rule(
                "cwe-134-printf-variable",
                "printf-family call with identifier format",
                "CWE-134",
                [r"\b(?:printf|fprintf|snprintf|syslog)\s*\([^;\n]*,\s*[A-Za-z_]\w*\s*\)"],
                pack="injection",
                confidence=0.4,
            ),
        ],
    },
    "crypto-secrets": {
        "description": "Weak cryptography and hardcoded secret CWE patterns",
        "rules": [
            _rule(
                "cwe-327-weak-hash",
                "MD5/SHA1/DES/RC4 usage",
                "CWE-327",
                [r"\b(?:MD5_Init|MD5_Update|SHA1_Init|SHA1_Update|EVP_md5|EVP_sha1|DES_|RC4_)\b"],
                pack="crypto-secrets",
                confidence=0.4,
            ),
            _rule(
                "cwe-330-weak-random",
                "non-cryptographic rand() usage",
                "CWE-330",
                [r"\b(?:s?rand)\s*\("],
                pack="crypto-secrets",
                confidence=0.3,
            ),
            _rule(
                "cwe-798-hardcoded-secret",
                "hardcoded credential-like literal",
                "CWE-798",
                [r"(?i)\b(?:password|passwd|secret|api_key|apikey|token)\w*\s*=\s*\"[^\"]{4,}\""],
                pack="crypto-secrets",
                confidence=0.45,
            ),
        ],
    },
    "path-traversal": {
        "description": "Filesystem path traversal / unsafe file open CWE patterns",
        "rules": [
            _rule(
                "cwe-22-untrusted-path",
                "file opened from identifier/argv path",
                "CWE-22",
                [r"\b(?:fopen|open|freopen|stat|access)\s*\(\s*(?:argv\[|input|path|filename|user)"],
                pack="path-traversal",
                confidence=0.35,
            ),
            _rule(
                "cwe-22-dotdot-concat",
                "path concatenation with user-controlled component",
                "CWE-22",
                [r"\b(?:strcat|sprintf|snprintf|system)\s*\([^;\n]*\.\.[^;\n]*\)"],
                pack="path-traversal",
                confidence=0.4,
            ),
        ],
    },
    "tls-network": {
        "description": "TLS/network misconfiguration CWE patterns",
        "rules": [
            _rule(
                "cwe-295-no-verify",
                "TLS certificate verification disabled",
                "CWE-295",
                [r"\bSSL_CTX_set_verify\s*\([^,]+,\s*SSL_VERIFY_NONE\b", r"\bverify\s*=\s*False\b"],
                pack="tls-network",
                confidence=0.55,
            ),
            _rule(
                "cwe-319-cleartext",
                "plaintext socket protocol usage hint",
                "CWE-319",
                [r"\b(?:socket|connect|sendto|recvfrom)\s*\("],
                pack="tls-network",
                confidence=0.25,
            ),
        ],
    },
    "cpp": {
        "description": "C++ specific memory/type-safety CWE patterns",
        "rules": [
            _rule(
                "cwe-120-std-copy",
                "std::copy/copy_n into raw pointer",
                "CWE-120",
                [r"\b(?:std::)?copy(?:_n)?\s*\([^;\n]*\*"],
                pack="cpp",
                confidence=0.35,
                tags=["cpp"],
            ),
            _rule(
                "cwe-704-reinterpret-cast",
                "reinterpret_cast usage",
                "CWE-704",
                [r"\breinterpret_cast\s*<"],
                pack="cpp",
                confidence=0.3,
                tags=["cpp"],
            ),
            _rule(
                "cwe-476-raw-new-check",
                "raw new[] without immediate null handling hint",
                "CWE-476",
                [r"\bnew\s+[A-Za-z_]\w*\s*\[[^\]]+\]"],
                pack="cpp",
                confidence=0.25,
                tags=["cpp"],
            ),
        ],
    },
    "cve-samples": {
        "description": "Illustrative CVE-style pattern rules (knowledge-pack example)",
        "rules": [
            _rule(
                "cve-2014-0160-heartbeat-style",
                "TLS heartbeat-style over-read pattern",
                "CWE-125",
                [r"\b(?:memcpy|SSL_write)\s*\([^;\n]*heartbeat[^;\n]*\)"],
                pack="cve-samples",
                confidence=0.4,
                cve="CVE-2014-0160",
                tags=["tls", "overread"],
            ),
            _rule(
                "cve-2021-44228-lookup-style",
                "JNDI-style lookup interpolation pattern",
                "CWE-917",
                [r"\$\{jndi:"],
                pack="cve-samples",
                confidence=0.5,
                cve="CVE-2021-44228",
                tags=["injection"],
            ),
        ],
    },
}

DEFAULT_PACK_NAMES = [
    "memory-safety",
    "injection",
    "crypto-secrets",
    "path-traversal",
    "tls-network",
    "cpp",
]


def list_packs() -> dict[str, Any]:
    return {
        name: {
            "description": pack.get("description", ""),
            "rule_count": len(pack.get("rules") or []),
            "rules": pack.get("rules") or [],
        }
        for name, pack in BUILTIN_PACKS.items()
    }


def resolve_pack_names(names: Any) -> list[str]:
    if names is None:
        return list(DEFAULT_PACK_NAMES)
    if isinstance(names, str):
        items = [n.strip() for n in names.split(",") if n.strip()]
    elif isinstance(names, (list, tuple)):
        items = [str(n).strip() for n in names if str(n).strip()]
    else:
        items = []
    if not items or any(n.lower() in ("none", "off", "disabled") for n in items):
        return []
    out: list[str] = []
    for item in items:
        if item.lower() in ("all", "*"):
            for name in BUILTIN_PACKS:
                if name not in out:
                    out.append(name)
            continue
        if item in BUILTIN_PACKS and item not in out:
            out.append(item)
    return out


def builtin_pack_vocab(names: Any = None) -> dict[str, Any]:
    selected = resolve_pack_names(names)
    rules: list[dict[str, Any]] = []
    sources: list[str] = []
    sinks: list[str] = []
    for name in selected:
        pack = BUILTIN_PACKS.get(name) or {}
        for rule in pack.get("rules") or []:
            rules.append(dict(rule))
        sources.extend(pack.get("sources") or [])
        sinks.extend(pack.get("sinks") or [])
    return {"sources": sources, "sinks": sinks, "rules": rules}


def _normalize_rule(rule: dict[str, Any], default_pack: str = "knowledge") -> dict[str, Any] | None:
    if not isinstance(rule, dict):
        return None
    patterns = rule.get("patterns") or ([rule["pattern"]] if rule.get("pattern") else [])
    if isinstance(patterns, str):
        patterns = [patterns]
    good: list[str] = []
    for pat in patterns or []:
        if not isinstance(pat, str) or not pat:
            continue
        try:
            re.compile(pat)
            good.append(pat)
        except re.error:
            continue
    if not good:
        return None
    rid = str(rule.get("id") or rule.get("ruleId") or rule.get("title") or "").strip()
    if not rid:
        rid = f"knowledge-rule-{abs(hash(str(good[0]))) % 100000}"
    return {
        "id": rid,
        "title": str(rule.get("title") or rule.get("name") or rule.get("shortDescription") or rid),
        "cwe": str(rule.get("cwe") or rule.get("CWE") or ""),
        "cve": str(rule.get("cve") or rule.get("CVE") or ""),
        "patterns": good,
        "confidence": float(rule.get("confidence", 0.4)),
        "pack": str(rule.get("pack") or default_pack),
        "tags": list(rule.get("tags") or []),
    }


def import_knowledge_pack(path: str | Path) -> dict[str, Any]:
    """Load an offline JSON or SARIF knowledge pack into vocab additions."""
    p = Path(path).expanduser()
    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    name = p.stem
    out: dict[str, Any] = {
        "name": name,
        "path": str(p.resolve()),
        "sources": [],
        "sinks": [],
        "rules": [],
        "cves": [],
        "skipped_rules": [],
    }

    def add_rule(rule: Any) -> None:
        norm = _normalize_rule(rule if isinstance(rule, dict) else {}, name)
        if norm:
            out["rules"].append(norm)
        else:
            out["skipped_rules"].append(
                rule.get("id") if isinstance(rule, dict) else str(rule)[:80]
            )

    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        # SARIF 2.1 log import.
        for run in data.get("runs") or []:
            if not isinstance(run, dict):
                continue
            tool = ((run.get("tool") or {}).get("driver") or {})
            for rule in tool.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                props = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
                tags = props.get("tags") or []
                cwe = ""
                for tag in tags if isinstance(tags, list) else []:
                    m = re.search(r"cwe[-/](\d+)", str(tag), re.IGNORECASE)
                    if m:
                        cwe = f"CWE-{m.group(1)}"
                        break
                cve = props.get("cve") or ""
                patterns = props.get("patterns") or props.get("patterns")
                if not patterns and props.get("pattern"):
                    patterns = [props["pattern"]]
                help_text = rule.get("help") or {}
                help_str = help_text.get("text") if isinstance(help_text, dict) else str(help_text or "")
                desc = rule.get("shortDescription") or {}
                title = desc.get("text") if isinstance(desc, dict) else str(desc or rule.get("name") or rule.get("id"))
                full = rule.get("fullDescription") or {}
                full_str = full.get("text") if isinstance(full, dict) else ""
                if not patterns:
                    # Extract explicit regex: entries from help text if present.
                    m = re.search(r"regex\s*[:=]\s*`([^`]+)`", help_str + "\n" + full_str)
                    if m:
                        patterns = [m.group(1)]
                add_rule(
                    {
                        "id": rule.get("id") or rule.get("ruleId") or rule.get("name"),
                        "title": title or rule.get("name"),
                        "cwe": cwe,
                        "cve": cve,
                        "patterns": patterns,
                        "confidence": props.get("confidence", 0.4),
                        "pack": name,
                        "tags": tags if isinstance(tags, list) else [],
                    }
                )
        out["format"] = "sarif"
        return out

    if isinstance(data, list):
        data = {"rules": data}
    if not isinstance(data, dict):
        out["error"] = "knowledge pack must be a JSON object, list, or SARIF log"
        return out
    out["format"] = str(data.get("format") or "json")
    out["name"] = str(data.get("id") or data.get("name") or name)
    for key in ("sources", "sinks"):
        for item in data.get(key) or []:
            if isinstance(item, str) and item not in out[key]:
                out[key].append(item)
    for rule in data.get("rules") or []:
        add_rule(rule)
    for cve in data.get("cves") or []:
        if isinstance(cve, str):
            out["cves"].append(cve)
            continue
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id") or cve.get("cve") or "")
        if cid:
            out["cves"].append(cid)
        rule_like = dict(cve)
        rule_like.setdefault("id", cid or f"cve-{len(out['rules'])}")
        rule_like.setdefault("title", cve.get("title") or cid or "CVE pattern")
        rule_like.setdefault("cve", cid)
        if cve.get("patterns") or cve.get("pattern"):
            add_rule(rule_like)
        for key in ("sources", "sinks"):
            for item in cve.get(key) or []:
                if isinstance(item, str) and item not in out[key]:
                    out[key].append(item)
    return out


def knowledge_pack_to_vocab(pack: dict[str, Any]) -> dict[str, Any]:
    rules = []
    for rule in pack.get("rules") or []:
        if isinstance(rule, dict) and rule.get("patterns"):
            rules.append(dict(rule))
    return {
        "sources": list(pack.get("sources") or []),
        "sinks": list(pack.get("sinks") or []),
        "rules": rules,
    }
