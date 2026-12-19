"""Sanitizer / debugger trace parsing and exploit-payload measurement helpers.

Everything here is deterministic and conservative: traces are parsed into
structured evidence, addresses are optional-symbolised with local tools when
available, and ASLR/heap-layout checks are bounded experiments whose raw
samples are returned to the caller. No architecture-specific shellcode or ROP
is generated.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .util import now_iso

HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
ASAN_HEADER_RE = re.compile(r"ERROR:\s*AddressSanitizer:\s*([A-Za-z0-9_-]+)\s+on address\s+(0x[0-9a-fA-F]+)")
ASAN_ACCESS_RE = re.compile(r"\b(READ|WRITE) of size (\d+) at (0x[0-9a-fA-F]+)")
ASAN_SHADOW_RE = re.compile(r"Shadow bytes around the buggy address:")
FRAME_RE = re.compile(
    r"^\s*#(?P<idx>\d+)\s+(?P<addr>0x[0-9a-fA-F]+)?\s*(?:in\s+)?(?P<func>[^\s(]+)?\s*(?:\((?P<args>[^)]*)\))?\s*(?P<loc>\S+:\d+)?"
)
GDB_REG_RE = re.compile(r"\b(r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|10|11|12|13|14|15)|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|rax|rbx|rcx|rdx)\s*(?:=|:)\s*(0x[0-9a-fA-F]+|[0-9]+)")
GDB_FRAME_RE = re.compile(
    r"^\s*#(?P<idx>\d+)\s+(?P<addr>0x[0-9a-fA-F]+)?\s*(?:in\s+)?(?P<func>[^\s(]+)?\s*\((?P<args>[^)]*)\)\s*(?:at\s+|from\s+)?(?P<loc>\S+)?"
)
BYTE_PAIR_RE = re.compile(r"(?:\b[0-9a-fA-F]{2}\b[\s,:-]*){4,}")


def _as_int(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


def _parse_frames(text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = GDB_FRAME_RE.match(line) or FRAME_RE.match(line)
        if not m:
            continue
        loc = m.groupdict().get("loc")
        file_part = None
        line_no = None
        if loc and ":" in loc:
            file_part, _, line_part = loc.rpartition(":")
            if line_part.isdigit():
                line_no = int(line_part)
            else:
                file_part = loc
        elif loc:
            file_part = loc
        addr = _as_int(m.groupdict().get("addr"))
        frames.append(
            {
                "index": int(m.group("idx")),
                "address": m.group("addr"),
                "address_int": addr,
                "function": m.groupdict().get("func"),
                "file": file_part,
                "line": line_no,
                "raw": line.strip()[:400],
            }
        )
    return frames


def parse_asan_trace(text: str) -> dict[str, Any] | None:
    """Parse AddressSanitizer/LeakSanitizer/MSan/TSan/UBSan reports."""
    if not isinstance(text, str) or not text:
        return None
    low = text.lower()
    # UndefinedBehaviorSanitizer reports have no stack header by default.
    if "runtime error:" in text and "sanitizer" not in low:
        m = re.search(
            r"(?P<file>[^\s:]+):(?P<line>\d+)(?::(?P<col>\d+))?:\s*runtime error:\s*(?P<msg>[^\n]+)",
            text,
        )
        if m:
            msg = m.group("msg").strip()
            kind = re.sub(r"[^a-z0-9]+", "-", msg.split(":")[0].lower()).strip("-") or "undefined-behavior"
            frames = _parse_frames(text)
            if not frames:
                frames = [
                    {
                        "index": 0,
                        "address": None,
                        "address_int": None,
                        "function": None,
                        "file": m.group("file"),
                        "line": int(m.group("line")),
                        "raw": m.group(0)[:400],
                    }
                ]
            summary = next(
                (ln.strip() for ln in text.splitlines() if "runtime error:" in ln),
                msg,
            )
            return {
                "sanitizer": "undefined",
                "kind": kind,
                "message": msg,
                "access": None,
                "access_size": None,
                "address": None,
                "address_int": None,
                "summary": summary[:500],
                "frames": frames[:64],
                "allocation_frames": [],
                "registers": {},
                "has_shadow": False,
                "file": m.group("file"),
                "line": int(m.group("line")),
            }
    if "MemorySanitizer" in text:
        m = re.search(r"WARNING:\s*MemorySanitizer:\s*([^\n]+)", text)
        msg = m.group(1).strip() if m else "memory sanitizer report"
        frames = _parse_frames(text)
        summary = next(
            (ln.strip() for ln in text.splitlines() if ln.strip().startswith("SUMMARY:")),
            f"MemorySanitizer: {msg}",
        )
        return {
            "sanitizer": "memory",
            "kind": msg,
            "message": msg,
            "access": None,
            "access_size": None,
            "address": None,
            "address_int": None,
            "summary": summary[:500],
            "frames": frames[:64],
            "allocation_frames": [],
            "registers": {},
            "has_shadow": False,
        }
    if "ThreadSanitizer" in text:
        m = re.search(r"WARNING:\s*ThreadSanitizer:\s*([^\n]+)", text)
        msg = m.group(1).strip() if m else "thread sanitizer report"
        frames = _parse_frames(text)
        summary = next(
            (ln.strip() for ln in text.splitlines() if ln.strip().startswith("SUMMARY:")),
            f"ThreadSanitizer: {msg}",
        )
        return {
            "sanitizer": "thread",
            "kind": msg,
            "message": msg,
            "access": None,
            "access_size": None,
            "address": None,
            "address_int": None,
            "summary": summary[:500],
            "frames": frames[:64],
            "allocation_frames": [],
            "registers": {},
            "has_shadow": False,
        }
    if "AddressSanitizer" not in text and "Sanitizer" not in text:
        return None
    header = ASAN_HEADER_RE.search(text)
    access = ASAN_ACCESS_RE.search(text)
    kind = header.group(1) if header else None
    if not kind:
        for candidate in (
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "heap-use-after-free",
            "stack-use-after-return",
            "double-free",
            "stack-buffer-underflow",
            "SEGV",
            "negative-size-param",
            "use-after-poison",
        ):
            if candidate.lower() in low:
                kind = candidate
                break
    sanitizer = "address"
    if "LeakSanitizer" in text and not header:
        sanitizer = "leak"
        kind = "memory-leak"
    address = header.group(2) if header else (access.group(3) if access else None)
    access_type = access.group(1) if access else None
    access_size = int(access.group(2)) if access else None
    # Split out allocation/free stack sections.
    alloc_marker = text.find("freed by thread")
    if alloc_marker < 0:
        alloc_marker = text.find("previously allocated by thread")
    fault_area = text[:alloc_marker] if alloc_marker > 0 else text
    frames = _parse_frames(fault_area)
    alloc_frames: list[dict[str, Any]] = []
    if alloc_marker > 0:
        alloc_frames = _parse_frames(text[alloc_marker:])
    summary_line = next(
        (line.strip() for line in text.splitlines() if line.strip().startswith("SUMMARY:")),
        None,
    )
    registers = {}
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{1,7})\s*=\s*(0x[0-9a-fA-F]+|\d+)", fault_area):
        if m.group(1).lower() in (
            "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rdi", "rsi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        ):
            registers[m.group(1).lower()] = m.group(2)
    return {
        "sanitizer": sanitizer,
        "kind": kind,
        "access": access_type,
        "access_size": access_size,
        "address": address,
        "address_int": _as_int(address),
        "summary": summary_line,
        "frames": frames[:64],
        "allocation_frames": alloc_frames[:32],
        "registers": registers,
        "has_shadow": bool(ASAN_SHADOW_RE.search(text)),
    }


SANITIZER_CWE = {
    "heap-buffer-overflow": "CWE-787",
    "stack-buffer-overflow": "CWE-121",
    "global-buffer-overflow": "CWE-120",
    "stack-buffer-underflow": "CWE-124",
    "heap-use-after-free": "CWE-416",
    "stack-use-after-return": "CWE-416",
    "double-free": "CWE-415",
    "memory-leak": "CWE-401",
    "SEGV": "CWE-476",
    "use-after-poison": "CWE-416",
    "signed-integer-overflow": "CWE-190",
    "unsigned-integer-overflow": "CWE-190",
    "shift": "CWE-125",
    "null-pointer": "CWE-476",
    "data race": "CWE-362",
    "data-race": "CWE-362",
}


def sanitizer_findings(parsed: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Convert a parsed sanitizer trace into structured finding-like evidence."""
    if not isinstance(parsed, dict) or not parsed:
        return []
    kind = str(parsed.get("kind") or "sanitizer-error")
    sanitizer = str(parsed.get("sanitizer") or "address")
    cwe = SANITIZER_CWE.get(kind)
    if not cwe:
        low = kind.lower()
        if "use-after-free" in low:
            cwe = "CWE-416"
        elif "overflow" in low and "underflow" not in low:
            cwe = "CWE-787" if "buffer" in low else "CWE-190"
        elif "double-free" in low:
            cwe = "CWE-415"
        elif "null" in low or "segv" in low:
            cwe = "CWE-476"
        elif "race" in low:
            cwe = "CWE-362"
        elif "uninitialized" in low:
            cwe = "CWE-457"
        else:
            cwe = "CWE-20"
    frame = next(
        (f for f in (parsed.get("frames") or []) if f.get("file") or f.get("function")),
        (parsed.get("frames") or [{}])[0] if parsed.get("frames") else {},
    )
    file_val = frame.get("file") or parsed.get("file") or ""
    line_val = frame.get("line") or parsed.get("line")
    function_val = frame.get("function")
    title = (
        f"{sanitizer} sanitizer: {kind}"
        + (f" in {function_val}" if function_val else "")
        + (f" at {file_val}:{line_val}" if file_val else "")
    )
    evidence = str(parsed.get("summary") or kind)[:500]
    return [
        {
            "kind": "sanitizer_report",
            "lens": "dynamic_sanitizer",
            "sanitizer": sanitizer,
            "sanitizer_kind": kind,
            "title": title,
            "cwe": cwe,
            "file": file_val,
            "line": line_val,
            "function": function_val,
            "address": parsed.get("address"),
            "access": parsed.get("access"),
            "access_size": parsed.get("access_size"),
            "evidence": evidence,
            "reachable": True,
            "confidence": 0.9,
            "details": {
                "frames": (parsed.get("frames") or [])[:12],
                "allocation_frames": (parsed.get("allocation_frames") or [])[:8],
                "registers": parsed.get("registers") or {},
                "sanitizer": sanitizer,
            },
        }
    ]


def parse_gdb_trace(text: str) -> dict[str, Any] | None:
    """Parse a GDB batch/backtrace excerpt (registers, rip, frames)."""
    if not isinstance(text, str) or not text:
        return None
    has_gdb = bool(
        re.search(r"\bProgram received signal\b|\bSIGSEGV\b|\bGNU gdb\b|^#0\s+", text, re.MULTILINE)
    ) or ("$rip" in text or "rip" in text and "0x" in text and "#0" in text)
    if not has_gdb:
        return None
    registers: dict[str, str] = {}
    for line in text.splitlines():
        for m in GDB_REG_RE.finditer(line):
            registers[m.group(1).lower()] = m.group(2)
        stripped = line.strip()
        if stripped.startswith("$") and "=" in stripped:
            name, _, val = stripped[1:].partition("=")
            name = name.strip().lower()
            val = val.split()[0] if val.strip() else ""
            if name and val:
                registers[name] = val
    frames = _parse_frames(text)
    signal_match = re.search(
        r"Program received signal\s+(\w+),\s*(.*)", text
    )
    leaked = extract_leaks(text)
    return {
        "debugger": "gdb",
        "signal": signal_match.group(1) if signal_match else None,
        "signal_detail": signal_match.group(2).strip() if signal_match else None,
        "registers": registers,
        "rip": registers.get("rip") or registers.get("eip") or registers.get("pc"),
        "frames": frames[:64],
        "leaks": leaked,
    }


def extract_leaks(text: str, *, limit: int = 200) -> list[dict[str, Any]]:
    """Extract hex addresses/pointers and printable byte blobs from output."""
    if not isinstance(text, str) or not text:
        return []
    leaks: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(item: dict[str, Any]) -> None:
        marker = item.get("hex") or item.get("bytes_hex") or item.get("text")
        if not marker or marker in seen:
            return
        seen.add(marker)
        leaks.append(item)

    for m in HEX_RE.finditer(text):
        raw = m.group(0)
        if len(raw) < 5:
            continue
        val = _as_int(raw)
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start : line_end if line_end >= 0 else len(text)].strip()
        add(
            {
                "kind": "hex",
                "hex": raw,
                "value": val,
                "width_bits": 64 if len(raw) > 10 else (32 if len(raw) > 6 else 16),
                "context": line[:300],
            }
        )
        if len(leaks) >= limit:
            return leaks
    # Hex byte dumps such as: 41 41 41 41 42 42 42 42 or 4141414142424242
    for m in BYTE_PAIR_RE.finditer(text):
        pairs = re.findall(r"[0-9a-fA-F]{2}", m.group(0))
        if len(pairs) < 4:
            continue
        raw = "".join(p.lower() for p in pairs[:128])
        try:
            decoded = bytes.fromhex(raw).decode("utf-8", errors="replace")
        except ValueError:
            decoded = ""
        add(
            {
                "kind": "bytes",
                "bytes_hex": raw,
                "text": decoded[:200],
                "length": len(raw) // 2,
            }
        )
        if len(leaks) >= limit:
            return leaks
    # Long repeated printable fills (e.g. AAAA... leak markers)
    for m in re.finditer(r"([A-Za-z0-9])\1{7,}", text):
        chunk = m.group(0)[:64]
        add(
            {
                "kind": "pattern",
                "hex": chunk[:32],
                "text": chunk[:64],
                "char": m.group(1),
                "length": len(m.group(0)),
            }
        )
        if len(leaks) >= limit:
            return leaks
    return leaks


def _nearest_symbol_nm(binary: Path, address: int) -> dict[str, Any] | None:
    nm = shutil.which("nm")
    if not nm:
        return None
    try:
        proc = subprocess.run(
            [nm, "-n", str(binary)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return None
    best: tuple[int, str, str] | None = None
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        if addr <= address and (best is None or addr > best[0]):
            best = (addr, parts[1], parts[2])
    if best is None:
        return None
    return {
        "symbol": best[2],
        "symbol_type": best[1],
        "offset": address - best[0],
        "offset_hex": hex(address - best[0]),
    }


def load_symbol_file(path: str | Path) -> list[dict[str, Any]]:
    """Load a symbol table from JSON (`{addr: name}`/list) or nm-style text."""
    symbols: list[dict[str, Any]] = []
    p = Path(path).expanduser()
    if not p.is_file():
        return symbols
    text = p.read_text(encoding="utf-8", errors="replace")
    try:
        import json as _json

        data = _json.loads(text)
        if isinstance(data, dict):
            data = data.get("symbols") if isinstance(data.get("symbols"), (dict, list)) else data
            if isinstance(data, dict):
                items = list(data.items())
            elif isinstance(data, list):
                items = [
                    (str(item.get("address") or item.get("addr") or ""), item)
                    for item in data if isinstance(item, dict)
                ]
            else:
                items = []
            for key, val in items:
                addr = _as_int(str(key))
                if addr is None:
                    continue
                if isinstance(val, dict):
                    symbols.append({
                        "address_int": addr,
                        "symbol": val.get("name") or val.get("symbol") or "?",
                        "file": val.get("file"),
                        "line": val.get("line"),
                        "symbol_type": val.get("type") or "json",
                    })
                else:
                    symbols.append({
                        "address_int": addr,
                        "symbol": str(val),
                        "file": None,
                        "line": None,
                        "symbol_type": "json",
                    })
            return sorted(symbols, key=lambda s: s["address_int"])
    except Exception:
        pass
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        # nm output: "0000000000401136 T main"; map-style: "0x401136 main"
        if len(parts) >= 3 and len(parts[1]) == 1 and parts[1].isalpha():
            sym_type, name = parts[1], " ".join(parts[2:])
        else:
            sym_type, name = "map", " ".join(parts[1:])
        symbols.append({
            "address_int": addr,
            "symbol": name,
            "file": None,
            "line": None,
            "symbol_type": sym_type,
        })
    return sorted(symbols, key=lambda s: s["address_int"])


def lookup_symbol_file(
    symbols: list[dict[str, Any]], address: int, base: int | None = None
) -> dict[str, Any] | None:
    if not symbols:
        return None
    lookup = address - base if base is not None else address
    best = None
    for sym in symbols:
        if sym["address_int"] <= lookup and (best is None or sym["address_int"] > best["address_int"]):
            best = sym
    if best is None:
        # Absolute JSON entries may be exact addresses unrelated to base.
        for sym in symbols:
            if sym["address_int"] == address:
                best = sym
                break
    if best is None:
        return None
    offset = lookup - best["address_int"]
    return {
        "symbol": best.get("symbol"),
        "symbol_type": best.get("symbol_type"),
        "offset": offset,
        "offset_hex": hex(offset),
        "file": best.get("file"),
        "line": best.get("line"),
    }


def symbolize_address(
    address: str | int,
    *,
    binary: str | Path | None = None,
    base: int | None = None,
    symbol_file: str | Path | None = None,
    symbols: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolve an address with symbol file, addr2line/nm when available."""
    addr_int = address if isinstance(address, int) else _as_int(str(address))
    out: dict[str, Any] = {
        "address": hex(addr_int) if addr_int is not None else str(address),
        "address_int": addr_int,
        "symbol": None,
        "file": None,
        "line": None,
        "function": None,
        "tool": None,
    }
    if addr_int is None:
        return out
    lookup = addr_int - base if base is not None else addr_int
    syms = symbols
    if syms is None and symbol_file:
        syms = load_symbol_file(symbol_file)
    if syms:
        hit = lookup_symbol_file(syms, addr_int, base)
        if hit:
            out.update(hit)
            out["symbol"] = hit.get("symbol")
            out["function"] = hit.get("symbol")
            out["tool"] = "symbol_file"
            return out
    if not binary:
        return out
    binary_path = Path(binary).expanduser()
    if not binary_path.is_file():
        out["error"] = f"binary not found: {binary_path}"
        return out
    addr2line = shutil.which("addr2line")
    if addr2line:
        try:
            proc = subprocess.run(
                [addr2line, "-e", str(binary_path), "-f", "-C", hex(lookup)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
            if len(lines) >= 2 and not lines[0].startswith("??"):
                out["function"] = lines[0]
                out["symbol"] = lines[0]
                loc = lines[1]
                if ":" in loc:
                    file_part, _, line_part = loc.rpartition(":")
                    out["file"] = file_part
                    out["line"] = int(line_part) if line_part.isdigit() else None
                else:
                    out["file"] = loc
                out["tool"] = "addr2line"
                return out
        except Exception:
            pass
    nearest = _nearest_symbol_nm(binary_path, lookup)
    if nearest:
        out.update(nearest)
        out["tool"] = "nm"
    return out


def symbolise_addresses(
    addresses: list[str | int],
    *,
    binary: str | Path | None = None,
    base: int | None = None,
    symbol_file: str | Path | None = None,
    symbols: list[dict[str, Any]] | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    out = []
    seen: set[str] = set()
    syms = symbols
    if syms is None and symbol_file:
        syms = load_symbol_file(symbol_file)
    for addr in addresses:
        key = str(addr)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            symbolize_address(
                addr, binary=binary, base=base, symbol_file=symbol_file, symbols=syms
            )
        )
        if len(out) >= limit:
            break
    return out


def probe_aslr(
    command: str | list[str],
    *,
    samples: int = 3,
    timeout: float = 15.0,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    binary: str | Path | None = None,
) -> dict[str, Any]:
    """Run a command a few times and compare leaked/printed addresses.

    This is a bounded experiment used to test an ASLR/heap-layout hypothesis.
    The measured samples and interpretation are returned as evidence; callers
    decide whether to record them on a gate.
    """
    count = max(1, min(int(samples or 1), 10))
    runs: list[dict[str, Any]] = []
    address_sets: list[set[str]] = []
    for idx in range(count):
        try:
            proc = subprocess.run(
                command,
                shell=isinstance(command, str),
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                timeout=float(timeout),
                env={**os.environ, **(env or {})},
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            rc: int | None = proc.returncode
        except subprocess.TimeoutExpired as exc:
            combined = f"timeout after {timeout}s: {exc}"
            rc = None
        except Exception as exc:
            combined = str(exc)
            rc = None
        leaks = extract_leaks(combined)
        addrs = [str(item["hex"]) for item in leaks if item.get("kind") == "hex"]
        address_sets.append(set(addrs))
        runs.append(
            {
                "run": idx + 1,
                "returncode": rc,
                "addresses": addrs[:64],
                "output_excerpt": combined[-1200:],
            }
        )
    common = set.intersection(*address_sets) if address_sets else set()
    union = set.union(*address_sets) if address_sets else set()
    varies = bool(union - common)
    symbolized = []
    if binary:
        for addr in sorted(common | (union - common))[:20]:
            symbolized.append(symbolize_address(addr, binary=binary))
    return {
        "command": command if isinstance(command, str) else " ".join(str(c) for c in command),
        "samples": count,
        "runs": runs,
        "addresses_common": sorted(common)[:50],
        "addresses_varying_count": len(union - common),
        "aslr_or_layout_varies": varies,
        "hypothesis": (
            "addresses vary across runs (ASLR/heap layout not stable)"
            if varies
            else "addresses are stable across samples"
        ),
        "symbolized": symbolized,
    }


def classify_address(address: str | int) -> str:
    """Best-effort address region classification for leak triage."""
    val = address if isinstance(address, int) else _as_int(str(address))
    if val is None:
        return "unknown"
    if val == 0:
        return "null"
    if 0x400000 <= val < 0x800000:
        return "code_low"
    if 0x550000000000 <= val < 0x570000000000:
        return "pie"
    if 0x600000000000 <= val < 0x640000000000:
        return "heap"
    if 0x7F0000000000 <= val < 0x800000000000:
        if val >= 0x7FF000000000:
            return "stack"
        return "libc_or_shared"
    if 0xFFFF800000000000 <= val <= 0xFFFFFFFFFFFFFFFF:
        return "kernel"
    if val < 0x1000000:
        return "small_or_offset"
    return "unknown"


def parse_heap_layout(text: str) -> dict[str, Any]:
    """Parse pointer tables, ASan heap regions and allocation addresses."""
    if not isinstance(text, str) or not text:
        return {"events": [], "pointers": [], "regions": {}, "heaps": [], "summary": {}}
    events: list[dict[str, Any]] = []
    pointers: list[dict[str, Any]] = []
    seen_events: set[tuple[str, str]] = set()

    def add_event(kind: str, addr: str | None, context: str, **extra: Any) -> None:
        key = (kind, addr or context[:80])
        if key in seen_events:
            return
        seen_events.add(key)
        item = {
            "kind": kind,
            "address": addr,
            "address_int": _as_int(addr),
            "region": classify_address(addr) if addr else None,
            "context": context.strip()[:300],
            **extra,
        }
        events.append(item)

    for line in text.splitlines():
        # ASan heap/stack/global region descriptions.
        for m in re.finditer(
            r"(0x[0-9a-fA-F]+)\s+is located\s+\d+\s+bytes?\s+(?:to the right of|to the left of|inside of|after|before)\s+(\d+)-byte region\s+\[?(0x[0-9a-fA-F]+)?",
            line,
        ):
            addr = m.group(1)
            add_event(
                "region", addr, line, size=int(m.group(2)),
                region_start=m.group(3), region=classify_address(addr),
            )
        for m in re.finditer(r"\[(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\)", line):
            add_event("region_range", m.group(1), line, end=m.group(2))
        for m in re.finditer(
            r"(?:allocated|freed|malloc\([^)]*\)|calloc\([^)]*\)|realloc\([^)]*\))\s*(?:by thread \S+)?[^\n]*?(0x[0-9a-fA-F]+)",
            line,
            re.IGNORECASE,
        ):
            kind = "free" if "freed" in line.lower() else "alloc"
            add_event(kind, m.group(1), line)
        # Pointer table entries: 0x... -> 0x... or [0x...] = 0x...
        for m in re.finditer(
            r"(0x[0-9a-fA-F]+)\s*(?:->|=>|:)\s*(0x[0-9a-fA-F]+)", line
        ):
            src, dst = m.group(1), m.group(2)
            pointers.append({
                "from": src,
                "from_int": _as_int(src),
                "to": dst,
                "to_int": _as_int(dst),
                "delta": (_as_int(dst) or 0) - (_as_int(src) or 0),
                "from_region": classify_address(src),
                "to_region": classify_address(dst),
                "context": line.strip()[:300],
            })
        for m in re.finditer(r"\[(0x[0-9a-fA-F]+)\]\s*=\s*(0x[0-9a-fA-F]+)", line):
            src, dst = m.group(1), m.group(2)
            pointers.append({
                "from": src,
                "from_int": _as_int(src),
                "to": dst,
                "to_int": _as_int(dst),
                "delta": (_as_int(dst) or 0) - (_as_int(src) or 0),
                "from_region": classify_address(src),
                "to_region": classify_address(dst),
                "context": line.strip()[:300],
            })
        # Heap chunk headers / size lines.
        for m in re.finditer(r"(0x[0-9a-fA-F]+).*?\b(chunk|size|inuse|prev_size)\b[=: ]+\s*(\d+|0x[0-9a-fA-F]+)", line, re.IGNORECASE):
            add_event("chunk", m.group(1), line, field=m.group(2), value=m.group(3))
    for leak in extract_leaks(text):
        if leak.get("kind") == "hex":
            region = classify_address(leak["hex"])
            events.append({
                "kind": "leak",
                "address": leak["hex"],
                "address_int": leak.get("value"),
                "region": region,
                "context": leak.get("context"),
            })
    regions: dict[str, list[str]] = {}
    for ev in events:
        region = ev.get("region") or "unknown"
        if ev.get("address") not in regions.setdefault(region, []):
            regions[region].append(ev.get("address"))
    heaps = sorted({
        ev["address"] for ev in events
        if ev.get("kind") in ("alloc", "free", "chunk", "region", "region_range") and ev.get("address")
    })
    return {
        "events": events[:200],
        "pointers": pointers[:100],
        "regions": {k: v[:40] for k, v in regions.items()},
        "heaps": heaps[:80],
        "summary": {
            "events": len(events),
            "pointers": len(pointers),
            "regions": sorted(regions.keys()),
            "heap_addresses": len(heaps),
        },
    }


def run_layout_experiments(
    experiments: list[dict[str, Any]],
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    default_timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Run bounded ASLR/heap-grooming hypothesis experiments."""
    results: list[dict[str, Any]] = []
    if not isinstance(experiments, list):
        return results
    for idx, spec in enumerate(experiments[:10]):
        if not isinstance(spec, dict) or not spec.get("command"):
            continue
        kind = str(spec.get("kind") or "aslr")
        samples = int(spec.get("samples", 3) or 3)
        timeout = float(spec.get("timeout", default_timeout))
        run_env = {**(env or {})}
        if isinstance(spec.get("env"), dict):
            run_env.update({str(k): str(v) for k, v in spec["env"].items()})
        probe = probe_aslr(
            str(spec["command"]),
            samples=samples,
            timeout=timeout,
            cwd=spec.get("cwd") or cwd,
            env=run_env,
            binary=spec.get("binary"),
        )
        varies = bool(probe.get("aslr_or_layout_varies"))
        hypothesis = str(spec.get("hypothesis") or (
            "heap layout can be groomed predictably" if kind == "heap_grooming"
            else "ASLR/layout varies between runs"
        ))
        if kind == "heap_grooming":
            conclusion = (
                "heap/address layout varied across samples; grooming not stable"
                if varies
                else "addresses stable across samples; heap grooming appears deterministic"
            )
        else:
            conclusion = (
                "addresses vary across runs: ASLR/layout is active"
                if varies
                else "addresses stable across samples: ASLR appears disabled or output is position-independent"
            )
        # Collect heap layout info from outputs.
        layouts = [
            parse_heap_layout(str(r.get("output_excerpt") or ""))["summary"]
            for r in probe.get("runs") or []
        ]
        results.append({
            "name": spec.get("name") or f"experiment-{idx+1}",
            "kind": kind,
            "hypothesis": hypothesis,
            "command": probe.get("command"),
            "samples": samples,
            "probe": probe,
            "layout_summaries": layouts,
            "supported": varies if kind != "heap_grooming" else not varies,
            "conclusion": conclusion,
            "bounded": True,
            "at": now_iso(),
        })
    return results


def build_payload_phase_configs(
    chains: list[dict[str, Any]],
    *,
    leaks: list[dict[str, Any]] | None = None,
    run_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Generate structured per-phase payload configs with leak dependencies."""
    leaf_leaks = [
        item for item in (leaks or [])
        if isinstance(item, dict) and item.get("hex")
    ]
    configs: list[dict[str, Any]] = []
    base_dir = Path(run_dir) / "exploit" / "payloads" if run_dir else None
    for chain in chains:
        chain_id = chain.get("id")
        phases_cfg: list[dict[str, Any]] = []
        for idx, phase in enumerate(chain.get("phases") or [], start=1):
            phase_no = phase.get("phase", idx)
            role = phase.get("role") or "primitive"
            kind = "leak" if role == "leak" else ("write" if role in ("write", "corrupt") else "trigger")
            input_rel = None
            if base_dir is not None:
                base_dir.mkdir(parents=True, exist_ok=True)
                input_file = base_dir / f"{chain_id}-phase{phase_no}.input"
                hint = str(phase.get("payload_hint") or "")
                if re.fullmatch(r"[0-9a-fA-FxX ]+", hint.strip()):
                    try:
                        data = bytes.fromhex(hint.replace("0x", "").replace(" ", ""))
                    except ValueError:
                        data = (hint or "AAAA").encode()
                else:
                    data = (hint or "AAAA").encode()
                if not input_file.is_file():
                    input_file.write_bytes(data or b"\x00")
                input_rel = str(input_file.relative_to(base_dir.parent))
            phase_cfg = {
                "chain_id": chain_id,
                "phase": phase_no,
                "kind": kind,
                "role": role,
                "cluster_id": phase.get("cluster_id"),
                "poc_id": phase.get("poc_id"),
                "poc_function": phase.get("poc_function"),
                "harness_path": phase.get("harness_path"),
                "input_file": input_rel,
                "input_hint": phase.get("payload_hint"),
                "env": {"VR_PHASE": str(phase_no), "VR_CHAIN_ID": str(chain_id)},
                "expected": phase.get("expected_effect"),
                "fields": phase.get("fields") or [],
                "functions": phase.get("functions") or [],
                "address_dependencies": [],
                "address_expressions": [],
                "opt_in_architecture_payload": False,
            }
            if kind == "write" and phase_no > 1:
                prior = [p for p in phases_cfg if p.get("kind") == "leak"]
                if prior:
                    phase_cfg["depends_on"] = [prior[0]["phase"]]
                    for leak in leaf_leaks[:4]:
                        phase_cfg["address_expressions"].append({
                            "name": f"leak_{len(phase_cfg['address_expressions'])}",
                            "source_phase": prior[0]["phase"],
                            "base": leak.get("hex"),
                            "offset": 0,
                            "region": leak.get("region") or classify_address(leak.get("hex")),
                        })
            phases_cfg.append(phase_cfg)
        configs.append({
            "chain_id": chain_id,
            "strategy": chain.get("strategy"),
            "phases": phases_cfg,
            "note": (
                "Structured measurement configs only; architecture-specific "
                "shellcode/ROP generation is intentionally not performed and "
                "remains explicit opt-in outside the default harness."
            ),
        })
    if base_dir is not None and configs:
        (base_dir.parent / "payload_configs.json").write_text(
            __import__("json").dumps(configs, indent=2) + "\n", encoding="utf-8"
        )
    return configs


def analyze_trace(
    text: str,
    *,
    binary: str | Path | None = None,
    symbol_file: str | Path | None = None,
    base: int | None = None,
) -> dict[str, Any]:
    """Parse ASan/GDB output and collect leaked/symbolised addresses."""
    if not isinstance(text, str):
        text = str(text or "")
    asan = parse_asan_trace(text)
    gdb = parse_gdb_trace(text)
    leaks = extract_leaks(text)
    addresses = [
        item["hex"] for item in leaks if item.get("kind") == "hex"
    ]
    if asan and asan.get("address"):
        addresses.insert(0, str(asan["address"]))
    symbolized = (
        symbolise_addresses(
            addresses, binary=binary, symbol_file=symbol_file, base=base, limit=30
        )
        if (binary or symbol_file)
        else []
    )
    return {
        "asan": asan,
        "sanitizer": asan,
        "gdb": gdb,
        "leaks": leaks[:80],
        "addresses": addresses[:80],
        "symbolized": symbolized,
        "heap_layout": parse_heap_layout(text),
        "sanitizer_findings": sanitizer_findings(asan),
        "summary": _trace_summary(asan, gdb, leaks),
    }


def _trace_summary(
    asan: dict[str, Any] | None,
    gdb: dict[str, Any] | None,
    leaks: list[dict[str, Any]],
) -> str:
    parts: list[str] = []
    if asan:
        label = {
            "address": "ASan",
            "leak": "LSan",
            "undefined": "UBSan",
            "memory": "MSan",
            "thread": "TSan",
        }.get(str(asan.get("sanitizer") or "address"), "Sanitizer")
        parts.append(
            f"{label} {asan.get('kind')}"
            + (f" {asan.get('access')}" if asan.get("access") else "")
            + (f" size={asan.get('access_size')}" if asan.get("access_size") else "")
            + (f" at {asan.get('address')}" if asan.get("address") else "")
        )
    if gdb:
        parts.append(
            f"GDB signal={gdb.get('signal')}"
            + (f" rip={gdb.get('rip')}" if gdb.get("rip") else "")
        )
    if leaks:
        parts.append(f"{len(leaks)} leak/byte candidate(s)")
    return "; ".join(parts) if parts else "no structured sanitizer/debugger trace detected"


def compose_payload_steps(chain: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn a chain's payload_plan phases into measurable leak/write steps."""
    phases = (chain.get("payload_plan") or {}).get("phases") or chain.get("phases") or []
    steps: list[dict[str, Any]] = []
    for idx, phase in enumerate(phases, start=1):
        role = phase.get("role") or "primitive"
        payload_hint = phase.get("payload_hint") or ""
        cluster_id = phase.get("cluster_id")
        poc_id = phase.get("poc_id")
        kind = "leak" if role == "leak" else ("write" if role in ("write", "corrupt") else "trigger")
        expected = phase.get("expected_effect") or ""
        steps.append(
            {
                "step": idx,
                "phase": phase.get("phase", idx),
                "cluster_id": cluster_id,
                "poc_id": poc_id,
                "kind": kind,
                "role": role,
                "input_hint": payload_hint,
                "input_hex_template": payload_hint if re.fullmatch(r"[0-9a-fA-FxX ]+", str(payload_hint)) else None,
                "expected_effect": expected,
                "measured": False,
                "measurement": None,
                "checks": [
                    f"re-run {poc_id or cluster_id} and confirm {expected or 'predicted effect'}",
                    "capture raw output (stdout/stderr) and addresses for this step",
                ],
                "evidence": phase.get("evidence") or [],
                "harness_path": phase.get("harness_path"),
                "poc_function": phase.get("poc_function"),
            }
        )
    if len(steps) >= 2 and steps[0]["kind"] == "leak":
        leak_step = steps[0]
        for later in steps[1:]:
            if later["kind"] == "write":
                later.setdefault("depends_on", [leak_step["step"]])
                later["leak_input"] = (
                    "use leaked value/addresses from step "
                    f"{leak_step['step']} ({leak_step.get('cluster_id')}) to compute addresses/offsets"
                )
                break
    return steps


def analyze_pocs_traces(pocs: list[dict[str, Any]], *, target_root: str | None = None) -> list[dict[str, Any]]:
    """Analyze output excerpts from PoC artefacts into structured evidence."""
    results: list[dict[str, Any]] = []
    for poc in pocs:
        excerpt = poc.get("output_excerpt") or ""
        runs = ((poc.get("measurement") or {}).get("attempts") or [])
        texts = [excerpt]
        for attempt in runs:
            if attempt.get("output_excerpt"):
                texts.append(str(attempt["output_excerpt"]))
        binary = None
        if target_root and poc.get("harness_path"):
            candidate = Path(str(poc["harness_path"])).with_suffix("")
            if candidate.is_file():
                binary = candidate
        for text in texts:
            if not text:
                continue
            parsed = analyze_trace(text, binary=binary)
            if parsed["asan"] or parsed["gdb"] or parsed["leaks"]:
                results.append(
                    {
                        "poc_id": poc.get("id"),
                        "cluster_id": poc.get("cluster_id"),
                        "status": poc.get("status"),
                        "trace": parsed,
                    }
                )
                break
    return results
