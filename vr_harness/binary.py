"""Optional binary target mode for ELF/PE binaries (separate from C source pipeline).

Uses local binutils/debugger tools when available (`readelf`, `objdump`,
`llvm-objdump`, `nm`, `strings`, `gdb`) and falls back to lightweight pure
Python inspection for format detection and printable strings.
"""
from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

DANGEROUS_IMPORTS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf",
    "memcpy", "memmove", "system", "popen", "execve", "execl", "execv",
    "execlp", "execvp", "dlopen", "LoadLibraryA", "LoadLibraryW", "WinExec",
    "CreateProcessA", "CreateProcessW", "VirtualAlloc", "mprotect",
    "read", "recv", "recvfrom", "fgets", "fread", "getenv", "strncpy",
    "strncat", "snprintf", "printf", "free", "malloc",
}


def _run(cmd: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s: {' '.join(cmd)}"
    except Exception as exc:
        return 1, "", str(exc)


def _tool(names: tuple[str, ...]) -> str | None:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def detect_binary(path: str | Path) -> dict[str, Any]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"binary file not found: {p}")
    raw = p.read_bytes()[:4096]
    fmt = "unknown"
    bits = None
    endian = None
    arch = None
    entry = None
    if raw.startswith(b"\x7fELF"):
        fmt = "ELF"
        bits = 64 if len(raw) > 4 and raw[4] == 2 else 32
        endian = "little" if len(raw) > 5 and raw[5] == 1 else "big"
        try:
            if bits == 64:
                entry = struct.unpack_from("<Q" if endian == "little" else ">Q", raw, 24)[0]
                machine = struct.unpack_from("<H" if endian == "little" else ">H", raw, 18)[0]
            else:
                entry = struct.unpack_from("<I" if endian == "little" else ">I", raw, 24)[0]
                machine = struct.unpack_from("<H" if endian == "little" else ">H", raw, 18)[0]
            arch = {
                0x3E: "x86_64",
                0x03: "i386",
                0x28: "arm",
                0xB7: "aarch64",
                0xF3: "riscv",
                0x16: "mips",
                0x15: "ppc",
                0x14: "ppc64",
            }.get(machine, f"machine_0x{machine:x}")
        except Exception:
            pass
    elif raw.startswith(b"MZ"):
        fmt = "PE"
        try:
            pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
            if pe_off + 6 <= len(raw) and raw[pe_off : pe_off + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", raw, pe_off + 4)[0]
                bits = 64 if machine in (0x8664, 0xAA64) else 32
                arch = {0x8664: "x86_64", 0x14C: "i386", 0xAA64: "aarch64"}.get(
                    machine, f"machine_0x{machine:x}"
                )
        except Exception:
            pass
    elif raw[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        fmt = "Mach-O"
    info: dict[str, Any] = {
        "path": str(p.resolve()),
        "format": fmt,
        "bits": bits,
        "endian": endian,
        "arch": arch,
        "entry_point": hex(entry) if isinstance(entry, int) else None,
        "size": p.stat().st_size,
        "tools": {},
    }
    file_cmd = _tool(("file",))
    if file_cmd:
        code, out, _ = _run([file_cmd, "-b", str(p)], timeout=10)
        if code == 0:
            info["file_description"] = out.strip()
    return info


def extract_symbols(path: str | Path, *, include_imports: bool = True) -> list[dict[str, Any]]:
    p = Path(path).expanduser()
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(item: dict[str, Any]) -> None:
        name = str(item.get("name") or "")
        if not name:
            return
        key = (name, str(item.get("address") or ""), str(item.get("kind") or ""))
        if key in seen:
            return
        seen.add(key)
        out.append(item)

    nm = _tool(("nm",))
    if nm:
        code, stdout, _ = _run([nm, "-n", "-C", "--defined-only", str(p)])
        if code == 0:
            for line in stdout.splitlines():
                parts = line.split(None, 2)
                if len(parts) == 3:
                    add(
                        {
                            "name": parts[2],
                            "address": parts[0],
                            "type": parts[1],
                            "kind": "function" if parts[1].upper() in ("T", "W") else "object",
                            "source": "nm",
                        }
                    )
        if include_imports:
            code, stdout, _ = _run([nm, "-D", "-C", "-u", str(p)])
            if code != 0 or not stdout.strip():
                code, stdout, _ = _run([nm, "-u", "-C", str(p)])
            if code == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line and not line.startswith("U "):
                        name = line
                    elif line.startswith("U "):
                        name = line[2:].strip()
                    else:
                        continue
                    add(
                        {
                            "name": name,
                            "address": None,
                            "type": "U",
                            "kind": "import",
                            "source": "nm",
                        }
                    )
    readelf = _tool(("readelf",))
    if readelf:
        code, stdout, _ = _run([readelf, "-Ws", str(p)], timeout=30)
        if code == 0:
            for line in stdout.splitlines():
                parts = line.split()
                if len(parts) < 8:
                    continue
                addr, sym_type, bind, vis, ndx, name = (
                    parts[0], parts[1], parts[2], parts[3], parts[4], parts[7]
                )
                if not re.fullmatch(r"[0-9a-fA-F]+", addr):
                    continue
                if ndx == "UND":
                    if include_imports:
                        add(
                            {
                                "name": name,
                                "address": None,
                                "type": sym_type,
                                "binding": bind,
                                "kind": "import",
                                "source": "readelf",
                            }
                        )
                else:
                    add(
                        {
                            "name": name,
                            "address": addr,
                            "type": sym_type,
                            "binding": bind,
                            "visibility": vis,
                            "kind": "function" if sym_type == "FUNC" else "object",
                            "source": "readelf",
                        }
                    )
    objdump = _tool(("objdump",))
    if not out and objdump:
        code, stdout, _ = _run([objdump, "-t", str(p)], timeout=30)
        if code == 0:
            for line in stdout.splitlines():
                m = re.match(r"^([0-9a-fA-F]+)\s+\S+\s+(\S+)\s+(\S+)\s+(.+)$", line.strip())
                if m:
                    add(
                        {
                            "name": m.group(4),
                            "address": m.group(1),
                            "type": m.group(2),
                            "kind": "function" if m.group(2).lower() in ("t", "f") else "object",
                            "source": "objdump",
                        }
                    )
    return out


def extract_imports(path: str | Path) -> list[dict[str, Any]]:
    return [s for s in extract_symbols(path, include_imports=True) if s.get("kind") == "import"]


def _python_strings(data: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    for b in data:
        if 32 <= b < 127 or b in (9, 10, 13):
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out


def extract_strings(
    path: str | Path, *, min_len: int = 4, limit: int = 2000, include_offsets: bool = True
) -> list[dict[str, Any]]:
    p = Path(path).expanduser()
    strings_bin = _tool(("strings",))
    out: list[dict[str, Any]] = []
    if strings_bin and limit <= 5000:
        code, stdout, _ = _run(
            [strings_bin, "-t", "x", "-n", str(int(min_len)), str(p)],
            timeout=30,
        )
        if code == 0:
            for line in stdout.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
                    out.append(
                        {"offset": int(parts[0], 16), "string": parts[1]}
                        if include_offsets
                        else {"string": parts[1]}
                    )
                elif line.strip():
                    out.append({"string": line.strip()})
                if len(out) >= limit:
                    break
            return out
    data = p.read_bytes()
    # Lightweight offset-aware scan (cap at 64 MiB for very large binaries).
    chunk = data[: 64 * 1024 * 1024]
    cur: list[str] = []
    start = 0
    for idx, b in enumerate(chunk):
        if 32 <= b < 127 or b in (9, 10, 13):
            if not cur:
                start = idx
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                text = "".join(cur)
                out.append({"offset": start, "string": text} if include_offsets else {"string": text})
                if len(out) >= limit:
                    break
            cur = []
    if cur and len(cur) >= min_len and len(out) < limit:
        text = "".join(cur)
        out.append({"offset": start, "string": text} if include_offsets else {"string": text})
    return out


def _choose_disassembler(path: Path) -> tuple[str | None, str | None]:
    objdump = _tool(("objdump",))
    if objdump:
        return "objdump", objdump
    llvm_objdump = _tool(("llvm-objdump",))
    if llvm_objdump:
        return "llvm-objdump", llvm_objdump
    return None, None


INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+(?:(?:[0-9a-fA-F]{2}\s+)+)?([A-Za-z][A-Za-z0-9_.]*)\s*(.*)$"
)
FUNC_HEADER_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:$")


def disassemble(
    path: str | Path,
    *,
    function: str | None = None,
    start: str | int | None = None,
    stop: str | int | None = None,
    limit: int = 5000,
    build_cfg: bool = False,
) -> dict[str, Any]:
    p = Path(path).expanduser()
    backend, tool = _choose_disassembler(p)
    commands_tried: list[str] = []
    stdout = ""
    if backend and tool:
        if function:
            if backend == "objdump":
                cmd = [tool, "-d", "--no-show-raw-insn", f"--disassemble={function}", str(p)]
            else:
                cmd = [tool, "-d", f"--disassemble-symbols={function}", str(p)]
        else:
            cmd = [tool, "-d", "--no-show-raw-insn", str(p)]
            if backend == "objdump" and (start is not None or stop is not None):
                st = hex(int(str(start), 0)) if not isinstance(start, int) else hex(start)
                cmd.extend([f"--start-address={st}"])
                if stop is not None:
                    en = hex(int(str(stop), 0)) if not isinstance(stop, int) else hex(stop)
                    cmd.append(f"--stop-address={en}")
        commands_tried.append(" ".join(cmd))
        code, out, err = _run(cmd, timeout=60)
        if code == 0 and out.strip():
            stdout = out
        else:
            # Fallback: disassemble full binary and filter by address/symbol.
            code, out, err = _run([tool, "-d", "--no-show-raw-insn", str(p)], timeout=60)
            if code == 0:
                stdout = out
            else:
                stdout = ""
                commands_tried.append(f"error: {err.strip()[:300]}")
    if not stdout:
        gdb = _tool(("gdb",))
        if gdb:
            args = [gdb, "-q", "-batch"]
            if function:
                args.extend(["-ex", f"file {p}", "-ex", f"disassemble /r {function}"])
            else:
                args.extend(["-ex", f"file {p}", "-ex", "disassemble /r"])
            commands_tried.append(" ".join(args))
            code, out, err = _run(args, timeout=60)
            if code == 0:
                stdout = out
    instructions: list[dict[str, Any]] = []
    current_func: str | None = None
    for line in stdout.splitlines():
        hm = FUNC_HEADER_RE.match(line.strip())
        if hm:
            current_func = hm.group(2)
            continue
        m = INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if start is not None:
            try:
                if addr < int(str(start), 0):
                    continue
            except ValueError:
                pass
        if stop is not None:
            try:
                if addr >= int(str(stop), 0):
                    continue
            except ValueError:
                pass
        op = m.group(2)
        operands = (m.group(3) or "").strip()
        instructions.append(
            {
                "address": hex(addr),
                "address_int": addr,
                "mnemonic": op,
                "operands": operands,
                "function": current_func,
                "text": f"{op} {operands}".strip(),
            }
        )
        if len(instructions) >= limit:
            break
    result: dict[str, Any] = {
        "path": str(p.resolve()),
        "backend": backend or ("gdb" if stdout else None),
        "commands_tried": commands_tried,
        "function": function,
        "instruction_count": len(instructions),
        "instructions": instructions,
    }
    if build_cfg:
        result["cfg"] = build_cfg_from_instructions(instructions)
    return result


BRANCH_RE = re.compile(r"^(j[a-z]+|call|loop\w*|ret|syscall|int|hlt)$", re.IGNORECASE)
COND_BRANCH_RE = re.compile(r"^j(?!mp\b)[a-z]+$", re.IGNORECASE)
TARGET_RE = re.compile(r"\b(0x[0-9a-fA-F]+)\b")


def build_cfg_from_instructions(instructions: list[dict[str, Any]]) -> dict[str, Any]:
    """Build basic blocks and control-flow edges from parsed disassembly."""
    if not instructions:
        return {"blocks": [], "edges": [], "functions": []}
    addr_to_idx = {int(ins["address_int"]): i for i, ins in enumerate(instructions)}
    leaders: set[int] = {0}
    edges: list[dict[str, Any]] = []
    blocks_by_func: list[dict[str, Any]] = []
    func_groups: dict[str, list[dict[str, Any]]] = {}
    for ins in instructions:
        func_groups.setdefault(str(ins.get("function") or "unknown"), []).append(ins)
    for func_name, func_ins in func_groups.items():
        local_addrs = [int(i["address_int"]) for i in func_ins]
        local_set = set(local_addrs)
        local_leaders: set[int] = {local_addrs[0]} if local_addrs else set()
        for idx, ins in enumerate(func_ins):
            addr = int(ins["address_int"])
            mnemonic = str(ins.get("mnemonic") or "")
            operands = str(ins.get("operands") or "")
            targets = [int(t, 16) for t in TARGET_RE.findall(operands)]
            if mnemonic.lower() == "call":
                for t in targets:
                    edges.append(
                        {"from": hex(addr), "to": hex(t), "kind": "call", "function": func_name}
                    )
                if idx + 1 < len(func_ins):
                    local_leaders.add(int(func_ins[idx + 1]["address_int"]))
                continue
            if BRANCH_RE.match(mnemonic):
                if idx + 1 < len(func_ins):
                    local_leaders.add(int(func_ins[idx + 1]["address_int"]))
                for t in targets:
                    if COND_BRANCH_RE.match(mnemonic):
                        edges.append(
                            {"from": hex(addr), "to": hex(t), "kind": "conditional", "function": func_name}
                        )
                    elif mnemonic.lower() == "jmp":
                        edges.append(
                            {"from": hex(addr), "to": hex(t), "kind": "unconditional", "function": func_name}
                        )
                    if t in local_set:
                        local_leaders.add(t)
        leader_list = sorted(local_leaders)
        blocks: list[dict[str, Any]] = []
        for li, leader in enumerate(leader_list):
            start_idx = local_addrs.index(leader) if leader in local_addrs else 0
            end_idx = len(func_ins) - 1
            if li + 1 < len(leader_list):
                next_leader = leader_list[li + 1]
                if next_leader in local_addrs:
                    end_idx = local_addrs.index(next_leader) - 1
            block_ins = func_ins[start_idx : end_idx + 1]
            if not block_ins:
                continue
            block = {
                "function": func_name,
                "start": hex(leader),
                "end": hex(int(block_ins[-1]["address_int"])),
                "instruction_count": len(block_ins),
                "instructions": [i["text"] for i in block_ins[:80]],
            }
            blocks.append(block)
            last_m = str(block_ins[-1].get("mnemonic") or "")
            last_ops = str(block_ins[-1].get("operands") or "")
            last_addr = int(block_ins[-1]["address_int"])
            # Fallthrough edge for non-terminating instructions.
            fallthrough = int(block_ins[-1]["address_int"]) + 4
            if last_m.lower() != "ret" and last_m.lower() != "jmp":
                if li + 1 < len(leader_list):
                    edges.append(
                        {
                            "from": hex(last_addr),
                            "to": hex(leader_list[li + 1]),
                            "kind": "fallthrough",
                            "function": func_name,
                        }
                    )
            targets = [int(t, 16) for t in TARGET_RE.findall(last_ops)]
            for t in targets:
                if COND_BRANCH_RE.match(last_m):
                    edges.append(
                        {"from": hex(last_addr), "to": hex(t), "kind": "taken", "function": func_name}
                    )
        blocks_by_func.append({"function": func_name, "blocks": blocks})
    return {
        "blocks": [{"function": b["function"], **block} for b in blocks_by_func for block in b["blocks"]],
        "edges": edges,
        "functions": [
            {"function": b["function"], "block_count": len(b["blocks"])} for b in blocks_by_func
        ],
    }


def analyze_binary(
    path: str | Path,
    *,
    disasm: bool = False,
    function: str | None = None,
    build_cfg: bool = False,
    strings_limit: int = 500,
) -> dict[str, Any]:
    p = Path(path).expanduser()
    info = detect_binary(p)
    symbols = extract_symbols(p, include_imports=True)
    imports = [s for s in symbols if s.get("kind") == "import"]
    defined = [s for s in symbols if s.get("kind") != "import"]
    strings = extract_strings(p, limit=strings_limit)
    dangerous = []
    for sym in imports + defined:
        base = re.split(r"@|::", str(sym.get("name") or ""))[0]
        if base in DANGEROUS_IMPORTS:
            dangerous.append({"name": sym.get("name"), "kind": sym.get("kind"), "source": sym.get("source")})
    result: dict[str, Any] = {
        "info": info,
        "summary": {
            "format": info.get("format"),
            "arch": info.get("arch"),
            "bits": info.get("bits"),
            "symbols": len(symbols),
            "defined_symbols": len(defined),
            "imports": len(imports),
            "strings": len(strings),
            "dangerous_imports": dangerous[:50],
        },
        "symbols": symbols[:2000],
        "imports": imports[:1000],
        "dangerous_imports": dangerous[:100],
        "strings": strings,
    }
    if disasm or function or build_cfg:
        result["disassembly"] = disassemble(
            p, function=function, build_cfg=build_cfg, limit=5000
        )
    return result
