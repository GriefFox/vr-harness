"""Shared dataflow helpers: multi-line calls, branch guards, aliases, lifetimes."""
from __future__ import annotations

import re
from typing import Any

from ..graph import strip_c

IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")
FIELD_CHAIN_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)+)"
)
ARRAY_ACCESS_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\[([^\]]+)\]"
)
ASSIGN_FULL_RE = re.compile(
    r"(?P<lhs>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*)\s*"
    r"(?<![=!<>+\-*/%&|^])=(?!=)\s*(?P<rhs>[^;]+)"
)
CALL_NAME_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "default", "return", "break",
    "continue", "goto", "sizeof", "do", "const", "volatile", "static", "unsigned",
    "signed", "long", "short", "int", "char", "void", "float", "double", "struct",
    "union", "enum", "typedef", "NULL", "true", "false", "new", "delete", "template",
    "typename", "class", "namespace", "using", "public", "private", "protected",
}
ALLOC_FUNCS = {"malloc", "calloc", "realloc", "strdup", "strndup", "valloc", "aligned_alloc", "new"}
FREE_FUNCS = {"free", "cfree", "delete"}


def find_matching_paren(text: str, open_pos: int) -> int:
    depth = 0
    in_str = None
    i = open_pos
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level_args(text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    angle = 0
    cur: list[str] = []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        if ch == "," and depth == 0 and angle == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur or text.strip():
        args.append("".join(cur).strip())
    return [a for a in args if a]


def iter_call_sites(
    stripped_body: str, start_line: int = 1, *, include_keywords: bool = False
) -> list[dict[str, Any]]:
    """Find calls across the whole function body, including multi-line calls."""
    out: list[dict[str, Any]] = []
    for m in CALL_NAME_RE.finditer(stripped_body):
        name = m.group(1)
        if not include_keywords and name in KEYWORDS:
            continue
        open_paren = stripped_body.find("(", m.end(1))
        if open_paren < 0:
            continue
        # Skip declarations/definitions without a call-like body? Calls still
        # parse fine; balanced-paren extraction handles nested args.
        close_paren = find_matching_paren(stripped_body, open_paren)
        if close_paren < 0:
            continue
        args_text = stripped_body[open_paren + 1 : close_paren]
        line = start_line + stripped_body[: m.start(1)].count("\n")
        end_line = start_line + stripped_body[:close_paren].count("\n")
        out.append(
            {
                "name": name,
                "args": split_top_level_args(args_text),
                "args_text": args_text,
                "line": line,
                "end_line": end_line,
                "start": m.start(1),
                "open_paren": open_paren,
                "close_paren": close_paren,
            }
        )
    return out


def iter_assignments(stripped_body: str, start_line: int = 1) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in ASSIGN_FULL_RE.finditer(stripped_body):
        lhs = re.sub(r"\s+", " ", m.group("lhs")).strip()
        rhs = m.group("rhs").strip()
        if not lhs or lhs.split()[0] in KEYWORDS:
            continue
        line = start_line + stripped_body[: m.start()].count("\n")
        end_line = start_line + stripped_body[: m.end()].count("\n")
        out.append(
            {
                "lhs": lhs,
                "rhs": rhs,
                "line": line,
                "end_line": end_line,
                "start": m.start(),
                "end": m.end(),
            }
        )
    return out


# ---------------------------------------------------------------------------
# Branch constraints
# ---------------------------------------------------------------------------

_COMPARE_RE = re.compile(
    r"^\s*(?P<var>[A-Za-z_]\w*)\s*(?P<op>==|!=|<=|>=|<|>)\s*(?P<rhs>-?\d+|0x[0-9a-fA-F]+|[A-Za-z_]\w*)\s*$"
)
_NEG_RE = re.compile(r"^\s*!\s*(?P<var>[A-Za-z_]\w*)\s*$")


def _as_number(text: str) -> float | int | None:
    try:
        return int(text, 0)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def _negate_op(op: str) -> str:
    return {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}.get(op, op)


def parse_condition_atom(cond: str) -> dict[str, Any] | None:
    c = cond.strip()
    while c.startswith("(") and c.endswith(")") and find_matching_paren(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    if c.startswith("!"):
        inner = parse_condition_atom(c[1:].strip())
        if inner:
            return {
                "var": inner["var"],
                "op": _negate_op(inner["op"]),
                "value": inner["value"],
                "text": c,
            }
    m = _NEG_RE.match(c)
    if m:
        return {"var": m.group("var"), "op": "==", "value": 0, "text": c}
    m = _COMPARE_RE.match(c)
    if m:
        rhs = m.group("rhs")
        num = _as_number(rhs)
        return {
            "var": m.group("var"),
            "op": m.group("op"),
            "value": num if num is not None else rhs,
            "text": c,
        }
    if re.fullmatch(r"[A-Za-z_]\w*", c):
        return {"var": c, "op": "!=", "value": 0, "text": c}
    return None


def conditions_contradictory(conditions: list[str]) -> bool:
    """Simple interval/equality feasibility check for constant branch guards."""
    lower: dict[str, tuple[float, bool]] = {}
    upper: dict[str, tuple[float, bool]] = {}
    equals: dict[str, Any] = {}
    nequals: dict[str, set[Any]] = {}
    for cond in conditions:
        atom = parse_condition_atom(cond)
        if not atom:
            continue
        var, op, val = atom["var"], atom["op"], atom["value"]
        if not isinstance(val, (int, float)):
            if op == "==":
                if var in equals and equals[var] != val:
                    return True
                equals[var] = val
            elif op == "!=":
                nequals.setdefault(var, set()).add(val)
            continue
        if op == "==":
            if var in equals and equals[var] != val:
                return True
            equals[var] = val
        elif op == "!=":
            nequals.setdefault(var, set()).add(val)
        elif op in (">", ">="):
            exclusive = op == ">"
            cur = lower.get(var)
            if cur is None or val > cur[0] or (val == cur[0] and exclusive):
                lower[var] = (val, exclusive)
        elif op in ("<", "<="):
            exclusive = op == "<"
            cur = upper.get(var)
            if cur is None or val < cur[0] or (val == cur[0] and exclusive):
                upper[var] = (val, exclusive)
    for var, val in equals.items():
        if var in nequals and val in nequals[var]:
            return True
        if var in lower:
            lv, lex = lower[var]
            if (val < lv) or (lex and val == lv):
                return True
        if var in upper:
            uv, uex = upper[var]
            if (val > uv) or (uex and val == uv):
                return True
    for var in set(lower) & set(upper):
        lv, lex = lower[var]
        uv, uex = upper[var]
        if lv > uv or (lv == uv and (lex or uex)):
            return True
    return False


def extract_branch_context(fn: dict[str, Any]) -> dict[str, Any]:
    """Return per-line path conditions and simple post-guard refinements."""
    from ..graph import strip_c

    body = fn.get("body") or ""
    stripped = strip_c(body)
    lines = stripped.splitlines()
    start_line = int(fn.get("body_start_line", fn.get("start_line", 1) + 1))
    conditions_by_line: dict[int, list[str]] = {}
    refinements_by_line: dict[int, dict[str, list[str]]] = {}
    stack: list[dict[str, Any]] = []
    persistent: list[str] = []
    depth = 0
    pending_else: str | None = None

    def add_refinement(target: dict[str, list[str]], cond: str) -> None:
        atom = parse_condition_atom(cond)
        if not atom:
            return
        target.setdefault(atom["var"], []).append(f"{atom['op']} {atom['value']}")

    for idx, line in enumerate(lines):
        lineno = start_line + idx
        stripped_line = line.strip()
        # Close braced guards for leading closing braces.
        leading_closes = len(stripped_line) - len(stripped_line.lstrip("}"))
        if leading_closes:
            for _ in range(leading_closes):
                depth = max(0, depth - 1)
                while stack and stack[-1].get("depth", 0) > depth:
                    popped = stack.pop()
                    if popped.get("has_early_exit"):
                        persistent.append(f"!({popped['cond']})")
            if stripped_line.startswith("}"):
                continue
        # else / else-if handling.
        extra_cond = None
        m_else = re.match(r"^else\b\s*(.*)$", stripped_line)
        if m_else:
            if pending_else:
                extra_cond = pending_else
            rest = m_else.group(1).strip()
            if rest.startswith("if"):
                stripped_line = rest
        cond_text = None
        m_if = re.match(r"^(?:if|while|switch)\s*\(", stripped_line)
        if m_if:
            open_pos = line.find("(", line.find(m_if.group(0).split("(")[0]))
            close_pos = find_matching_paren(line, open_pos) if open_pos >= 0 else -1
            if close_pos > open_pos:
                cond_text = line[open_pos + 1 : close_pos].strip()
        conds: list[str] = [c for c in persistent]
        for entry in stack:
            if entry.get("depth", 0) <= depth + line.count("{"):
                if entry["cond"] not in conds:
                    conds.append(entry["cond"])
        if extra_cond and extra_cond not in conds:
            conds.append(extra_cond)
        if cond_text and cond_text not in conds:
            conds.append(cond_text)
        conditions_by_line[lineno] = conds
        refs: dict[str, list[str]] = {}
        for c in conds:
            add_refinement(refs, c)
        if refs:
            refinements_by_line[lineno] = refs

        opened = line.count("{")
        closed = line.count("}")
        if cond_text:
            tail = stripped_line[close_pos + 1 :].strip() if m_if and 'close_pos' in locals() and close_pos >= 0 else ""
            # Find closing paren for single-line guard text.
            cp = find_matching_paren(line, line.find("(") + line[line.find("("):].find("(") if "(" in line else -1)
            if cp >= 0:
                tail = line[cp + 1 :].strip()
            has_early_exit = bool(re.search(r"\b(return|goto|break|continue)\b", tail))
            if opened > 0:
                depth += opened
                stack.append(
                    {
                        "cond": cond_text,
                        "depth": depth,
                        "has_early_exit": has_early_exit,
                    }
                )
                pending_else = f"!({cond_text})"
            elif has_early_exit:
                persistent.append(f"!({cond_text})")
                pending_else = f"!({cond_text})"
            else:
                pending_else = f"!({cond_text})"
        else:
            depth += opened
        if closed:
            depth = max(0, depth - closed)
            while stack and stack[-1].get("depth", 0) > depth:
                popped = stack.pop()
                if popped.get("has_early_exit"):
                    persistent.append(f"!({popped['cond']})")
        if stack and stack[-1].get("one_line"):
            stack.pop()

    return {
        "conditions_by_line": conditions_by_line,
        "refinements_by_line": refinements_by_line,
    }


# ---------------------------------------------------------------------------
# Aliasing / points-to
# ---------------------------------------------------------------------------


def alias_groups(fn: dict[str, Any]) -> dict[str, set[str]]:
    body = fn.get("body") or ""
    stripped = strip_c(body)
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for m in re.finditer(
        r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?&?\s*"
        r"([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*;",
        stripped,
    ):
        lhs, rhs = m.group(1), re.sub(r"\s+", "", m.group(2))
        if lhs in KEYWORDS or rhs in KEYWORDS:
            continue
        # Treat simple and field/pointer aliases as points-to groups.
        union(lhs, rhs)
    groups: dict[str, set[str]] = {}
    for name in parent:
        root = find(name)
        groups.setdefault(root, set()).add(name)
    out: dict[str, set[str]] = {}
    for members in groups.values():
        for member in members:
            out[member] = set(members)
    return out


def expand_with_aliases(names: list[str] | set[str] | tuple[str, ...], groups: dict[str, set[str]]) -> list[str]:
    out: list[str] = []
    for name in names:
        if name not in out:
            out.append(name)
        for alias in groups.get(name, ()):
            if alias not in out:
                out.append(alias)
    return out


# ---------------------------------------------------------------------------
# Heap/object lifetime tracking
# ---------------------------------------------------------------------------


def lifetime_events(
    fn: dict[str, Any], extra_frees: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Detect local use-after-free, double-free, alloc/free flow and fields."""
    body = fn.get("body") or ""
    stripped = strip_c(body)
    start_line = int(fn.get("body_start_line", fn.get("start_line", 1) + 1))
    calls = iter_call_sites(stripped, start_line)
    assigns = iter_assignments(stripped, start_line)
    allocs: list[dict[str, Any]] = []
    frees: list[dict[str, Any]] = []
    for extra in extra_frees or []:
        target = str(extra.get("target") or "")
        if not target:
            continue
        frees.append(
            {
                "line": int(extra.get("line") or 0),
                "call": f"freed_by_{extra.get('callee') or 'callee'}",
                "target": target,
                "field": re.split(r"->|\.", target)[-1].strip()
                if ("->" in target or "." in target)
                else None,
                "indirect": True,
            }
        )
    events: list[dict[str, Any]] = []
    field_allocs: dict[str, dict[str, Any]] = {}
    field_frees: dict[str, dict[str, Any]] = {}
    field_uses: dict[str, list[int]] = {}

    # Map allocation calls to assigned lhs (var or field expression).
    assignment_by_line: dict[int, list[dict[str, Any]]] = {}
    for a in assigns:
        assignment_by_line.setdefault(a["line"], []).append(a)
    for call in calls:
        name = call["name"]
        if name in ALLOC_FUNCS or (name == "operator" and "new" in call.get("args_text", "")):
            lhs_info = None
            for a in assignment_by_line.get(call["line"], []):
                if name in a["rhs"] or call["line"] <= a["end_line"]:
                    lhs_info = a
                    break
            target = lhs_info["lhs"] if lhs_info else None
            alloc = {
                "line": call["line"],
                "call": name,
                "target": target,
                "args": call["args"],
            }
            allocs.append(alloc)
            if target and ("->" in target or "." in target):
                field = re.split(r"->|\.", target)[-1].strip()
                field_allocs[field] = alloc
        elif name in FREE_FUNCS or (name == "operator" and "delete" in call.get("args_text", "")):
            for arg in call["args"]:
                target = arg.strip().lstrip("&").strip()
                if not target:
                    continue
                free_ev = {
                    "line": call["line"],
                    "call": name,
                    "target": target,
                    "field": re.split(r"->|\.", target)[-1].strip() if ("->" in target or "." in target) else None,
                }
                frees.append(free_ev)
                if free_ev["field"]:
                    field_frees[free_ev["field"]] = free_ev
    # Line-ordered lifetime replay for direct variables/fields.
    sorted_events: list[tuple[int, str, Any]] = []
    for a in allocs:
        sorted_events.append((a["line"], "alloc", a))
    for f in frees:
        sorted_events.append((f["line"], "free", f))
    sorted_events.sort(key=lambda x: (x[0], 0 if x[1] == "alloc" else 1))
    freed: dict[str, int] = {}
    for line, kind, rec in sorted_events:
        target = rec.get("target")
        if not target:
            continue
        if kind == "alloc":
            for key in list(freed):
                if key == target or key.startswith(target + "->") or key.startswith(target + "."):
                    freed.pop(key, None)
            continue
        # free
        if target in freed:
            events.append(
                {
                    "kind": "double_free",
                    "target": target,
                    "line": line,
                    "first_free_line": freed[target],
                    "call": rec.get("call"),
                    "evidence": f"free of '{target}' at line {line} after free at line {freed[target]}",
                }
            )
        freed[target] = line
        # Mark uses of the freed variable/field in later calls.
        for call in calls:
            if call["line"] <= line:
                continue
            if call["name"] in FREE_FUNCS:
                continue
            args_joined = " ".join(call["args"])
            hit = False
            if rec.get("field"):
                hit = bool(re.search(r"(?:->|\.)\s*" + re.escape(str(rec["field"])) + r"\b", args_joined))
            else:
                hit = bool(re.search(r"\b" + re.escape(str(target)) + r"\b", args_joined))
            if hit:
                events.append(
                    {
                        "kind": "use_after_free",
                        "target": target,
                        "field": rec.get("field"),
                        "line": call["line"],
                        "free_line": line,
                        "use": call["name"],
                        "evidence": f"'{target}' freed at line {line}, used by {call['name']}() at line {call['line']}",
                    }
                )
                break
        # Direct field/deref use in assignments or stripped body after free.
        tail_lines = stripped.splitlines()
        for rel_idx in range(line - start_line + 1, len(tail_lines)):
            tail = tail_lines[rel_idx]
            other_line = start_line + rel_idx
            if other_line <= line:
                continue
            if rec.get("field"):
                if re.search(r"(?:->|\.)\s*" + re.escape(rec["field"]) + r"\b", tail):
                    # Ignore reassignment or free of the same field later handled above.
                    if not re.search(r"\b" + re.escape(rec["field"]) + r"\s*=(?!=)", tail) and "free(" not in tail:
                        events.append(
                            {
                                "kind": "field_use_after_free",
                                "target": target,
                                "field": rec["field"],
                                "line": other_line,
                                "free_line": line,
                                "evidence": f"field '{rec['field']}' freed at line {line}, used at line {other_line}: {tail.strip()[:160]}",
                            }
                        )
                        break
            elif re.search(r"\*\s*" + re.escape(target) + r"\b", tail):
                events.append(
                    {
                        "kind": "use_after_free",
                        "target": target,
                        "line": other_line,
                        "free_line": line,
                        "evidence": f"'{target}' freed at line {line}, dereferenced at line {other_line}: {tail.strip()[:160]}",
                    }
                )
                break
            if re.search(r"\b" + re.escape(target) + r"\s*=(?!=)", tail):
                # Reassigned after free clears the use-after-free state.
                freed.pop(target, None)
                break
    # Field uses for interprocedural lifetime metadata.
    for m in FIELD_CHAIN_RE.finditer(stripped):
        field = re.split(r"->|\.", m.group(1))[-1].strip()
        if field:
            field_uses.setdefault(field, []).append(start_line)
    return {
        "allocs": allocs,
        "frees": frees,
        "events": events,
        "field_allocs": field_allocs,
        "field_frees": field_frees,
        "field_uses": field_uses,
    }
