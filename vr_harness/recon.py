from __future__ import annotations

import re
from collections import deque
from typing import Any

from .graph import GraphDB

ENTRY_NAME_RE = re.compile(
    r"(?i)(^main$|^accept$|^listen$|^connect$|^recv_|_recv$|_recv$|^handle_|_handle$|"
    r"^on_|_callback$|^callback_|^cb_|^parse_|_parse$|^read_|_read$|^write_|_write$|"
    r"^dispatch|^process_|^request|^response|^packet|^pdu|^frame|^message|^rpc|"
    r"^http|^tls|^ssl|^x509|^cert|^redirect|^rdp|^clipboard|^audio|^drdynvc|^nla|"
    r"^nego|^channel|^session|^client|^server|^socket|^urb|^command|^cmd|^ioctl|"
    r"^input|^event|^worker|^thread)"
)
ENTRY_KIND_RULES = [
    ("process_entry", re.compile(r"(?i)^main$")),
    ("api_export", re.compile(r"(?i)(_export$|^export_|public_api)")),
    (
        "network_handler",
        re.compile(
            r"(?i)(recv|accept|listen|connect|socket|packet|pdu|frame|message|rpc|http|"
            r"tls|ssl|x509|cert|redirect|rdp|clipboard|audio|drdynvc|nla|nego|channel|"
            r"session|urb|proto|transport|network|net_)"
        ),
    ),
    ("callback_handler", re.compile(r"(?i)(^on_|_cb$|^cb_|callback|_handler$)")),
    ("request_handler", re.compile(r"(?i)(request|response|dispatch|process_|parse_|handle_)")),
]
EXPORT_SYM_RE = re.compile(
    r"(__declspec\s*\(\s*dllexport\s*\)|__attribute__\s*\(\(\s*visibility\s*\(\s*\"default\"\s*\)\s*\)\)|"
    r"\b(?:VKAPI|WINAPI|APIENTRY|DLLEXPORT|PUBLIC_API|LIB_API|[A-Z_]*EXPORT[A-Z_]*)\b)",
    re.IGNORECASE,
)
PROTOCOL_HINT_RE = re.compile(
    r"(?i)(rdp|freerdp|cliprdr|clipboard|rdpsnd|drdynvc|nla|nego|tls|ssl|x509|cert|"
    r"http|rpc|tcp|udp|socket|channel|transport|protocol|pdu|packet|urb|audio|"
    r"redirect|kerberos|ntlm|gss|asn1|ber|der)"
)
NETWORK_CALL_RE = re.compile(
    r"(?i)^(recv\w*|send\w*|socket|accept\w*|listen|connect|bind|getaddrinfo|"
    r"SSL_\w+|TLS_\w+|BIO_\w+|ntoh\w*|hton\w*|inet_\w+|poll|select|epoll_\w+|"
    r"Stream_Read\w*|Stream_Write\w*|transport_\w+|http_\w+|rdp_\w+|freerdp_\w+)$"
)
SIGNAL_CALL_RE = re.compile(
    r"^(memcpy|memmove|strcpy|strcat|sprintf|snprintf|gets|scanf|sscanf|malloc|calloc|"
    r"realloc|system|popen|exec\w*|Stream_Write|stream_write|copy|copy_n)$"
)


class Recon:
    def __init__(
        self,
        graph: GraphDB,
        config: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ):
        self.graph = graph
        self.config = config or {}
        self.options = options or {}
        recon_cfg = self.config.get("recon", {}) if isinstance(self.config, dict) else {}
        self.recon_cfg = recon_cfg if isinstance(recon_cfg, dict) else {}
        # Recon only needs metadata, not every function body.
        self.functions = graph.function_summaries()
        self.by_id = {f["id"]: f for f in self.functions}
        self.adj: dict[int, list[dict[str, Any]]] = {f["id"]: [] for f in self.functions}
        rows = graph.conn.execute(
            "SELECT caller_id, callee_id, kind, line, via FROM edges ORDER BY caller_id, callee_id"
        ).fetchall()
        self.incoming: dict[int, list[dict[str, Any]]] = {f["id"]: [] for f in self.functions}
        for r in rows:
            if r["caller_id"] not in self.by_id or r["callee_id"] not in self.by_id:
                continue
            edge = {
                "caller_id": r["caller_id"],
                "callee_id": r["callee_id"],
                "kind": r["kind"],
                "line": r["line"],
                "via": r["via"],
            }
            self.adj[r["caller_id"]].append(edge)
            self.incoming[r["callee_id"]].append(edge)
        self.calls_rows = graph.conn.execute(
            "SELECT function_id, callee, line FROM calls"
        ).fetchall()
        self.files_rows = graph.conn.execute(
            "SELECT path, component, lines FROM files ORDER BY path"
        ).fetchall()
        self._build_reachability()

    # --------------------------------------------------------- reachability
    def _build_reachability(self) -> None:
        func_ids = sorted(self.by_id.keys())
        index_of = {fid: i for i, fid in enumerate(func_ids)}
        n = len(func_ids)
        adj_sets: list[set[int]] = [set() for _ in range(n)]
        for caller_id, edges in self.adj.items():
            u = index_of.get(caller_id)
            if u is None:
                continue
            targets = adj_sets[u]
            for edge in edges:
                v = index_of.get(edge["callee_id"])
                if v is not None and v != u:
                    targets.add(v)
        adj = [sorted(s) for s in adj_sets]
        radj: list[list[int]] = [[] for _ in range(n)]
        for u, vs in enumerate(adj):
            for v in vs:
                radj[v].append(u)

        # Kosaraju SCCs (iterative DFS to avoid recursion limits at scale).
        visited = bytearray(n)
        order: list[int] = []
        for start in range(n):
            if visited[start]:
                continue
            visited[start] = 1
            stack: list[tuple[int, int]] = [(start, 0)]
            while stack:
                node, i = stack[-1]
                neighbors = adj[node]
                if i < len(neighbors):
                    stack[-1] = (node, i + 1)
                    nxt = neighbors[i]
                    if not visited[nxt]:
                        visited[nxt] = 1
                        stack.append((nxt, 0))
                else:
                    order.append(node)
                    stack.pop()

        comp_of = [-1] * n
        comps: list[list[int]] = []
        for start in reversed(order):
            if comp_of[start] != -1:
                continue
            cid = len(comps)
            comp_of[start] = cid
            nodes: list[int] = []
            stack2 = [start]
            while stack2:
                v = stack2.pop()
                nodes.append(v)
                for w in radj[v]:
                    if comp_of[w] == -1:
                        comp_of[w] = cid
                        stack2.append(w)
            comps.append(nodes)

        comp_count = len(comps)
        dag_sets: list[set[int]] = [set() for _ in range(comp_count)]
        for u, vs in enumerate(adj):
            cu = comp_of[u]
            for v in vs:
                cv = comp_of[v]
                if cu != cv:
                    dag_sets[cu].add(cv)
        indeg = [0] * comp_count
        for cu in range(comp_count):
            for cv in dag_sets[cu]:
                indeg[cv] += 1
        queue: deque[int] = deque(i for i in range(comp_count) if indeg[i] == 0)
        topo: list[int] = []
        while queue:
            cid = queue.popleft()
            topo.append(cid)
            for nb in dag_sets[cid]:
                indeg[nb] -= 1
                if indeg[nb] == 0:
                    queue.append(nb)
        if len(topo) < comp_count:
            topo = list(range(comp_count))

        reach: list[int] = [0] * comp_count
        for cid, nodes in enumerate(comps):
            mask = 0
            for v in nodes:
                mask |= 1 << v
            reach[cid] = mask
        dag = [list(s) for s in dag_sets]
        for cid in reversed(topo):
            mask = reach[cid]
            for nb in dag[cid]:
                mask |= reach[nb]
            reach[cid] = mask

        self._func_ids = func_ids
        self._index_of = index_of
        self._comp_of = comp_of
        self._comp_reach = reach

    def _reach_bits(self, start_ids: list[int]) -> int:
        bits = 0
        for sid in start_ids:
            idx = self._index_of.get(sid)
            if idx is not None:
                bits |= self._comp_reach[self._comp_of[idx]]
        return bits

    def _ids_from_bits(self, bits: int) -> list[int]:
        func_ids = self._func_ids
        out: list[int] = []
        while bits:
            lsb = bits & -bits
            out.append(func_ids[lsb.bit_length() - 1])
            bits ^= lsb
        return out

    def reachable_bits(self, start_ids: list[int]) -> int:
        return self._reach_bits(start_ids)

    def reachable_ids(self, start_ids: list[int]) -> list[int]:
        return self._ids_from_bits(self._reach_bits(start_ids))

    def hydrate_slice(self, slice_obj: dict[str, Any]) -> dict[str, Any]:
        """Fill detailed reachable function/file lists for a slice on demand."""
        entry_id = slice_obj.get("entry_id")
        bits = self._reach_bits([entry_id]) if isinstance(entry_id, int) else 0
        ids = self._ids_from_bits(bits)
        files = sorted({self.by_id[fid]["file"] for fid in ids if fid in self.by_id})
        slice_obj["function_ids"] = ids
        slice_obj["function_count"] = len(ids)
        slice_obj["files"] = files
        slice_obj["file_count"] = len(files)
        return slice_obj

    # ------------------------------------------------------------- entries
    def _entry_kind(self, fn: dict[str, Any], incoming: list[dict[str, Any]]) -> str:
        combined = " ".join(
            str(x or "")
            for x in (fn.get("header"), fn.get("signature"), fn.get("qualname"), fn.get("name"))
        )
        if EXPORT_SYM_RE.search(combined):
            return "api_export"
        for kind, rx in ENTRY_KIND_RULES:
            if rx.search(str(fn.get("name") or "")) or rx.search(str(fn.get("qualname") or "")):
                return kind
        if not fn.get("is_static") and not incoming:
            return "external_entry"
        return "handler_candidate"

    def _caller_context(self, fn_id: int, limit: int = 8) -> list[dict[str, Any]]:
        callers = []
        seen: set[int] = set()
        for edge in self.incoming.get(fn_id, []):
            cid = edge["caller_id"]
            if cid == fn_id or cid in seen:
                continue
            seen.add(cid)
            caller = self.by_id.get(cid)
            if not caller:
                continue
            callers.append(
                {
                    "id": cid,
                    "name": caller["name"],
                    "qualname": caller.get("qualname") or caller["name"],
                    "file": caller["file"],
                    "line": edge.get("line"),
                    "kind": edge.get("kind"),
                    "via": edge.get("via"),
                }
            )
            if len(callers) >= limit:
                break
        return callers

    def entry_functions(self) -> list[dict[str, Any]]:
        entries = []
        for fn in self.functions:
            incoming = [
                e for e in self.incoming.get(fn["id"], []) if e["caller_id"] != fn["id"]
            ]
            combined = " ".join(
                str(x or "")
                for x in (fn.get("header"), fn.get("signature"), fn.get("qualname"), fn.get("name"))
            )
            exported = bool(EXPORT_SYM_RE.search(combined))
            name_hit = bool(
                ENTRY_NAME_RE.search(fn["name"]) or ENTRY_NAME_RE.search(fn.get("qualname") or "")
            )
            is_entry = (
                (not fn["is_static"] and not incoming)
                or (name_hit and not fn["is_static"])
                or exported
            )
            if is_entry:
                entries.append(fn)
        if not entries:
            entries = [
                fn
                for fn in self.functions
                if not [
                    e
                    for e in self.incoming.get(fn["id"], [])
                    if e["caller_id"] != fn["id"]
                ]
            ]
        if not entries and self.functions:
            entries = [self.functions[0]]
        return entries

    def _apply_researcher_weights(
        self, slices: list[dict[str, Any]], components: dict[str, dict[str, Any]]
    ) -> list[dict[str, Any]]:
        source: dict[str, Any] = {}
        for key in ("slice_weights", "entry_weights", "weights", "feedback"):
            val = self.recon_cfg.get(key)
            if isinstance(val, dict):
                source.update(val)
        options = self.options if isinstance(self.options, dict) else {}
        for key in ("weights", "slice_weights", "recon_weights"):
            val = options.get(key)
            if isinstance(val, dict):
                source.update(val)
        comp_weights = self.recon_cfg.get("component_weights")
        if isinstance(comp_weights, dict):
            for comp, w in comp_weights.items():
                source.setdefault(f"component:{comp}", w)
        if not source:
            return slices
        for s in slices:
            weight = 1.0
            feedback = None
            candidates = [
                s["id"],
                s["entry"],
                s.get("entry_qualname"),
                str(s.get("entry_file") or ""),
                f"component:{s.get('component')}",
            ]
            for key in candidates:
                if key and key in source:
                    raw = source[key]
                    if isinstance(raw, dict):
                        raw = raw.get("weight", raw.get("score", 1.0))
                        feedback = str(source[key].get("note") or source[key].get("reason") or "")
                    try:
                        weight = float(raw)
                    except (TypeError, ValueError):
                        continue
                    break
            if weight != 1.0:
                weight = max(0.0, min(weight, 100.0))
                s["base_score"] = s["score"]
                s["researcher_weight"] = weight
                s["score"] = round(s["score"] * weight, 3)
                if feedback:
                    s["researcher_feedback"] = feedback
        return slices

    def build(self) -> dict[str, Any]:
        entries = self.entry_functions()
        entry_ids = {f["id"] for f in entries}
        entry_kind_by_id = {
            f["id"]: self._entry_kind(f, [e for e in self.incoming.get(f["id"], []) if e["caller_id"] != f["id"]])
            for f in entries
        }
        exported_ids = {fid for fid, kind in entry_kind_by_id.items() if kind == "api_export"}

        # Network/protocol-input function masks for reachability hints.
        network_masks: dict[int, int] = {}
        for r in self.calls_rows:
            if r["callee"] and NETWORK_CALL_RE.search(str(r["callee"])):
                fid = r["function_id"]
                idx = self._index_of.get(fid)
                if idx is not None:
                    network_masks[fid] = network_masks.get(fid, 0) | (1 << idx)
        protocol_hint_by_func: dict[int, set[str]] = {}
        for fn in self.functions:
            hints = {
                m.group(0).lower()
                for m in PROTOCOL_HINT_RE.finditer(
                    f"{fn.get('name', '')} {fn.get('qualname', '')} {fn.get('file', '')}"
                )
            }
            if hints:
                protocol_hint_by_func[fn["id"]] = hints

        signal_counts: dict[int, int] = {}
        for r in self.calls_rows:
            if SIGNAL_CALL_RE.search(r["callee"]):
                fid = r["function_id"]
                signal_counts[fid] = signal_counts.get(fid, 0) + 1
        signal_masks: dict[int, int] = {}
        for fid, count in signal_counts.items():
            idx = self._index_of.get(fid)
            if idx is None:
                continue
            signal_masks[count] = signal_masks.get(count, 0) | (1 << idx)

        components: dict[str, dict[str, Any]] = {}
        for row in self.files_rows:
            comp = row["component"]
            c = components.setdefault(
                comp,
                {
                    "component": comp,
                    "files": [],
                    "lines": 0,
                    "function_count": 0,
                    "entry_functions": [],
                    "exposed_functions": 0,
                    "direct_exposure": 0,
                    "signal_calls": 0,
                    "exposure_score": 0,
                },
            )
            c["files"].append(row["path"])
            c["lines"] += int(row["lines"] or 0)

        for fn in self.functions:
            comp = fn["component"]
            c = components.setdefault(
                comp,
                {
                    "component": comp,
                    "files": [],
                    "lines": 0,
                    "function_count": 0,
                    "entry_functions": [],
                    "exposed_functions": 0,
                    "direct_exposure": 0,
                    "signal_calls": 0,
                    "exposure_score": 0,
                },
            )
            c["function_count"] += 1
            if fn["id"] in entry_ids:
                c["entry_functions"].append(fn["name"])
                c["direct_exposure"] += 1
            c["signal_calls"] += signal_counts.get(fn["id"], 0)

        # Exposure: union of reachable functions from all entries.
        union_bits = 0
        entry_bits: dict[int, int] = {}
        for fn in entries:
            bits = self._reach_bits([fn["id"]])
            entry_bits[fn["id"]] = bits
            union_bits |= bits
        exposed_by_component: dict[str, int] = {comp: 0 for comp in components}
        bits = union_bits
        while bits:
            lsb = bits & -bits
            fid = self._func_ids[lsb.bit_length() - 1]
            comp = self.by_id[fid]["component"]
            exposed_by_component[comp] = exposed_by_component.get(comp, 0) + 1
            bits ^= lsb
        for comp, info in components.items():
            count = exposed_by_component.get(comp, 0)
            info["exposed_functions"] = count
            info["exposure_score"] = (
                info["direct_exposure"] * 10 + count + info["signal_calls"]
            )
            info["entry_functions"] = sorted(set(info["entry_functions"]))

        # Barrier map.
        barriers: list[dict[str, Any]] = []
        for fn in entries:
            barriers.append(
                {
                    "function": fn["name"],
                    "function_id": fn["id"],
                    "file": fn["file"],
                    "line": fn["start_line"],
                    "kind": "external_entry",
                    "component": fn["component"],
                }
            )
        seen_barriers: set[tuple[int, str]] = set()
        for fn in self.functions:
            for edge in self.adj.get(fn["id"], []):
                callee = self.by_id.get(edge["callee_id"])
                if not callee:
                    continue
                if callee["component"] != fn["component"]:
                    key = (callee["id"], fn["component"])
                    if key in seen_barriers:
                        continue
                    seen_barriers.add(key)
                    barriers.append(
                        {
                            "function": callee["name"],
                            "function_id": callee["id"],
                            "file": callee["file"],
                            "line": edge["line"],
                            "kind": "component_boundary",
                            "from_component": fn["component"],
                            "to_component": callee["component"],
                            "via": edge["via"],
                        }
                    )

        # Compact ranked slice list; detailed function/file lists are hydrated
        # on demand in the slicing stage (keeps recon cheap on large trees).
        hint_masks: dict[str, int] = {}
        for fid, hints in protocol_hint_by_func.items():
            idx = self._index_of.get(fid)
            if idx is None:
                continue
            for hint in hints:
                hint_masks[hint] = hint_masks.get(hint, 0) | (1 << idx)
        # Network call signal masks weighted by call count (reachability hint).
        net_call_counts: dict[int, int] = {}
        for r in self.calls_rows:
            if r["callee"] and NETWORK_CALL_RE.search(str(r["callee"])):
                fid = r["function_id"]
                net_call_counts[fid] = net_call_counts.get(fid, 0) + 1
        net_signal_masks: dict[int, int] = {}
        for fid, count in net_call_counts.items():
            idx = self._index_of.get(fid)
            if idx is not None:
                net_signal_masks[count] = net_signal_masks.get(count, 0) | (1 << idx)

        slice_candidates = []
        for fn in entries:
            bits = entry_bits.get(fn["id"], 0)
            function_count = bits.bit_count()
            signal_calls = 0
            for weight, mask in signal_masks.items():
                signal_calls += weight * (bits & mask).bit_count()
            network_signals = 0
            for weight, mask in net_signal_masks.items():
                network_signals += weight * (bits & mask).bit_count()
            network_functions = sum(1 for m in network_masks.values() if bits & m)
            protocol_hints = sorted(
                hint for hint, mask in hint_masks.items() if bits & mask
            )
            entry_hints = {
                m.group(0).lower()
                for m in PROTOCOL_HINT_RE.finditer(
                    f"{fn.get('name', '')} {fn.get('qualname', '')} {fn.get('file', '')}"
                )
            }
            for hint in entry_hints:
                if hint not in protocol_hints:
                    protocol_hints.append(hint)
            callers = self._caller_context(fn["id"])
            kind = entry_kind_by_id.get(fn["id"], "external_entry")
            name_hit = bool(ENTRY_NAME_RE.search(fn["name"]) or ENTRY_NAME_RE.search(fn.get("qualname") or ""))
            score = (
                function_count
                + 5 * signal_calls
                + 3 * network_signals
                + (20 if name_hit else 0)
                + (10 if kind == "api_export" else 0)
                + (8 if kind == "network_handler" else 0)
            )
            slice_candidates.append(
                {
                    "entry": fn["name"],
                    "entry_qualname": fn.get("qualname") or fn["name"],
                    "entry_id": fn["id"],
                    "entry_file": fn["file"],
                    "entry_line": fn["start_line"],
                    "entry_kind": kind,
                    "is_exported": fn["id"] in exported_ids,
                    "caller_count": len([e for e in self.incoming.get(fn["id"], []) if e["caller_id"] != fn["id"]]),
                    "callers": callers,
                    "component": fn["component"],
                    "function_count": function_count,
                    "signal_calls": signal_calls,
                    "network_signals": network_signals,
                    "network_functions": network_functions,
                    "network_input_hint": bool(network_signals or network_functions or entry_hints),
                    "protocol_hints": sorted(set(protocol_hints)),
                    "attacker_reachable": kind in (
                        "api_export",
                        "network_handler",
                        "request_handler",
                        "process_entry",
                        "callback_handler",
                    ),
                    "score": score,
                    "hypothesis": "",
                }
            )
        slice_candidates.sort(key=lambda s: (-s["score"], s["entry"], s["entry_file"]))
        # Provisional ids allow researcher weights to target s-XXX as well as
        # entry/qualname/file/component names; re-rank after applying weights.
        for idx, s in enumerate(slice_candidates, start=1):
            s["id"] = f"s-{idx:03d}"
            s["rank"] = idx
        slice_candidates = self._apply_researcher_weights(slice_candidates, components)
        slice_candidates.sort(key=lambda s: (-s["score"], s["entry"], s["entry_file"]))
        slices = []
        for idx, s in enumerate(slice_candidates, start=1):
            s["id"] = f"s-{idx:03d}"
            s["rank"] = idx
            slices.append(s)

        stats = self.graph.stats()
        threat_model = {
            "target": stats.get("root"),
            "summary": (
                f"{stats['files']} files, {stats['functions']} functions, "
                f"{stats['types']} types, {stats['edges']} call edges "
                f"({stats['synthetic_edges']} synthetic)"
            ),
            "entry_points": [
                {
                    "id": f["id"],
                    "name": f["name"],
                    "qualname": f.get("qualname") or f["name"],
                    "file": f["file"],
                    "line": f["start_line"],
                    "component": f["component"],
                    "signature": f["signature"],
                    "kind": entry_kind_by_id.get(f["id"], "external_entry"),
                    "is_exported": f["id"] in exported_ids,
                    "caller_count": len(
                        [e for e in self.incoming.get(f["id"], []) if e["caller_id"] != f["id"]]
                    ),
                    "callers": self._caller_context(f["id"]),
                }
                for f in entries
            ],
            "exported_functions": sorted(
                {
                    str(self.by_id[fid].get("qualname") or self.by_id[fid]["name"])
                    for fid in exported_ids
                    if fid in self.by_id
                }
            ),
            "attack_surface": {
                "entry_count": len(entries),
                "exported_count": len(exported_ids),
                "network_entry_count": sum(
                    1 for s in slices if s.get("network_input_hint")
                ),
                "protocol_hints": sorted(
                    {hint for s in slices for hint in (s.get("protocol_hints") or [])}
                ),
                "callers": {
                    str(s["entry_qualname"]): s.get("callers") or []
                    for s in slices[:50]
                    if s.get("callers")
                },
            },
            "trust_boundaries": [
                {
                    "function": f["name"],
                    "qualname": f.get("qualname") or f["name"],
                    "file": f["file"],
                    "line": f["start_line"],
                    "kind": entry_kind_by_id.get(f["id"], "external_entry"),
                }
                for f in entries
            ],
            "components": [
                {
                    "component": c["component"],
                    "files": c["files"],
                    "function_count": c["function_count"],
                    "direct_exposure": c["direct_exposure"],
                    "exposed_functions": c["exposed_functions"],
                    "signal_calls": c["signal_calls"],
                    "exposure_score": c["exposure_score"],
                    "entry_functions": c["entry_functions"],
                }
                for c in sorted(
                    components.values(),
                    key=lambda x: (-x["exposure_score"], x["component"]),
                )
            ],
            "notes": [
                "Entry points combine non-static root/exported symbols, protocol/network handler names, and API export annotations.",
                "Network-input hints, protocol hints and caller context are ranking heuristics, not verdicts; researcher weights may override.",
                "Exposure score is a ranking heuristic, not a verdict; researcher may enter at any slice.",
            ],
        }

        return {
            "stats": stats,
            "components": sorted(
                components.values(), key=lambda x: (-x["exposure_score"], x["component"])
            ),
            "entries": [
                {
                    "id": f["id"],
                    "name": f["name"],
                    "qualname": f.get("qualname") or f["name"],
                    "file": f["file"],
                    "line": f["start_line"],
                    "component": f["component"],
                    "signature": f["signature"],
                    "kind": entry_kind_by_id.get(f["id"], "external_entry"),
                    "is_exported": f["id"] in exported_ids,
                    "caller_count": len(
                        [e for e in self.incoming.get(f["id"], []) if e["caller_id"] != f["id"]]
                    ),
                    "callers": self._caller_context(f["id"]),
                }
                for f in entries
            ],
            "slices": slices,
            "threat_model": threat_model,
            "barrier_map": barriers,
        }


def run_recon(
    graph: GraphDB,
    config: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return Recon(graph, config=config, options=options).build()
