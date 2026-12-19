from __future__ import annotations

import re
from collections import deque
from typing import Any

from .graph import GraphDB

ENTRY_NAME_RE = re.compile(
    r"(?i)(^main$|_recv$|^recv_|^handle_|_handle$|^parse_|_parse$|^read_|_read$|"
    r"^dispatch|^process_|^on_|^input|^request|^packet|^pdu|^server_|^client_)"
)
SIGNAL_CALL_RE = re.compile(
    r"^(memcpy|memmove|strcpy|strcat|sprintf|snprintf|gets|scanf|sscanf|malloc|calloc|"
    r"realloc|system|popen|exec\w*|Stream_Write|stream_write)$"
)


class Recon:
    def __init__(self, graph: GraphDB):
        self.graph = graph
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
    def entry_functions(self) -> list[dict[str, Any]]:
        entries = []
        for fn in self.functions:
            incoming = [
                e for e in self.incoming.get(fn["id"], []) if e["caller_id"] != fn["id"]
            ]
            is_entry = (not fn["is_static"] and not incoming) or bool(
                ENTRY_NAME_RE.search(fn["name"]) and not fn["is_static"]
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

    def build(self) -> dict[str, Any]:
        entries = self.entry_functions()
        entry_ids = {f["id"] for f in entries}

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
        slice_candidates = []
        for fn in entries:
            bits = entry_bits.get(fn["id"], 0)
            function_count = bits.bit_count()
            signal_calls = 0
            for weight, mask in signal_masks.items():
                signal_calls += weight * (bits & mask).bit_count()
            score = (
                function_count
                + 5 * signal_calls
                + (20 if ENTRY_NAME_RE.search(fn["name"]) else 0)
            )
            slice_candidates.append(
                {
                    "entry": fn["name"],
                    "entry_id": fn["id"],
                    "entry_file": fn["file"],
                    "entry_line": fn["start_line"],
                    "component": fn["component"],
                    "function_count": function_count,
                    "signal_calls": signal_calls,
                    "score": score,
                    "hypothesis": "",
                }
            )
        slice_candidates.sort(key=lambda s: (-s["score"], s["entry"], s["entry_file"]))
        slices = []
        for idx, s in enumerate(slice_candidates, start=1):
            s2 = {"id": f"s-{idx:03d}", "rank": idx}
            s2.update(s)
            slices.append(s2)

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
                    "file": f["file"],
                    "line": f["start_line"],
                    "component": f["component"],
                    "signature": f["signature"],
                }
                for f in entries
            ],
            "trust_boundaries": [
                {"function": f["name"], "file": f["file"], "line": f["start_line"]}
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
                "Entry points are non-static functions with no in-tree callers or names suggesting external input handlers.",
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
                    "file": f["file"],
                    "line": f["start_line"],
                    "component": f["component"],
                    "signature": f["signature"],
                }
                for f in entries
            ],
            "slices": slices,
            "threat_model": threat_model,
            "barrier_map": barriers,
        }


def run_recon(graph: GraphDB) -> dict[str, Any]:
    return Recon(graph).build()
