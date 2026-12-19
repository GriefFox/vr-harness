from __future__ import annotations

from typing import Any

VALID_CLASSIFICATIONS = ("real", "latent", "mixed", "noise")


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def triage_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Cluster related findings, then classify each cluster."""
    ordered = sorted(findings, key=lambda f: f.get("id", ""))
    uf = _UnionFind(len(ordered))

    # Group by shared struct field.
    by_field: dict[str, int] = {}
    # Group by same function or same source line.
    by_function: dict[Any, int] = {}
    by_location: dict[tuple[str, int], int] = {}
    for idx, f in enumerate(ordered):
        field = f.get("field_name")
        if field:
            key = str(field)
            if key in by_field:
                uf.union(idx, by_field[key])
            else:
                by_field[key] = idx
        fid = f.get("function_id")
        if fid is not None:
            if fid in by_function:
                uf.union(idx, by_function[fid])
            else:
                by_function[fid] = idx
        loc = (f.get("file", ""), int(f.get("line") or 0))
        if loc in by_location:
            uf.union(idx, by_location[loc])
        else:
            by_location[loc] = idx

    groups: dict[int, list[dict[str, Any]]] = {}
    for idx, f in enumerate(ordered):
        root = uf.find(idx)
        groups.setdefault(root, []).append(f)

    clusters: list[dict[str, Any]] = []
    for members in groups.values():
        kinds = {m.get("kind") for m in members}
        lenses = sorted({m.get("lens", "") for m in members})
        fields = sorted({m["field_name"] for m in members if m.get("field_name")})
        functions = sorted({m.get("function") for m in members if m.get("function")})
        files = sorted({m.get("file") for m in members if m.get("file")})
        function_ids = sorted({m.get("function_id") for m in members if m.get("function_id") is not None})
        slice_ids = sorted({m.get("slice_id") for m in members if m.get("slice_id")})
        entries = sorted({m.get("entry") for m in members if m.get("entry")})
        reachable = bool(members) and all(bool(m.get("reachable", False)) for m in members)

        has_field_source = "field_source" in kinds
        has_field_sink = "field_sink" in kinds
        has_tainted_sink = "tainted_sink" in kinds
        has_unsafe = "unsafe_sink" in kinds
        has_pattern = "pattern" in kinds

        if has_field_source and has_field_sink:
            classification = "real" if reachable else "latent"
            rationale = (
                "field source and sink endpoints linked via "
                + ", ".join(fields or ["shared field"]).strip()
            )
        elif has_tainted_sink:
            classification = "real" if reachable else "latent"
            rationale = "tainted value reaches a dangerous sink"
        elif has_field_source or has_field_sink:
            classification = "latent"
            missing = "sink" if has_field_source else "source"
            rationale = f"only one endpoint observed; missing {missing} for field "
            rationale += ", ".join(fields) if fields else "in cluster"
        elif has_pattern and not has_unsafe:
            classification = "mixed"
            rationale = "pattern/CVE lens matched but no source-to-sink flow was established"
        elif has_pattern and has_unsafe:
            classification = "mixed"
            rationale = "unsafe API and pattern lens matched without flow evidence"
        else:
            classification = "noise"
            rationale = "no source-to-sink or pattern evidence; unsafe API candidate only"

        score = sum(float(m.get("confidence", 0.0)) for m in members)
        if has_field_source and has_field_sink:
            score += 0.5
        if has_tainted_sink:
            score += 0.25
        if not reachable:
            score -= 0.25

        cluster = {
            "classification": classification,
            "rationale": rationale,
            "finding_ids": [m["id"] for m in members],
            "fields": fields,
            "functions": functions,
            "function_ids": function_ids,
            "files": files,
            "slice_ids": slice_ids,
            "entries": entries,
            "reachable": reachable,
            "kinds": sorted(k for k in kinds if k),
            "lenses": lenses,
            "size": len(members),
            "score": round(score, 3),
            "reviewed_by": "heuristic",
            "findings": members,  # kept for triage review; stripped by pipeline artefact if desired
        }
        clusters.append(cluster)

    priority = {"real": 0, "mixed": 1, "latent": 2, "noise": 3}
    clusters.sort(
        key=lambda c: (
            priority.get(c["classification"], 9),
            -c["score"],
            c["finding_ids"][0] if c["finding_ids"] else "",
            c["fields"],
        )
    )
    for idx, cluster in enumerate(clusters, start=1):
        cluster["id"] = f"c-{idx:03d}"
    # Reorder keys so id first for readability.
    clusters = [{"id": c["id"], **{k: v for k, v in c.items() if k != "id"}} for c in clusters]

    counts = {label: 0 for label in VALID_CLASSIFICATIONS}
    for c in clusters:
        counts[c["classification"]] = counts.get(c["classification"], 0) + 1

    summary = {
        "total_findings": len(ordered),
        "total_clusters": len(clusters),
        "classification_counts": counts,
        "real_and_reachable": sum(1 for c in clusters if c["classification"] == "real" and c["reachable"]),
    }
    return {"clusters": clusters, "summary": summary}


def apply_agent_review(clusters: list[dict[str, Any]], review: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Apply an agent's {clusters:[{id, classification, rationale}]} review."""
    if not review or not isinstance(review, dict):
        return clusters
    updates = review.get("clusters") or review.get("reviews") or []
    if not isinstance(updates, list):
        return clusters
    by_id = {c["id"]: c for c in clusters}
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        cid = upd.get("id")
        if cid not in by_id:
            continue
        cls = upd.get("classification")
        if cls not in VALID_CLASSIFICATIONS:
            continue
        cluster = by_id[cid]
        cluster["heuristic_classification"] = cluster["classification"]
        cluster["classification"] = cls
        if isinstance(upd.get("rationale"), str) and upd["rationale"].strip():
            cluster["rationale"] = upd["rationale"].strip()
        cluster["reviewed_by"] = "agent"
    counts = {label: 0 for label in VALID_CLASSIFICATIONS}
    for c in clusters:
        counts[c["classification"]] = counts.get(c["classification"], 0) + 1
    return clusters
