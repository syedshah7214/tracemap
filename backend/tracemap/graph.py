"""Service dependency analysis from distributed traces.

From raw spans we build:
  * a service graph (caller → callee) with calls, error rate and latency percentiles per edge,
  * the critical path of every trace (the chain of spans that actually determines its latency),
  * structural risks: single points of failure (articulation points, Tarjan), dependency cycles
    (strongly connected components), blast radius (how much traffic breaks if a service dies),
    and likely error origins (services that fail while their callees succeed).
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field

MAX_SPANS = 300_000


class TraceError(ValueError):
    pass


@dataclass
class Span:
    trace_id: str
    span_id: str
    parent_id: str | None
    service: str
    operation: str
    start: float
    duration: float
    error: bool
    children: list[Span] = field(default_factory=list)

    @property
    def end(self) -> float:
        return self.start + self.duration


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    return xs[min(len(xs) - 1, int(round(q / 100 * (len(xs) - 1))))]


def parse(text: str) -> list[Span]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TraceError(f"invalid JSON: {exc.msg}") from exc
    spans: list[Span] = []
    if isinstance(doc, dict) and isinstance(doc.get("data"), list):  # Jaeger UI / API export
        for tr in doc["data"]:
            procs = {k: v.get("serviceName", k) for k, v in (tr.get("processes") or {}).items()}
            for s in tr.get("spans", []):
                parent = next(
                    (r.get("spanID") for r in s.get("references", []) if r.get("refType") == "CHILD_OF"), None
                )
                tags = {t.get("key"): t.get("value") for t in s.get("tags", [])}
                spans.append(
                    Span(
                        str(s["traceID"]),
                        str(s["spanID"]),
                        parent,
                        procs.get(s.get("processID"), "unknown"),
                        str(s.get("operationName", "")),
                        s["startTime"] / 1000,
                        s["duration"] / 1000,
                        tags.get("error") in (True, "true") or str(tags.get("otel.status_code", "")).upper() == "ERROR",
                    )
                )
    else:
        items = doc.get("spans") if isinstance(doc, dict) else doc
        if not isinstance(items, list):
            raise TraceError('expected a list of spans, {"spans": [...]} or a Jaeger export {"data": [...]}')
        for i, s in enumerate(items):
            try:
                spans.append(
                    Span(
                        str(s["trace_id"]),
                        str(s["span_id"]),
                        s.get("parent_id") or None,
                        str(s["service"]),
                        str(s.get("operation", "")),
                        float(s["start_ms"]),
                        float(s["duration_ms"]),
                        str(s.get("status", "OK")).upper() == "ERROR",
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise TraceError(f"span {i}: needs trace_id, span_id, service, start_ms, duration_ms") from exc
    if not spans:
        raise TraceError("no spans found")
    if len(spans) > MAX_SPANS:
        raise TraceError(f"at most {MAX_SPANS:,} spans")
    for s in spans:
        if s.duration < 0:
            raise TraceError(f"span {s.span_id}: negative duration")
    return spans


def critical_path(root: Span) -> list[Span]:
    """Walk backwards from the end of a span: the last-finishing child blocks the parent, then the
    child that finished before that child started, and so on (standard critical-path extraction)."""
    path = [root]
    kids = sorted(root.children, key=lambda c: c.end, reverse=True)
    cursor = root.end
    for c in kids:
        if c.end <= cursor + 1e-9:
            path.extend(critical_path(c))
            cursor = c.start
    return path


def _articulation_points(nodes: list[str], adj: dict[str, set[str]]) -> set[str]:
    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    aps: set[str] = set()
    timer = [0]

    def dfs(u: str, parent: str | None) -> None:
        disc[u] = low[u] = timer[0]
        timer[0] += 1
        children = 0
        for v in adj[u]:
            if v not in disc:
                children += 1
                dfs(v, u)
                low[u] = min(low[u], low[v])
                if parent is not None and low[v] >= disc[u]:
                    aps.add(u)
            elif v != parent:
                low[u] = min(low[u], disc[v])
        if parent is None and children > 1:
            aps.add(u)

    for n in nodes:
        if n not in disc:
            dfs(n, None)
    return aps


def _sccs(nodes: list[str], out: dict[str, set[str]]) -> list[list[str]]:
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    comps: list[list[str]] = []
    counter = [0]

    def strong(v: str) -> None:
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        on.add(v)
        for w in out[v]:
            if w not in index:
                strong(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                comps.append(sorted(comp))

    for n in nodes:
        if n not in index:
            strong(n)
    return comps


def _layout(nodes: list[str], out: dict[str, set[str]], entries: list[str]) -> dict[str, dict]:
    """Layered layout: drop back edges (DFS from entry points), then longest-path layering on the DAG."""
    state: dict[str, int] = {}
    dag: dict[str, set[str]] = {n: set() for n in nodes}

    def dfs(u: str) -> None:
        state[u] = 1
        for v in sorted(out[u]):
            if state.get(v) == 1:
                continue  # back edge (part of a cycle)
            dag[u].add(v)
            if v not in state:
                dfs(v)
        state[u] = 2

    for n in [*entries, *nodes]:
        if n not in state:
            dfs(n)
    order: list[str] = []
    seen: set[str] = set()

    def topo(u: str) -> None:
        seen.add(u)
        for v in dag[u]:
            if v not in seen:
                topo(v)
        order.append(u)

    for n in nodes:
        if n not in seen:
            topo(n)
    layer = {n: 0 for n in nodes}
    for u in reversed(order):
        for v in dag[u]:
            layer[v] = max(layer[v], layer[u] + 1)
    groups: dict[int, list[str]] = defaultdict(list)
    for n in nodes:
        groups[layer[n]].append(n)
    pos: dict[str, dict] = {}
    for lv in sorted(groups):
        members = groups[lv]
        if lv:
            parents = {n: [pos[p]["y"] for p in nodes if n in dag[p] and p in pos] for n in members}
            members.sort(key=lambda n: sum(parents[n]) / len(parents[n]) if parents[n] else 0.5)
        for i, n in enumerate(members):
            pos[n] = {"x": lv, "y": (i + 1) / (len(members) + 1)}
    return pos


def analyze(text: str) -> dict:
    spans = parse(text)
    by_id: dict[tuple[str, str], Span] = {(s.trace_id, s.span_id): s for s in spans}
    roots: list[Span] = []
    for s in spans:
        parent = by_id.get((s.trace_id, s.parent_id)) if s.parent_id else None
        if parent:
            parent.children.append(s)
        else:
            roots.append(s)

    edge_calls: Counter = Counter()
    edge_err: Counter = Counter()
    edge_lat: dict[tuple[str, str], list[float]] = defaultdict(list)
    svc_spans: Counter = Counter()
    svc_err: Counter = Counter()
    svc_lat: dict[str, list[float]] = defaultdict(list)
    svc_self: Counter = Counter()
    origin: Counter = Counter()
    for s in spans:
        svc_spans[s.service] += 1
        svc_lat[s.service].append(s.duration)
        svc_err[s.service] += s.error
        child_time = sum(c.duration for c in s.children)
        svc_self[s.service] += max(0.0, s.duration - child_time)
        if s.error and not any(c.error for c in s.children):
            origin[s.service] += 1
        for c in s.children:
            if c.service != s.service:
                e = (s.service, c.service)
                edge_calls[e] += 1
                edge_err[e] += c.error
                edge_lat[e].append(c.duration)

    services = sorted(svc_spans)
    out: dict[str, set[str]] = {n: set() for n in services}
    undirected: dict[str, set[str]] = {n: set() for n in services}
    for a, b in edge_calls:
        out[a].add(b)
        undirected[a].add(b)
        undirected[b].add(a)
    entries = sorted({r.service for r in roots})

    # critical path share and per-trace stats
    cp_time: Counter = Counter()
    traces_with: Counter = Counter()
    trace_ms = []
    trace_err = 0
    for r in roots:
        trace_ms.append(r.duration)
        path = critical_path(r)
        on_path = {id(x) for x in path}
        for s in path:
            own = s.duration - sum(c.duration for c in s.children if id(c) in on_path)
            cp_time[s.service] += max(0.0, own)
        stack, seen = [r], set()
        has_err = False
        while stack:
            x = stack.pop()
            seen.add(x.service)
            has_err |= x.error
            stack.extend(x.children)
        trace_err += has_err
        for svc in seen:
            traces_with[svc] += 1
    total_cp = sum(cp_time.values()) or 1

    # ancestors (who depends on me, transitively)
    rev: dict[str, set[str]] = {n: set() for n in services}
    for a, bs in out.items():
        for b in bs:
            rev[b].add(a)

    def ancestors(n: str) -> set[str]:
        seen, st = set(), [n]
        while st:
            for p in rev[st.pop()]:
                if p not in seen:
                    seen.add(p)
                    st.append(p)
        seen.discard(n)
        return seen

    aps = _articulation_points(services, undirected)
    cycles = _sccs(services, out)
    ntr = len(roots)
    findings = []
    for n in services:
        share = traces_with[n] / ntr
        if n in aps and n not in entries:
            findings.append(
                {
                    "kind": "SPOF",
                    "severity": "high" if share > 0.5 else "medium",
                    "service": n,
                    "detail": f"Single point of failure: removing it disconnects the graph; on the path of {share:.0%} of traces, {len(ancestors(n))} services depend on it.",
                }
            )
        elif share >= 0.9 and n not in entries:
            findings.append(
                {
                    "kind": "SHARED_DEPENDENCY",
                    "severity": "medium",
                    "service": n,
                    "detail": f"Used by {share:.0%} of all traces — an outage here is a full outage. Cache, add fallbacks or make it optional.",
                }
            )
    for comp in cycles:
        findings.append(
            {
                "kind": "CYCLE",
                "severity": "high",
                "service": " ↔ ".join(comp),
                "detail": "Circular dependency: these services call each other — deploy order, retries and failures can loop.",
            }
        )
    for n, cnt in origin.most_common(3):
        if svc_err[n] >= max(5, 0.02 * svc_spans[n]):
            findings.append(
                {
                    "kind": "ERROR_ORIGIN",
                    "severity": "high",
                    "service": n,
                    "detail": f"{cnt} spans fail here while their callees succeed — the likely root cause of {svc_err[n]} errors ({svc_err[n] / svc_spans[n]:.1%} of its spans).",
                }
            )
    top_cp = cp_time.most_common(1)
    if top_cp and top_cp[0][1] / total_cp > 0.3:
        findings.append(
            {
                "kind": "LATENCY_HOTSPOT",
                "severity": "medium",
                "service": top_cp[0][0],
                "detail": f"{top_cp[0][1] / total_cp:.0%} of all critical-path time is spent in this service — speeding anything else barely helps.",
            }
        )
    depth = max((p["x"] for p in _layout(services, out, entries).values()), default=0) + 1
    if depth >= 6:
        findings.append(
            {
                "kind": "DEEP_CHAIN",
                "severity": "low",
                "service": None,
                "detail": f"Call chains are {depth} services deep — every hop adds latency and a failure point.",
            }
        )
    sev = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: sev[f["severity"]])

    pos = _layout(services, out, entries)
    return {
        "spans": len(spans),
        "traces": ntr,
        "services": [
            {
                "name": n,
                "spans": svc_spans[n],
                "error_rate": round(svc_err[n] / svc_spans[n], 4),
                "p50_ms": round(_pct(svc_lat[n], 50), 1),
                "p95_ms": round(_pct(svc_lat[n], 95), 1),
                "critical_path_share": round(cp_time[n] / total_cp, 4),
                "traffic_share": round(traces_with[n] / ntr, 4),
                "dependents": sorted(ancestors(n)),
                "spof": n in aps and n not in entries,
                "entry": n in entries,
                "error_origin": origin[n],
                "x": pos[n]["x"],
                "y": pos[n]["y"],
            }
            for n in services
        ],
        "edges": [
            {
                "from": a,
                "to": b,
                "calls": c,
                "error_rate": round(edge_err[(a, b)] / c, 4),
                "p95_ms": round(_pct(edge_lat[(a, b)], 95), 1),
                "in_cycle": any(a in comp and b in comp for comp in cycles),
            }
            for (a, b), c in edge_calls.most_common()
        ],
        "findings": findings,
        "summary": {
            "services": len(services),
            "edges": len(edge_calls),
            "entry_points": entries,
            "trace_p50_ms": round(_pct(trace_ms, 50), 1),
            "trace_p95_ms": round(_pct(trace_ms, 95), 1),
            "trace_error_rate": round(trace_err / ntr, 4),
            "depth": depth,
            "cycles": len(cycles),
            "spofs": sum(1 for n in services if n in aps and n not in entries),
        },
    }
