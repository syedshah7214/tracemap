<div align="center">

# ⟡ TraceMap

**Your architecture diagram is wrong. The traces are not.**
TraceMap builds the real service dependency graph from distributed traces and finds single points of failure,
circular dependencies, the service that owns your latency, and where errors really start.

`critical-path extraction` · `Tarjan articulation points` · `strongly connected components` · `blast radius` · `Jaeger import` · `CLI + API + dashboard`

![Dashboard](docs/screenshots/dashboard.png)

</div>

## What it finds

| Finding | How |
|---|---|
| `SPOF` | **articulation points** (Tarjan) of the undirected service graph: remove it and the system splits |
| `CYCLE` | **strongly connected components** (Tarjan) of the call graph: services that call each other |
| `ERROR_ORIGIN` | spans that fail while all their children succeed: errors *start* here, everything above just propagates them |
| `LATENCY_HOTSPOT` | **critical-path** analysis per trace: walking back from each span's end, the last-finishing child is what blocks it; a service owning > 30 % of all critical-path time is the one to optimise |
| `SHARED_DEPENDENCY` | a non-entry service on ≥ 90 % of traces: its outage is a full outage |
| `DEEP_CHAIN` | call chains ≥ 6 services deep |

Per service: error rate, p50/p95, share of traffic, share of the critical path, and **blast radius** — every upstream service that depends on it, transitively.
Per edge: calls, error rate, p95.

## Result on the bundled samples (synthetic shop, 1,200 traces each)

- `shop-fraud-ml-incident`: **fraud-ml** fails in 18.5 % of its spans while its callees succeed → error origin; it owns **60 % of critical-path time** and trace p95 jumps from 101 ms to 290 ms.
- Both samples: `inventory ↔ pricing` **cycle**, `config-service` / `auth` / `inventory` on 100 % of traces, `api-gateway`, `checkout`, `payments` are single points of failure.

Regenerate with `python scripts/make_samples.py`.

## Quick start

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn tracemap.api:app --port 8404                  # dashboard: http://localhost:8404
```

### CLI

```bash
python -m tracemap analyze tracemap/samples/shop-fraud-ml-incident.json
python -m tracemap analyze jaeger-export.json --format json
python -m tracemap analyze traces.json --fail-on high          # exit 1 on high findings
```

### Input formats

Simple JSON (a list, or `{"spans": [...]}`):

```json
{"trace_id": "t1", "span_id": "2", "parent_id": "1", "service": "payments",
 "operation": "charge", "start_ms": 12.5, "duration_ms": 31.2, "status": "ERROR"}
```

or a **Jaeger** export (`{"data": [{"traceID", "spans", "processes"}]}` from the Jaeger UI/API). `error=true` or `otel.status_code=ERROR` tags mark failures.

### API

`GET /api/samples`, `GET /api/samples/{name}`, `POST /api/analyze` (raw JSON body, max 50 MB).

## Quality

pytest (critical path, articulation points, SCCs, error origin, Jaeger parsing, both samples, CLI, API) — 98 % coverage. ruff, pip-audit, Dependabot.

## Honest limits

- Only what is traced is visible: un-instrumented services, queues and databases without spans do not appear.
- Sampling changes counts, not structure; error rates from tail-sampled traces are biased upward.
- Samples are synthetic.

## Author

**Masum Ali** — Cloud & DevOps · [github.com/syedshah7214](https://github.com/syedshah7214) · MIT License
