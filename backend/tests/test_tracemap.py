import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tracemap.api import app
from tracemap.cli import main
from tracemap.graph import Span, TraceError, _articulation_points, _sccs, analyze, critical_path, parse

SAMPLES = Path(__file__).resolve().parents[1] / "tracemap" / "samples"


def sp(tid, sid, parent, svc, start, dur, status="OK"):
    return {
        "trace_id": tid,
        "span_id": sid,
        "parent_id": parent,
        "service": svc,
        "start_ms": start,
        "duration_ms": dur,
        "status": status,
    }


def test_critical_path_follows_the_blocking_child():
    root = Span("t", "1", None, "a", "", 0, 100, False)
    fast = Span("t", "2", "1", "b", "", 5, 10, False)
    slow = Span("t", "3", "1", "c", "", 5, 90, False)
    root.children = [fast, slow]
    assert [s.service for s in critical_path(root)] == ["a", "c"]


def test_articulation_points_and_cycles():
    adj = {"a": {"b"}, "b": {"a", "c"}, "c": {"b"}}
    assert _articulation_points(list(adj), adj) == {"b"}
    out = {"a": {"b"}, "b": {"c"}, "c": {"b"}, "d": set()}
    assert _sccs(list(out), out) == [["b", "c"]]


def test_small_graph_analysis():
    spans = []
    for t in range(20):
        err = "ERROR" if t < 5 else "OK"
        spans += [
            sp(f"t{t}", "1", None, "web", 0, 50, err),
            sp(f"t{t}", "2", "1", "api", 1, 45, err),
            sp(f"t{t}", "3", "2", "db", 2, 40, err),
        ]
    r = analyze(json.dumps(spans))
    assert r["traces"] == 20 and r["summary"]["services"] == 3
    kinds = {(f["kind"], f["service"]) for f in r["findings"]}
    assert ("SPOF", "api") in kinds and ("ERROR_ORIGIN", "db") in kinds
    db = next(s for s in r["services"] if s["name"] == "db")
    assert db["dependents"] == ["api", "web"] and db["critical_path_share"] > 0.7


def test_jaeger_format():
    doc = {
        "data": [
            {
                "traceID": "x",
                "processes": {"p1": {"serviceName": "front"}, "p2": {"serviceName": "back"}},
                "spans": [
                    {
                        "traceID": "x",
                        "spanID": "a",
                        "processID": "p1",
                        "operationName": "GET",
                        "startTime": 0,
                        "duration": 9000,
                        "references": [],
                        "tags": [],
                    },
                    {
                        "traceID": "x",
                        "spanID": "b",
                        "processID": "p2",
                        "operationName": "q",
                        "startTime": 1000,
                        "duration": 5000,
                        "references": [{"refType": "CHILD_OF", "spanID": "a"}],
                        "tags": [{"key": "error", "value": True}],
                    },
                ],
            }
        ]
    }
    spans = parse(json.dumps(doc))
    assert [s.service for s in spans] == ["front", "back"] and spans[1].error and spans[0].duration == 9
    r = analyze(json.dumps(doc))
    assert r["edges"][0]["from"] == "front" and r["edges"][0]["error_rate"] == 1


@pytest.mark.parametrize(
    "bad", ["{", "[]", '{"x": 1}', '[{"trace_id": "a"}]', json.dumps([sp("a", "1", None, "s", 0, -5)])]
)
def test_parse_errors(bad):
    with pytest.raises(TraceError):
        analyze(bad)


def test_incident_sample():
    r = analyze((SAMPLES / "shop-fraud-ml-incident.json").read_text())
    kinds = {(f["kind"], f["service"]) for f in r["findings"]}
    assert ("ERROR_ORIGIN", "fraud-ml") in kinds and ("LATENCY_HOTSPOT", "fraud-ml") in kinds
    assert ("CYCLE", "inventory ↔ pricing") in kinds
    assert any(k == "SHARED_DEPENDENCY" and s == "config-service" for k, s in kinds)
    normal = analyze((SAMPLES / "shop-normal.json").read_text())
    assert not any(f["kind"] == "ERROR_ORIGIN" for f in normal["findings"])
    assert r["summary"]["trace_p95_ms"] > 2 * normal["summary"]["trace_p95_ms"]


def test_cli(capsys, tmp_path):
    assert main(["analyze", str(SAMPLES / "shop-normal.json")]) == 0
    assert "Critical-path share" in capsys.readouterr().out
    assert main(["analyze", str(SAMPLES / "shop-normal.json"), "--fail-on", "high"]) == 1
    assert main(["analyze", str(SAMPLES / "shop-normal.json"), "--format", "json"]) == 0
    bad = tmp_path / "b.json"
    bad.write_text("nope")
    assert main(["analyze", str(bad)]) == 2


def test_api():
    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    assert set(c.get("/api/samples").json()) == {"shop-normal", "shop-fraud-ml-incident"}
    assert c.get("/api/samples/shop-normal").json()["summary"]["services"] == 13
    assert c.get("/api/samples/nope").status_code == 404
    ok = c.post("/api/analyze", content=json.dumps([sp("t", "1", None, "a", 0, 5)]))
    assert ok.status_code == 200 and ok.json()["traces"] == 1
    assert c.post("/api/analyze", content=b"not json").status_code == 422
    assert c.post("/api/analyze", content=b"x" * 51_000_000).status_code == 413
    assert "TraceMap" in c.get("/").text
