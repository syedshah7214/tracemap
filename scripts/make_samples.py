"""Generate synthetic traces for a small e-commerce system (seeded).

Topology (deliberately with problems to find):
  web → api-gateway → auth, config-service (everyone reads config: shared dependency)
  api-gateway → catalog → pricing ↔ inventory (cycle)
  api-gateway → cart → inventory
  api-gateway → checkout → payments → fraud-ml (slow + failing), shipping, notifications
"""

import json
import random
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "backend" / "tracemap" / "samples"
r = random.Random(11)


def build(trace_id, incident):
    spans = []
    ctr = [0]

    def span(service, op, parent, start, base, fail=0.0):
        ctr[0] += 1
        sid = f"{trace_id}-{ctr[0]}"
        dur = max(0.3, r.lognormvariate(0, 0.25) * base)
        s = {"trace_id": trace_id, "span_id": sid, "parent_id": parent, "service": service, "operation": op,
             "start_ms": round(start, 3), "duration_ms": round(dur, 3), "status": "ERROR" if r.random() < fail else "OK"}
        spans.append(s)
        return s

    def call(service, op, parent, start, base, fail=0.0, children=()):
        s = span(service, op, parent["span_id"] if parent else None, start, base, fail)
        t = start + 0.4
        for kid in children:
            k = kid(s, t)
            t = k["start_ms"] + k["duration_ms"] + 0.2
        s["duration_ms"] = round(max(s["duration_ms"], t - start + 0.3), 3)
        if any(x["status"] == "ERROR" and x["parent_id"] == s["span_id"] for x in spans) and r.random() < 0.9:
            s["status"] = "ERROR"
        return s

    cfg = lambda p, t: call("config-service", "GET /config", p, t, 2)  # noqa: E731
    auth = lambda p, t: call("auth", "verify-token", p, t, 4, children=[cfg])  # noqa: E731
    inv_leaf = lambda p, t: call("inventory", "reserve", p, t, 9, children=[cfg])  # noqa: E731
    pricing = lambda p, t: call("pricing", "quote", p, t, 6, children=[inv_leaf if r.random() < 0.5 else cfg])  # noqa: E731
    inventory = lambda p, t: call("inventory", "stock", p, t, 8, children=[lambda pp, tt: call("pricing", "base-price", pp, tt, 3, children=[cfg])])  # noqa: E731
    catalog = lambda p, t: call("catalog", "GET /products", p, t, 15, children=[pricing, inventory])  # noqa: E731
    cart = lambda p, t: call("cart", "POST /cart", p, t, 10, children=[inv_leaf, cfg])  # noqa: E731
    fraud = lambda p, t: call("fraud-ml", "score", p, t, 180 if incident else 35, fail=0.18 if incident else 0.002)  # noqa: E731
    payments = lambda p, t: call("payments", "charge", p, t, 25, children=[fraud, cfg])  # noqa: E731
    checkout = lambda p, t: call("checkout", "POST /checkout", p, t, 12, children=[auth, cart, payments, lambda pp, tt: call("shipping", "rates", pp, tt, 20, children=[cfg]), lambda pp, tt: call("notifications", "email", pp, tt, 8)])  # noqa: E731
    route = r.random()
    target = catalog if route < 0.55 else cart if route < 0.75 else checkout
    gw = lambda p, t: call("api-gateway", "route", p, t, 3, children=[auth, target])  # noqa: E731
    call("web", "GET /", None, 0, 5, children=[gw])
    return spans


for name, incident, n in [("shop-normal", False, 1200), ("shop-fraud-ml-incident", True, 1200)]:
    spans = [s for i in range(n) for s in build(f"{'n' if not incident else 'i'}{i:05d}", incident)]
    (OUT / f"{name}.json").write_text(json.dumps({"spans": spans}, separators=(",", ":")), encoding="utf-8")
    print(name, len(spans), "spans")
