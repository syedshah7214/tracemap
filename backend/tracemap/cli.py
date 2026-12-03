"""TraceMap command line.

    python -m tracemap analyze traces.json
    python -m tracemap analyze jaeger-export.json --format json
    python -m tracemap analyze traces.json --fail-on high      # gate in CI

Exit codes: 0 = ok, 1 = findings at/above --fail-on, 2 = invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .graph import TraceError, analyze

RANK = {"high": 0, "medium": 1, "low": 2}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tracemap", description="Service dependency risks from distributed traces")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyse spans (simple JSON or Jaeger export)")
    a.add_argument("file")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--fail-on", choices=["high", "medium", "never"], default="never")
    args = p.parse_args(argv)
    try:
        path = Path(args.file)
        if path.stat().st_size > 200_000_000:
            raise TraceError("file is larger than 200 MB")
        r = analyze(path.read_text(encoding="utf-8"))
    except (OSError, TraceError) as exc:
        print(f"tracemap: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(r, indent=2))
    else:
        s = r["summary"]
        print(
            f"TraceMap: {r['traces']:,} traces · {r['spans']:,} spans · {s['services']} services · {s['edges']} edges · "
            f"p95 {s['trace_p95_ms']} ms · {s['trace_error_rate']:.1%} traces with errors"
        )
        for f in r["findings"]:
            print(f"  [{f['severity'].upper():6}] {f['kind']:<18} {f['service'] or '':<22} {f['detail']}")
        print("\n  Critical-path share:")
        for svc in sorted(r["services"], key=lambda x: -x["critical_path_share"])[:5]:
            print(f"    {svc['name']:<20} {svc['critical_path_share']:>6.1%}   p95 {svc['p95_ms']} ms")
    if args.fail_on == "never":
        return 0
    return 1 if any(RANK[f["severity"]] <= RANK[args.fail_on] for f in r["findings"]) else 0
