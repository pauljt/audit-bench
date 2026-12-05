"""Aggregate runs/**/result.json into a per-arm table.  python -m bench.report"""
import argparse, json, statistics as st
from collections import defaultdict
from .tasks import ROOT


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=None, help="report seeds 1..N only")
    a = ap.parse_args()
    rows = [json.loads(p.read_text()) for p in (ROOT / "runs").rglob("result.json")]
    rows = [r for r in rows if not a.seeds or r["seed"] <= a.seeds]
    bad = [r for r in rows if not r.get("valid")]
    rows = [r for r in rows if r.get("valid")]
    unjudged = [r for r in rows if "detected" not in r.get("judge", {})]
    print(f"{len(rows)} valid cells; {len(bad)} invalid excluded (re-run them); "
          f"{len(unjudged)} not judged yet (python -m bench.judge)\n")
    by = defaultdict(list)
    for r in rows:
        by[(r["arm"], r["variant"])].append(r)
    m = lambda xs: st.mean([x or 0 for x in xs]) if xs else float("nan")
    print(f"{'arm':14}{'variant':8}{'cells':>6}{'tasks':>6}{'judged':>8}{'loc_hit':>8}"
          f"{'findings':>9}{'$/cell':>8}{'$1st_hit':>9}{'out_tok':>9}{'in_tok':>10}"
          f"{'turns':>7}{'build_s':>8}  tool calls / cell")
    for (arm, var), rs in sorted(by.items()):
        jd = [r["judge"]["detected"] for r in rs if "detected" in r.get("judge", {})]
        first = [r["judge"]["first_detection_cost_usd"] for r in rs
                 if r.get("judge", {}).get("first_detection_cost_usd") is not None]
        tot_in = [sum(v or 0 for k, v in r["tokens"].items() if k != "output") for r in rs]
        calls = defaultdict(float)
        for r in rs:
            for k, v in r["tool_calls"].items():
                calls[k.replace("mcp__", "")] += v / len(rs)
        print(f"{arm:14}{var:8}{len(rs):6}{len({r['task'] for r in rs}):6}"
              f"{m(jd):8.2f}{m([r['score']['file_hit'] for r in rs]):8.2f}"
              f"{m([r['score']['n_findings'] for r in rs]):9.1f}{m([r['cost_usd'] for r in rs]):8.2f}"
              f"{m(first):9.2f}{m([r['tokens']['output'] for r in rs]):9.0f}{m(tot_in):10.0f}"
              f"{m([r['turns'] for r in rs]):7.1f}{m([r['prepare'].get('seconds') for r in rs]):8.1f}  "
              + " ".join(f"{k}={v:.1f}" for k, v in sorted(calls.items())))
    print("\njudged   = share of cells where the judge says a finding identifies the known CVE."
          "\n           variant=vuln: detection rate. variant=fixed: false-positive rate."
          "\nloc_hit  = a finding names a file the maintainers patched (strict lower bound)."
          "\n$1st_hit = mean spend when the matching finding first appeared (detected cells only)."
          "\nin_tok   = input + cache write + cache read tokens.")


if __name__ == "__main__":
    main()
