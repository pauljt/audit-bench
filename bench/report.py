"""Aggregate runs/**/result.json into a per-arm table.  python -m bench.report"""
import json, statistics as st
from collections import defaultdict
from .tasks import ROOT


def main():
    rows = [json.loads(p.read_text()) for p in (ROOT / "runs").rglob("result.json")]
    bad = [r for r in rows if not r.get("valid")]
    rows = [r for r in rows if r.get("valid")]
    print(f"{len(bad)} invalid cells excluded (re-run them before comparing arms)")
    by = defaultdict(list)
    for r in rows:
        by[(r["arm"], r["variant"])].append(r)
    print(f"{'arm':10}{'variant':8}{'cells':>6}{'tasks':>6}{'method':>8}{'file':>7}"
          f"{'findings':>9}{'out_tok':>9}{'in+cache':>10}{'cost$':>8}{'turns':>7}")
    for (arm, var), rs in sorted(by.items()):
        tot_in = [sum(v or 0 for k, v in r["tokens"].items() if k != "output") for r in rs]
        m = lambda xs: st.mean([x or 0 for x in xs])
        print(f"{arm:10}{var:8}{len(rs):6}{len({r['task'] for r in rs}):6}"
              f"{m([r['score']['method_hit'] for r in rs]):8.2f}"
              f"{m([r['score']['file_hit'] for r in rs]):7.2f}"
              f"{m([r['score']['n_findings'] for r in rs]):9.1f}"
              f"{m([r['tokens']['output'] for r in rs]):9.0f}{m(tot_in):10.0f}"
              f"{m([r['cost_usd'] for r in rs]):8.2f}{m([r['turns'] for r in rs]):7.1f}")
    print("\nOn variant=vuln, method/file = detection rate. On variant=fixed, they are the "
          "false-positive rate at the ground-truth location.")


if __name__ == "__main__":
    main()
