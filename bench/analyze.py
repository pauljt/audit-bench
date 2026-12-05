"""Paired per-task analysis of judged runs.  python -m bench.analyze [--runs runs]

- detection (vulnerable copy) and false-positive (fixed copy) rate per arm, tasks weighted equally
- paired per-task differences between arms with bootstrap CIs (tasks resampled)
- detection against spend, from the per-round checkpoints
- detection by repository size
- how much the graph tool was used
"""
import argparse, json, random, statistics as st
from collections import defaultdict
from .tasks import ROOT

GRID = (0.25, 0.5, 1.0, 1.5, 2.0)


def load(runs):
    rows, skipped = [], defaultdict(int)
    for p in (ROOT / runs).rglob("result.json"):
        r = json.loads(p.read_text())
        if not r.get("valid"):
            skipped["invalid"] += 1
        elif "detected" not in r.get("judge", {}):
            skipped["unjudged"] += 1
        else:
            rows.append(r)
    return rows, dict(skipped)


def boot_ci(diffs, n=10000, seed=0):
    rng = random.Random(seed)
    means = sorted(st.mean(rng.choices(diffs, k=len(diffs))) for _ in range(n))
    return means[int(0.025 * n)], means[int(0.975 * n)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="runs")
    a = ap.parse_args()
    rows, skipped = load(a.runs)
    arms = sorted({r["arm"] for r in rows})
    print(f"{len(rows)} valid judged cells; skipped {skipped}\n")

    # per (arm, variant, task): share of seeds detected
    cell = defaultdict(list)
    for r in rows:
        cell[(r["arm"], r["variant"], r["task"])].append(r)
    rate = {k: st.mean(x["judge"]["detected"] for x in v) for k, v in cell.items()}
    tasks = sorted({r["task"] for r in rows})

    print("Per arm (each task weighted equally; n = tasks with data)")
    print(f"{'arm':14}{'detect':>8}{'n':>4}{'false+':>8}{'n':>4}{'$/cell':>8}{'rounds':>8}{'tools':>7}{'cpgql':>7}{'0-cpgql cells':>15}")
    for arm in arms:
        dv = [rate[(arm, "vuln", t)] for t in tasks if (arm, "vuln", t) in rate]
        df = [rate[(arm, "fixed", t)] for t in tasks if (arm, "fixed", t) in rate]
        rs = [r for r in rows if r["arm"] == arm]
        q = [r["tool_calls"].get("mcp__joern__cpgql", 0) for r in rs]
        print(f"{arm:14}{st.mean(dv) if dv else float('nan'):8.2f}{len(dv):4}"
              f"{st.mean(df) if df else float('nan'):8.2f}{len(df):4}"
              f"{st.mean(r['cost_usd'] for r in rs):8.2f}{st.mean(r['n_rounds'] for r in rs):8.1f}"
              f"{st.mean(sum(r['tool_calls'].values()) for r in rs):7.1f}{st.mean(q):7.1f}"
              f"{sum(x == 0 for x in q) / len(q):15.2f}")

    print("\nPaired differences in detection rate (vulnerable copy), per task, bootstrap 95% CI")
    for i, x in enumerate(arms):
        for y in arms[i + 1:]:
            both = [t for t in tasks if (x, "vuln", t) in rate and (y, "vuln", t) in rate]
            if len(both) < 2:
                continue
            d = [rate[(y, "vuln", t)] - rate[(x, "vuln", t)] for t in both]
            lo, hi = boot_ci(d)
            print(f"  {y} minus {x}: {st.mean(d):+.2f}  [{lo:+.2f}, {hi:+.2f}]  tasks={len(both)} "
                  f"(better on {sum(v > 0 for v in d)}, worse on {sum(v < 0 for v in d)})")

    print("\nShare of vulnerable-copy cells with a matching finding by cumulative spend")
    print(f"{'arm':14}" + "".join(f"{'$' + str(g):>8}" for g in GRID))
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm and r["variant"] == "vuln"]
        if rs:
            first = [r["judge"].get("first_detection_cost_usd") for r in rs]
            print(f"{arm:14}" + "".join(
                f"{sum(c is not None and c <= g for c in first) / len(rs):8.2f}" for g in GRID))

    print("\nDetection by repository size (vulnerable copy; tasks split into thirds by Java bytes)")
    size = {r["task"]: r["repo"]["java_bytes"] for r in rows if r["variant"] == "vuln"}
    order = sorted(size, key=size.get)
    thirds = [order[:len(order) // 3], order[len(order) // 3:2 * len(order) // 3], order[2 * len(order) // 3:]]
    print(f"{'arm':14}" + "".join(f"{lab:>22}" for lab in ("small", "medium", "large")))
    print(f"{'':14}" + "".join(f"{(str(round(size[g[0]] / 1e6, 1)) + '-' + str(round(size[g[-1]] / 1e6, 1)) + ' MB') if g else '':>22}" for g in thirds))
    for arm in arms:
        out = []
        for g in thirds:
            v = [rate[(arm, "vuln", t)] for t in g if (arm, "vuln", t) in rate]
            out.append(f"{st.mean(v):.2f} (n={len(v)})" if v else "-")
        print(f"{arm:14}" + "".join(f"{o:>22}" for o in out))

    print("\nPer task: seeds detected / seeds run (vulnerable), then false positives (fixed)")
    for t in order:
        line = f"  {t[:44]:44} {size[t] / 1e6:6.1f} MB "
        for arm in arms:
            v, f = cell.get((arm, "vuln", t), []), cell.get((arm, "fixed", t), [])
            line += f" {arm}: {sum(x['judge']['detected'] for x in v)}/{len(v)} fp {sum(x['judge']['detected'] for x in f)}/{len(f)} |"
        print(line)


if __name__ == "__main__":
    main()
