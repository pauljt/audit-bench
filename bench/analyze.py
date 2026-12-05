"""Paired per-task analysis of judged runs.  python -m bench.analyze [--runs runs] [--seeds N]

- detection (vulnerable copy) and false-positive (fixed copy) rate per arm, tasks weighted equally
- paired per-task differences between arms with bootstrap 95% CIs (tasks resampled)
- detection and false positives against cumulative spend, from the per-round checkpoints
- results by repository size and by CWE class
- graph use (cpgql calls) and whether heavier use went with better results
- tokens and spend per cell, Joern build time per repository, Joern build failures
- how many cells the loosened "escaped the repo" check let through

Only seeds 1..N are used (--seeds), and the run stops if any (arm, variant, task) does not
have the same number of judged cells as the others, so every arm is compared on equal terms.
"""
import argparse, json, os, random, statistics as st
from collections import defaultdict
from .tasks import ROOT, load_tasks, checkout

GRID = (0.25, 0.5, 1.0, 1.5, 2.0)
VARS = ("vuln", "fixed")


def load(runs, seeds):
    rows, skipped, tasks = [], defaultdict(int), load_tasks()
    for p in sorted((ROOT / runs).rglob("result.json")):
        r = json.loads(p.read_text())
        r["_dir"] = p.parent
        r["repo_path"] = str(checkout(tasks[r["task"]], r["variant"]))
        if seeds and r["seed"] > seeds:
            skipped[f"seed>{seeds}"] += 1
        elif not r.get("valid"):
            skipped["invalid"] += 1
        elif "detected" not in r.get("judge", {}):
            skipped["unjudged"] += 1
        else:
            rows.append(r)
    return rows, dict(skipped)


def boot_ci(diffs, n=10000, seed=0):
    rng = random.Random(seed)
    means = sorted(st.mean(rng.choices(diffs, k=len(diffs))) for _ in range(n))
    return means[int(0.025 * n)], means[int(0.975 * n) - 1]


def mean(xs):
    xs = list(xs)
    return st.mean(xs) if xs else float("nan")


def cpgql(r):
    return r["tool_calls"].get("mcp__joern__cpgql", 0)


def strict_escapes(r):
    """The original (pre-restart) rule: any absolute file path outside the repo, or any
    '..' component, invalidated the cell. Re-applied to the round logs of a valid cell."""
    repo = r["repo_path"]
    hits = []
    for rd in r["rounds"]:  # only this attempt's rounds: an earlier attempt may have left more
        log = r["_dir"] / f"round{rd['round']}.jsonl"
        if not log.exists():
            continue
        for line in open(log):
            if '"tool_use"' not in line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            for c in ev.get("message", {}).get("content", []):
                if c.get("type") != "tool_use":
                    continue
                for key in ("file_path", "path", "pattern"):
                    v = str((c.get("input") or {}).get(key) or "")
                    outside = key != "pattern" and v.startswith("/") and not (
                        v == repo or v.startswith(repo + "/"))
                    if outside or ".." in v.split("/"):
                        hits.append(v)
    return hits


def escape_kind(v, repo):
    if "/.m2/" in v + "/":
        return "~/.m2 dependency lookup"
    if "/.claude/projects/" in v and "/tool-results/" in v:
        return "CLI tool-result spill file"
    p = os.path.normpath(os.path.join(repo, v))
    if p == repo or p.startswith(repo + "/"):
        return "'..' path that stays in the repo"
    return "other: " + v[:80]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--seeds", type=int, default=2, help="use seeds 1..N only")
    ap.add_argument("--exclude", nargs="*", default=[], help="drop tasks whose slug contains any of these")
    ap.add_argument("--allow-unbalanced", action="store_true", help="for testing on partial data")
    a = ap.parse_args()
    rows, skipped = load(a.runs, a.seeds)
    if a.exclude:
        rows = [r for r in rows if not any(x in r["task"] for x in a.exclude)]
        print(f"excluding tasks matching {a.exclude}")
    arms = sorted({r["arm"] for r in rows})
    tasks = sorted({r["task"] for r in rows})
    print(f"{len(rows)} valid judged cells (seeds 1..{a.seeds}); skipped {skipped}")

    cell = defaultdict(list)
    for r in rows:
        cell[(r["arm"], r["variant"], r["task"])].append(r)
    counts = {k: len(v) for k, v in cell.items()}
    expected = {(arm, v, t) for arm in arms for v in VARS for t in tasks}
    missing = sorted(expected - set(counts))
    uneven = sorted({n for n in counts.values()})
    if (missing or len(uneven) > 1) and a.allow_unbalanced:
        print(f"WARNING unbalanced ({len(missing)} groups missing, sizes {uneven}); results are not comparable")
        tasks = sorted({t for (arm, v, t) in counts if all((x, y, t) in counts for x in arms for y in VARS)})
    elif missing or len(uneven) > 1:
        print(f"UNBALANCED: missing {missing[:5]}... sizes {uneven}. Finish or judge those cells first.")
        raise SystemExit(1)
    else:
        print(f"Balanced: {len(tasks)} tasks x {len(arms)} arms x 2 copies x {uneven[0]} seeds\n")
    rows = [r for r in rows if r["task"] in tasks]
    rate = {k: mean(x["judge"]["detected"] for x in v) for k, v in cell.items()}
    part = {k: mean(x["judge"]["detected"] or x["judge"]["partial"] for x in v) for k, v in cell.items()}
    meta = {r["task"]: (r["cwe"], r["repo"]["java_bytes"]) for r in rows if r["variant"] == "vuln"}

    print("== Per arm (each task weighted equally)")
    print("detect = judged match on the vulnerable copy; false+ = judged match on the fixed copy;")
    print("+partial counts a 'partial' grade (right code path, wrong mechanism) as well.")
    print(f"{'arm':14}{'detect':>8}{'+partial':>9}{'false+':>8}{'+partial':>9}{'$/cell':>8}{'rounds':>8}{'tools':>7}{'cpgql':>7}")
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm]
        print(f"{arm:14}{mean(rate[(arm, 'vuln', t)] for t in tasks):8.2f}"
              f"{mean(part[(arm, 'vuln', t)] for t in tasks):9.2f}"
              f"{mean(rate[(arm, 'fixed', t)] for t in tasks):8.2f}"
              f"{mean(part[(arm, 'fixed', t)] for t in tasks):9.2f}"
              f"{mean(r['cost_usd'] for r in rs):8.2f}{mean(r['n_rounds'] for r in rs):8.1f}"
              f"{mean(sum(r['tool_calls'].values()) for r in rs):7.1f}{mean(cpgql(r) for r in rs):7.1f}")

    print("\n== Paired per-task differences, bootstrap 95% CI (10k resamples of the tasks)")
    for var, label in (("vuln", "detection"), ("fixed", "false positives")):
        print(f"  {label} ({var} copy):")
        for i, x in enumerate(arms):
            for y in arms[i + 1:]:
                d = [rate[(y, var, t)] - rate[(x, var, t)] for t in tasks]
                lo, hi = boot_ci(d)
                print(f"    {y:13} minus {x:13}: {mean(d):+.3f}  [{lo:+.3f}, {hi:+.3f}]  "
                      f"higher on {sum(v > 0 for v in d)}, lower on {sum(v < 0 for v in d)}, "
                      f"tied on {sum(v == 0 for v in d)} of {len(d)} tasks")

    print("\n== Share of cells with a matching finding by cumulative spend (first round it appeared)")
    for var in VARS:
        print(f"  {var} copy" + ("  (detection)" if var == "vuln" else "  (false positives)"))
        print(f"  {'arm':14}" + "".join(f"{'<=$' + str(g):>8}" for g in GRID) + f"{'final':>8}")
        for arm in arms:
            rs = [r for r in rows if r["arm"] == arm and r["variant"] == var]
            first = [r["judge"].get("first_detection_cost_usd") for r in rs]
            print(f"  {arm:14}" + "".join(
                f"{sum(c is not None and c <= g for c in first) / len(rs):8.2f}" for g in GRID)
                + f"{mean(r['judge']['detected'] for r in rs):8.2f}")
        print("  (cells only: not task-weighted. 'final' can exceed the $2 column when a match was")
        print("   first seen in a round whose checkpoint is missing; see first_detection_cost_usd.)")

    order = sorted(tasks, key=lambda t: meta[t][1])
    k = len(order)
    thirds = [order[:k // 3], order[k // 3:2 * k // 3], order[2 * k // 3:]]
    print("\n== By repository size (Java bytes, vulnerable copy; tasks in thirds)")
    print(f"  {'arm':14}" + "".join(f"{lab + ' ' + str(round(meta[g[0]][1] / 1e6, 1)) + '-' + str(round(meta[g[-1]][1] / 1e6, 1)) + 'MB':>26}"
                                    for lab, g in zip(("small", "medium", "large"), thirds)))
    for arm in arms:
        print(f"  {arm:14}" + "".join(
            f"{'det %.2f  fp %.2f  n=%d' % (mean(rate[(arm, 'vuln', t)] for t in g), mean(rate[(arm, 'fixed', t)] for t in g), len(g)):>26}"
            for g in thirds))

    cwes = sorted({meta[t][0] for t in tasks})
    print("\n== By CWE class")
    print(f"  {'arm':14}" + "".join(f"{c + ' (n=' + str(sum(meta[t][0] == c for t in tasks)) + ')':>22}" for c in cwes))
    for arm in arms:
        print(f"  {arm:14}" + "".join(
            f"{'det %.2f  fp %.2f' % (mean(rate[(arm, 'vuln', t)] for t in tasks if meta[t][0] == c), mean(rate[(arm, 'fixed', t)] for t in tasks if meta[t][0] == c)):>22}"
            for c in cwes))

    print("\n== Graph use (cpgql calls per cell)")
    for arm in [x for x in arms if x.startswith("joern")]:
        rs = [r for r in rows if r["arm"] == arm]
        q = sorted(cpgql(r) for r in rs)
        print(f"  {arm:13} mean {mean(q):.1f}  median {st.median(q):g}  max {max(q)}  "
              f"zero-call cells {sum(x == 0 for x in q)}/{len(q)}  "
              f"cpgql share of all tool calls {sum(q) / sum(sum(r['tool_calls'].values()) for r in rs):.1%}")
        for var in VARS:
            buckets = defaultdict(list)
            for r in rs:
                if r["variant"] == var:
                    n = cpgql(r)
                    buckets["0" if n == 0 else "1-2" if n <= 2 else "3-5" if n <= 5 else "6+"].append(r["judge"]["detected"])
            print(f"    {var:5} match rate by calls: " + "  ".join(
                f"{b}: {mean(buckets[b]):.2f} (n={len(buckets[b])})" for b in ("0", "1-2", "3-5", "6+") if buckets[b]))
        # Within a task the two seeds differ only by chance, so comparing the seed that used the
        # graph more with the one that used it less removes the task-difficulty confound.
        more = less = same = 0
        for t in tasks:
            a_, b_ = sorted(cell[(arm, "vuln", t)], key=cpgql)[:1] + sorted(cell[(arm, "vuln", t)], key=cpgql)[-1:]
            if cpgql(a_) == cpgql(b_):
                continue
            da, db = a_["judge"]["detected"], b_["judge"]["detected"]
            more += db and not da
            less += da and not db
            same += da == db
        print(f"    within-task, vulnerable copy (seed with more cpgql calls vs fewer): "
              f"more-calls seed only detected {more}, fewer-calls seed only {less}, same outcome {same}")

    print("\n== Tokens and spend per cell")
    print(f"  {'arm':14}{'variant':8}{'$ mean':>8}{'$ med':>8}{'out k':>8}{'in k':>8}{'cw k':>8}{'cr M':>8}{'turns':>7}{'wall m':>8}{'idle stop':>10}")
    for arm in arms:
        for var in VARS:
            rs = [r for r in rows if r["arm"] == arm and r["variant"] == var]
            tk = lambda f: mean(r["tokens"][f] for r in rs)
            print(f"  {arm:14}{var:8}{mean(r['cost_usd'] for r in rs):8.2f}{st.median(r['cost_usd'] for r in rs):8.2f}"
                  f"{tk('output') / 1e3:8.1f}{tk('input') / 1e3:8.1f}{tk('cache_write') / 1e3:8.1f}{tk('cache_read') / 1e6:8.2f}"
                  f"{mean(r['turns'] for r in rs):7.0f}{mean(r['wall_s'] for r in rs) / 60:8.1f}"
                  f"{sum(r['stop'] == 'idle' for r in rs):>6}/{len(rs)}")
    tot = sum(r["cost_usd"] for r in rows)
    jt = sum(g.get("cost_usd") or 0 for r in rows for g in r["judge"].get("grades", []))
    print(f"  total notional spend: cells ${tot:.2f}, judge ${jt:.2f} "
          f"({sum(len(r['judge'].get('grades', [])) for r in rows)} findings graded)")

    pb = json.loads((ROOT / "work/prebuild.json").read_text())
    print("\n== Joern graph build per repository (javasrc frontend, 10 GB heap, 60 min limit)")
    print(f"  {'task':46}{'copy':6}{'Java MB':>8}{'files':>7}{'build s':>9}{'CPG MB':>8}  status")
    in_pilot = set(tasks)
    for key in sorted(pb, key=lambda k: -(pb[k].get("repo") or {}).get("java_bytes", 0)):
        slug, var = key.split("|")
        e = pb[key]
        rp = e.get("repo") or {}
        if "cpg" in e:
            status = "ok" + ("" if slug in in_pilot else " (task not in pilot)")
            secs, mb = e["cpg"]["seconds"], e["cpg"]["bytes"] / 1e6
        else:
            err = e.get("cpg_error", "")
            status = ("FAILED: timed out" if "timed out" in err else "skipped (vuln copy failed)"
                      if err.startswith("skipped") else "FAILED: crashed (data-flow pass)")
            secs, mb = e.get("cpg_fail_s"), None
        print(f"  {slug[:46]:46}{var:6}{rp.get('java_bytes', 0) / 1e6:8.1f}{rp.get('java_files', 0):7}"
              f"{secs if secs is not None else '':>9}{'' if mb is None else round(mb, 1):>8}  {status}")

    print("\n== Cells the loosened 'escaped the repo' rule let through")
    print("   (re-applying the original rule to the round logs of every cell analysed here)")
    by_kind, flagged = defaultdict(int), []
    for r in rows:
        hits = strict_escapes(r)
        if hits:
            flagged.append(r)
            for kind in {escape_kind(v, r["repo_path"]) for v in hits}:
                by_kind[kind] += 1
    print(f"  {len(flagged)} of {len(rows)} cells would have been invalid under the original rule")
    for kind, n in sorted(by_kind.items(), key=lambda x: -x[1]):
        print(f"    {n:4} cells: {kind}")
    for arm in arms:
        f = [r for r in flagged if r["arm"] == arm]
        print(f"    {arm:13} {len(f)} cells; detected {sum(r['judge']['detected'] for r in f if r['variant'] == 'vuln')}"
              f"/{sum(r['variant'] == 'vuln' for r in f)} vuln, fp {sum(r['judge']['detected'] for r in f if r['variant'] == 'fixed')}"
              f"/{sum(r['variant'] == 'fixed' for r in f)} fixed")

    print("\n== Per task: matches / cells (vulnerable), false positives / cells (fixed)")
    for t in order:
        line = f"  {t[:44]:44} {meta[t][0]} {meta[t][1] / 1e6:6.1f}MB "
        for arm in arms:
            v, f = cell[(arm, "vuln", t)], cell[(arm, "fixed", t)]
            line += f"| {arm} {sum(x['judge']['detected'] for x in v)}/{len(v)} fp {sum(x['judge']['detected'] for x in f)}/{len(f)} "
        print(line)


if __name__ == "__main__":
    main()
