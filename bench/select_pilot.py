"""Choose the pilot tasks by a fixed rule, before any pilot cell is run.

  python -m bench.select_pilot        # writes bench/pilot_tasks.json

Pool: tasks with ground truth, whose "fixed" checkout provably contains the whole fix
(single fix commit, or the last listed commit descends from all the others).
Rule: one task per repository (the first slug alphabetically); per CWE class, sort by the
repository's Java bytes (GitHub languages API, a proxy known before checkout) descending
and take picks evenly spaced over the largest 70%, always including the largest (if a
rank is already taken, the next one down).
"""
import json, subprocess
from .tasks import ROOT, load_tasks

QUOTA = {"CWE-022": 5, "CWE-079": 4, "CWE-094": 3, "CWE-078": 3}
TOP_SHARE = 0.7


def gh(path, q):
    p = subprocess.run(["gh", "api", path, "-q", q], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def main():
    tasks, pool, excluded = load_tasks(), {}, {}
    for slug, t in sorted(tasks.items()):
        repo = t.url.rstrip("/").split("github.com/")[1].removesuffix(".git")
        if not t.truth:
            excluded[slug] = "no ground truth"; continue
        last = t.fix_commits[-1]
        if any(gh(f"repos/{repo}/compare/{c}...{last}", ".status") not in ("ahead", "identical")
               for c in t.fix_commits[:-1]):
            excluded[slug] = "last fix commit does not contain the other fix commits"; continue
        if repo in {v["repo"] for v in pool.values()}:
            excluded[slug] = "another task from the same repository is already in the pool"; continue
        java = gh(f"repos/{repo}/languages", ".Java")
        if not java:
            excluded[slug] = "repository size unavailable"; continue
        pool[slug] = {"repo": repo, "cwe": t.cwe, "java_bytes_head": int(java)}
    picks = []
    for cwe, n in QUOTA.items():
        ranked = sorted((s for s in pool if pool[s]["cwe"] == cwe),
                        key=lambda s: (-pool[s]["java_bytes_head"], s))
        for k in range(n):
            i = int(k * TOP_SHARE * len(ranked) / n)
            while ranked[i] in picks:  # small classes: take the next one down, never a repeat
                i += 1
            picks.append(ranked[i])
    out = {"rule": __doc__, "quota": QUOTA, "top_share": TOP_SHARE,
           "pool_size": len(pool), "tasks": [{"slug": s, **pool[s]} for s in picks],
           "pool": pool, "excluded": excluded}
    (ROOT / "bench" / "pilot_tasks.json").write_text(json.dumps(out, indent=1))
    import collections
    print("pool", len(pool), dict(collections.Counter(v["cwe"] for v in pool.values())),
          "excluded", dict(collections.Counter(excluded.values())))
    for s in picks:
        print(f"{pool[s]['cwe']}  {pool[s]['java_bytes_head']/1e6:8.1f} MB  {s}")


if __name__ == "__main__":
    main()
