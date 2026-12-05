"""Replace pilot tasks whose graph could not be built, by the declared rule: the next unused
task down in the same class by size, among tasks the control never solved. Repeats until
every pilot task has both graphs or a class runs out.

  python -m bench.substitute
"""
import json, subprocess, sys
from .tasks import ROOT


def main():
    full = json.loads((ROOT / "bench/pilot_tasks_unfiltered.json").read_text())
    ctl = json.loads((ROOT / "bench/control_summary.json").read_text())
    pool = {s: v for s, v in full["pool"].items() if ctl[s] == "never"}
    while True:
        subprocess.run([sys.executable, "-m", "bench.prebuild"], cwd=ROOT, check=True)
        pre = json.loads((ROOT / "work/prebuild.json").read_text())
        d = json.loads((ROOT / "bench/pilot_tasks.json").read_text())
        failed = {s for s in {k.split("|")[0] for k in pre}
                  if any("cpg" not in pre.get(f"{s}|{v}", {}) for v in ("vuln", "fixed"))}
        bad = [t["slug"] for t in d["tasks"] if t["slug"] in failed]
        if not bad:
            return
        for slug in bad:
            cwe = pool[slug]["cwe"]
            ranked = sorted((s for s in pool if pool[s]["cwe"] == cwe),
                            key=lambda s: (-pool[s]["java_bytes_head"], s))
            used = {t["slug"] for t in d["tasks"]} | failed | {x["dropped"] for x in d.get("substitutions", [])}
            nxt = next((s for s in ranked[ranked.index(slug) + 1:] if s not in used), None)
            err = next(pre[f"{slug}|{v}"].get("cpg_error", "") for v in ("vuln", "fixed")
                       if "cpg" not in pre[f"{slug}|{v}"])
            reason = ("Joern graph build timed out" if "timed out" in err else
                      "Joern graph build crashed (data-flow pass)")
            d.setdefault("substitutions", []).append(
                {"dropped": slug, "reason": reason, "replacement": nxt,
                 "rule": "next unused task down in the same class by size"})
            d["tasks"] = [({"slug": nxt, **pool[nxt]} if t["slug"] == slug else t)
                          for t in d["tasks"] if not (t["slug"] == slug and nxt is None)]
            print("SUBSTITUTE", slug, "->", nxt, flush=True)
        (ROOT / "bench/pilot_tasks.json").write_text(json.dumps(d, indent=1))


if __name__ == "__main__":
    main()
