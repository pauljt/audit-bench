"""Check out both variants of the pilot tasks and build their CPGs, before any model spend.

  python -m bench.prebuild            # writes work/prebuild.json

Local compute only. A task whose graph cannot be built within the fixed recipe limits is
reported, not silently dropped.
"""
import json, threading, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from .tasks import ROOT, load_tasks, checkout, repo_stats
from .arms import build_joern_cpg


def main():
    tasks = load_tasks()
    slugs = [t["slug"] for t in json.loads((ROOT / "bench/pilot_tasks.json").read_text())["tasks"]]
    cells = [(s, v) for s in slugs for v in ("vuln", "fixed")]

    def co(cell):
        try:
            return str(checkout(tasks[cell[0]], cell[1]))
        except Exception as e:
            return f"ERROR {type(e).__name__}: {str(getattr(e, 'stderr', e))[-300:]}"
    with ThreadPoolExecutor(6) as ex:
        paths = list(ex.map(co, cells))
    done = ROOT / "work" / "prebuild.json"
    out = json.loads(done.read_text()) if done.exists() else {}
    lock = threading.Lock()

    def build(slug):  # vulnerable copy first; if its graph fails, the fixed twin is skipped
        for variant in ("vuln", "fixed"):
            key, path = f"{slug}|{variant}", paths[cells.index((slug, variant))]
            if key in out:  # outcome already known, including a failed build
                continue
            row = {"path": path}
            if "cpg_error" in out.get(f"{slug}|vuln", {}):
                row["cpg_error"] = "skipped: the build of the vulnerable copy already failed"
            elif path.startswith("ERROR"):
                row["checkout_error"] = path
            else:
                row["repo"] = repo_stats(Path(path))
                t0 = time.time()
                try:
                    row["cpg"] = {k: v for k, v in build_joern_cpg(Path(path)).items() if k != "cpg"}
                except Exception as e:
                    row["cpg_error"] = str(e)[-600:]
                    row["cpg_fail_s"] = round(time.time() - t0)
            with lock:
                out[key] = row
                done.write_text(json.dumps(out, indent=1))
            print(slug[:48], variant, {k: v for k, v in row.items() if k != "path"}, flush=True)

    with ThreadPoolExecutor(2) as ex:  # two 10 GB builds at a time
        list(ex.map(build, slugs))


if __name__ == "__main__":
    main()
