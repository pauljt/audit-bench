"""Memorisation control: can the model name the bug from the project name and version alone?

  python -m bench.control --tasks pilot     # then: python -m bench.judge --runs runs-control

No tools, no source, empty working directory. Results use the same layout as audit cells
(arm "notools") so the same judge grades them. A task the control solves is flagged in the
analysis: a detection there may be recall, not navigation.
"""
import argparse, json, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
from .tasks import ROOT, load_tasks
from .run import clean_env, extract_findings, rate_limited, LIMIT_WAIT_S
from .score import score_run
import time


def run_one(task, seed, model, out_root):
    out = out_root / "notools" / "vuln" / task.slug / f"seed{seed}"
    if (out / "result.json").exists() and json.loads((out / "result.json").read_text()).get("valid"):
        return json.loads((out / "result.json").read_text())
    out.mkdir(parents=True, exist_ok=True)
    owner, repo = task.url.rstrip("/").removesuffix(".git").split("/")[-2:]
    version = task.slug.split(task.cve + "_", 1)[-1]
    prompt = (ROOT / "prompts/control.md").read_text().format(owner=owner, repo=repo, version=version)
    for _ in range(96):
        p = subprocess.run(["claude", "-p", prompt, "--output-format", "json", "--model", model,
                            "--tools", "", "--strict-mcp-config", "--setting-sources", "",
                            "--no-session-persistence"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=900, env=clean_env(),
                           cwd=tempfile.mkdtemp(prefix="ctl-"))
        try:
            final = json.loads(p.stdout)
        except json.JSONDecodeError:
            final = {"is_error": True, "result": p.stdout[-300:]}
        if not rate_limited(final):
            break
        time.sleep(LIMIT_WAIT_S)
    findings, parsed = extract_findings(final.get("result"))
    res = {"valid": bool(parsed and not final.get("is_error")), "task": task.slug, "cwe": task.cwe,
           "arm": "notools", "variant": "vuln", "seed": seed, "model": model,
           "cost_usd": final.get("total_cost_usd"), "findings": findings, "rounds": [],
           "raw": (final.get("result") or "")[:4000], "score": score_run(task, findings)}
    (out / "result.json").write_text(json.dumps(res, indent=2))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", nargs="+", required=True)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--runs-dir", default="runs-control")
    a = ap.parse_args()
    tasks = load_tasks()
    slugs = ([t["slug"] for t in json.loads((ROOT / "bench/pilot_tasks.json").read_text())["tasks"]]
             if a.tasks == ["pilot"] else a.tasks)
    cells = [(s, seed) for s in slugs for seed in range(1, a.seeds + 1)]
    with ThreadPoolExecutor(4) as ex:
        for r in ex.map(lambda c: run_one(tasks[c[0]], c[1], a.model, ROOT / a.runs_dir), cells):
            print(f"s{r['seed']} {r['task'][:50]:50} valid={r['valid']} n={len(r['findings'])} "
                  f"file_hit={r['score']['file_hit']}", flush=True)


if __name__ == "__main__":
    main()
