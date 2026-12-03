"""LLM judge: does any finding identify the known CVE? Blind to arm; cached per result.

On variant=vuln a match is a true detection. On variant=fixed the same match means the
agent still reports the patched bug, i.e. a false positive.

  python -m bench.judge            # judge every valid, unjudged result
"""
import argparse, difflib, json, subprocess
from .tasks import ROOT, load_tasks, checkout

JUDGE_VERSION = 1


def fix_diff(task, limit=40000):
    a, b = checkout(task, "vuln"), checkout(task, "fixed")
    out = []
    for f in sorted(task.truth_files):
        x = (a / f).read_text(errors="replace").splitlines() if (a / f).exists() else []
        y = (b / f).read_text(errors="replace").splitlines() if (b / f).exists() else []
        out += list(difflib.unified_diff(x, y, "a/" + f, "b/" + f, lineterm="", n=5))
    text = "\n".join(out)
    return text[:limit] + ("\n[diff truncated]" if len(text) > limit else "")


def judge_result(res, task, model):
    findings = [{k: f.get(k) for k in ("cwe", "file", "method", "line", "source", "sink",
                                         "trace", "rationale")}
                for f in res["findings"] if isinstance(f, dict)]
    if not findings:
        return {"version": JUDGE_VERSION, "model": model, "grades": [], "detected": False,
                "partial": False, "first_match_rank": None}
    adv = json.loads((ROOT / "vendor/cwe-bench-java/advisory" / f"{task.slug}.json").read_text())
    locs = sorted({f"{t['file']} :: {t['class']}.{t['method'] or '(class-level)'}" for t in task.truth})
    prompt = (ROOT / "prompts/judge.md").read_text().format(
        cve=task.cve, cwe=task.cwe,
        advisory=(adv.get("summary", "") + " " + adv.get("details", ""))[:4000],
        locations="\n".join(locs[:40]), diff=fix_diff(task),
        findings=json.dumps(findings, indent=1))
    p = subprocess.run(["claude", "-p", prompt, "--output-format", "json", "--model", model,
                        "--tools", "", "--strict-mcp-config", "--setting-sources", "",
                        "--no-session-persistence"], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=900, cwd=ROOT / "work")
    try:
        text = json.loads(p.stdout)["result"]
        grades = json.loads(text[text.index("{"):text.rindex("}") + 1])["grades"]
        assert len(grades) == len(findings)
    except Exception as e:  # never turn a judge failure into a "none"
        return {"version": JUDGE_VERSION, "error": f"{type(e).__name__}: {p.stdout[-300:]}"}
    match = [g["index"] for g in grades if g["grade"] == "match"]
    return {"version": JUDGE_VERSION, "model": model, "grades": grades, "detected": bool(match),
            "partial": any(g["grade"] == "partial" for g in grades),
            "first_match_rank": min(match) + 1 if match else None}


def first_detection_cost(res):
    """Cumulative spend at the first round whose findings contain a judged-match location."""
    j = res.get("judge", {})
    keys = {(res["findings"][g["index"]].get("file"), res["findings"][g["index"]].get("method"))
            for g in j.get("grades", []) if g["grade"] == "match"}
    for r in res["rounds"]:
        if any((f.get("file"), f.get("method")) in keys for f in (r.get("findings") or [])
               if isinstance(f, dict)):
            return r["cum_cost_usd"]
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="opus")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    tasks = load_tasks()
    for path in sorted((ROOT / "runs").rglob("result.json")):
        res = json.loads(path.read_text())
        if not res.get("valid"):
            continue
        j = res.get("judge", {})
        if not a.force and j.get("version") == JUDGE_VERSION and "error" not in j:
            continue
        res["judge"] = judge_result(res, tasks[res["task"]], a.model)
        if "error" not in res["judge"]:
            res["judge"]["first_detection_cost_usd"] = first_detection_cost(res)
        path.write_text(json.dumps(res, indent=2))
        j = res["judge"]
        print(f"{res['arm']:9} {res['variant']:5} {res['task'][:44]:44} "
              f"{'ERROR ' + j['error'][:80] if 'error' in j else [g['grade'] for g in j['grades']]}",
              flush=True)


if __name__ == "__main__":
    main()
