"""Run (task x arm x variant x seed) cells with headless Claude Code and log usage.

  python -m bench.run --tasks perwendel__spark_CVE-2018-9159_2.7.1 --arms grep --seeds 1
"""
import argparse, json, re, subprocess, time
from pathlib import Path
from .tasks import ROOT, load_tasks, checkout, repo_stats
from .arms import ARMS
from .score import score_run

RUNS = ROOT / "runs"


def extract_findings(text: str):
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text or "", flags=re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b).get("findings", []), True
        except json.JSONDecodeError:
            continue
    return [], False


def run_cell(task, arm, variant, seed, model, budget_usd, max_findings, timeout):
    out = RUNS / arm.name / variant / task.slug / f"seed{seed}"
    if (out / "result.json").exists():
        cached = json.loads((out / "result.json").read_text())
        if cached.get("valid"):
            return cached  # invalid cells (rate limit, crash, no output) are re-run
    out.mkdir(parents=True, exist_ok=True)
    repo = checkout(task, variant)
    prep = arm.prepare(repo) if arm.prepare else {}
    prompt = (ROOT / "prompts/audit.md").read_text().format(max_findings=max_findings)
    if arm.prompt_addendum:
        prompt += "\n" + arm.prompt_addendum + "\n"
    cmd = ["claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
           "--model", model, "--tools", ",".join(arm.tools), "--strict-mcp-config",
           "--no-session-persistence", "--setting-sources", "",
           "--max-budget-usd", str(budget_usd)]
    if arm.mcp_config:
        cfg = out / "mcp.json"
        cfg.write_text((ROOT / arm.mcp_config).read_text().replace("{repo}", str(repo)))
        cmd += ["--mcp-config", str(cfg), "--allowedTools", ",".join(arm.mcp_allowed)]
    t0 = time.time()
    with open(out / "transcript.jsonl", "w") as tf, open(out / "stderr.txt", "w") as ef:
        try:
            rc = subprocess.run(cmd, cwd=repo, stdout=tf, stderr=ef, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            rc = -9
    final, tool_calls, last_text = None, {}, ""
    for line in open(out / "transcript.jsonl"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "result":
            final = ev
        elif ev.get("type") == "assistant":
            for c in ev.get("message", {}).get("content", []):
                if c.get("type") == "tool_use":
                    tool_calls[c["name"]] = tool_calls.get(c["name"], 0) + 1
                elif c.get("type") == "text":
                    last_text = c["text"]
    final = final or {}
    # On budget exhaustion there is no clean result text; fall back to the last message.
    findings, parsed = extract_findings(final.get("result") or last_text)
    u = final.get("usage", {})
    # A cell only counts if the agent really ran and produced parseable output. Rate-limit
    # or error text must never be scored as "found nothing".
    valid = bool(parsed and (u.get("output_tokens") or 0) > 0 and not final.get("is_error")
                 or (parsed and final.get("subtype") == "error_max_budget_usd"))
    res = {
        "valid": valid,
        "task": task.slug, "cwe": task.cwe, "arm": arm.name, "variant": variant, "seed": seed,
        "model": model, "budget_usd": budget_usd, "exit_code": rc,
        "stop": final.get("subtype"), "parsed_output": parsed,
        "wall_s": round(time.time() - t0, 1), "turns": final.get("num_turns"),
        "cost_usd": final.get("total_cost_usd"),
        "tokens": {"input": u.get("input_tokens"), "output": u.get("output_tokens"),
                   "cache_write": u.get("cache_creation_input_tokens"),
                   "cache_read": u.get("cache_read_input_tokens")},
        "tool_calls": tool_calls, "prepare": prep, "repo": repo_stats(repo),
        "findings": findings,
    }
    res["score"] = score_run(task, findings)
    (out / "result.json").write_text(json.dumps(res, indent=2))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", nargs="+", required=True, help="slugs, or 'all'")
    ap.add_argument("--arms", nargs="+", default=["grep"])
    ap.add_argument("--variants", nargs="+", default=["vuln"], choices=["vuln", "fixed"])
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--budget-usd", type=float, default=2.0)
    ap.add_argument("--max-findings", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    tasks = load_tasks()
    slugs = list(tasks) if a.tasks == ["all"] else a.tasks
    for slug in slugs:
        for arm_name in a.arms:
            arm = ARMS[arm_name]
            if not arm.ready:
                raise SystemExit(f"arm '{arm_name}' is not wired yet (see bench/arms.py)")
            for variant in a.variants:
                for seed in range(1, a.seeds + 1):
                    r = run_cell(tasks[slug], arm, variant, seed, a.model, a.budget_usd,
                                 a.max_findings, a.timeout)
                    s, t = r["score"], r["tokens"]
                    print(f"{arm_name:9} {variant:5} s{seed} {slug[:48]:48} "
                          f"valid={r['valid']} method_hit={s['method_hit']} file_hit={s['file_hit']} "
                          f"n={s['n_findings']} out_tok={t['output']} ${r['cost_usd']} stop={r['stop']}")


if __name__ == "__main__":
    main()
