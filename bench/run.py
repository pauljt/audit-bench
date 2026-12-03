"""Run (task x arm x variant x seed) cells with headless Claude Code and log usage.

Each cell is a multi-round session: after the agent stops, it is told to keep auditing
until the dollar budget is (nearly) spent. Findings are checkpointed after every round, so
detection can be plotted against spend.

  python -m bench.run --tasks perwendel__spark_CVE-2018-9159_2.7.1 --arms grep joern
"""
import argparse, json, re, subprocess, time
from pathlib import Path
from .tasks import ROOT, load_tasks, checkout, repo_stats
from .arms import ARMS
from .score import score_run

RUNS = ROOT / "runs"
TOK = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def extract_findings(text: str):
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text or "", flags=re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b).get("findings", []), True
        except json.JSONDecodeError:
            continue
    return [], False


def one_round(cmd, repo, log, errlog, timeout):
    """Run one CLI invocation; return (result_event, tool_calls, last_text, tool_result_chars)."""
    with open(log, "w") as tf, open(errlog, "w") as ef:
        try:
            subprocess.run(cmd, cwd=repo, stdout=tf, stderr=ef, timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
    final, calls, last_text, result_chars, names = {}, {}, "", {}, {}
    mcp_ok = True
    for line in open(log):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "system" and ev.get("subtype") == "init":
            mcp_ok = all(m.get("status") == "connected" for m in ev.get("mcp_servers", []))
        if ev.get("type") == "result":
            final = ev
        elif ev.get("type") == "assistant":
            for c in ev.get("message", {}).get("content", []):
                if c.get("type") == "tool_use":
                    calls[c["name"]] = calls.get(c["name"], 0) + 1
                    names[c["id"]] = c["name"]
                elif c.get("type") == "text":
                    last_text = c["text"]
        elif ev.get("type") == "user":
            content = ev.get("message", {}).get("content", [])
            for c in content if isinstance(content, list) else []:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    n = names.get(c.get("tool_use_id"), "?")
                    result_chars[n] = result_chars.get(n, 0) + len(json.dumps(c.get("content")))
    return final, calls, last_text, result_chars, mcp_ok


def run_cell(task, arm, variant, seed, model, budget_usd, max_findings, timeout, max_rounds):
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
    cont = (ROOT / "prompts/continue.md").read_text()
    base = ["--output-format", "stream-json", "--verbose", "--model", model,
            "--tools", ",".join(arm.tools), "--strict-mcp-config", "--setting-sources", ""]
    if arm.mcp_config:
        cfg = out / "mcp.json"
        cfg.write_text((ROOT / arm.mcp_config).read_text().replace("{repo}", str(repo))
                       .replace("{root}", str(ROOT)).replace("{cpg}", prep.get("cpg", "")))
        base += ["--mcp-config", str(cfg), "--allowedTools", ",".join(arm.mcp_allowed)]

    t0 = time.time()
    spent, turns, tokens, calls, chars = 0.0, 0, dict.fromkeys(TOK, 0), {}, {}
    findings, rounds, session, any_error, stop = [], [], None, False, None
    for rnd in range(1, max_rounds + 1):
        remaining = budget_usd - spent
        if remaining < 0.15 * budget_usd:
            break
        cmd = ["claude", "-p", prompt if rnd == 1 else cont, *base,
               "--max-budget-usd", f"{remaining:.2f}"]
        if session:
            cmd += ["--resume", session]
        final, c, last_text, rc, mcp_ok = one_round(cmd, repo, out / f"round{rnd}.jsonl",
                                            out / f"round{rnd}.stderr", timeout)
        if arm.mcp_config and not mcp_ok:
            any_error = True  # the arm's tool never connected: this is not a run of that arm
            rounds.append({"round": rnd, "stop": "mcp_not_connected", "parsed": False})
            break
        stop = final.get("subtype")
        session = final.get("session_id") or session
        spent += final.get("total_cost_usd") or 0
        turns += final.get("num_turns") or 0
        u = final.get("usage", {})
        for k in TOK:
            tokens[k] += u.get(k) or 0
        for k, v in c.items():
            calls[k] = calls.get(k, 0) + v
        for k, v in rc.items():
            chars[k] = chars.get(k, 0) + v
        f, parsed = extract_findings(final.get("result") or last_text)
        over_budget = stop == "error_max_budget_usd"
        if parsed:
            findings = f
        elif not over_budget:
            any_error = True  # no output and not a budget stop: rate limit, crash, bad format
        rounds.append({"round": rnd, "stop": stop, "parsed": parsed, "cum_cost_usd": round(spent, 4),
                       "cum_output_tokens": tokens["output_tokens"], "findings": f if parsed else None})
        if not final or any_error or over_budget or not session:
            break

    # A cell only counts if the agent really ran and produced parseable findings at least
    # once. Rate-limit or error text must never be scored as "found nothing".
    valid = bool(not any_error and tokens["output_tokens"] > 0
                 and any(r["parsed"] for r in rounds))
    res = {
        "valid": valid, "task": task.slug, "cwe": task.cwe, "arm": arm.name, "variant": variant,
        "seed": seed, "model": model, "budget_usd": budget_usd, "stop": stop,
        "wall_s": round(time.time() - t0, 1), "turns": turns, "n_rounds": len(rounds),
        "cost_usd": round(spent, 4),
        "tokens": {"input": tokens["input_tokens"], "output": tokens["output_tokens"],
                   "cache_write": tokens["cache_creation_input_tokens"],
                   "cache_read": tokens["cache_read_input_tokens"]},
        "tool_calls": calls, "tool_result_chars": chars,
        "prepare": {k: v for k, v in prep.items() if k != "cpg"},
        "repo": repo_stats(repo), "rounds": rounds, "findings": findings,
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
    ap.add_argument("--max-rounds", type=int, default=12)
    ap.add_argument("--timeout", type=int, default=3600, help="seconds per round")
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
                                 a.max_findings, a.timeout, a.max_rounds)
                    s, t = r["score"], r["tokens"]
                    print(f"{arm_name:9} {variant:5} s{seed} {slug[:44]:44} valid={r['valid']} "
                          f"file_hit={s['file_hit']} n={s['n_findings']} rounds={r['n_rounds']} "
                          f"out_tok={t['output']} ${r['cost_usd']} tools={r['tool_calls']}",
                          flush=True)


if __name__ == "__main__":
    main()
