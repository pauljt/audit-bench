"""Run (task x arm x variant x seed) cells with headless Claude Code and log usage.

Each cell is a multi-round session: after the agent stops, it is told to keep auditing
until the dollar budget is (nearly) spent. Findings are checkpointed after every round, so
detection can be plotted against spend.

  python -m bench.run --tasks perwendel__spark_CVE-2018-9159_2.7.1 --arms grep joern
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .tasks import ROOT, load_tasks, checkout, repo_stats
from .arms import ARMS
from .score import score_run

RUNS = ROOT / "runs"
CLAUDE_PROJECTS = Path.home() / ".claude" / "projects"
MIN_FREE_GB = 25.0  # set by --min-free-gb
STOP = threading.Event()  # set when the disk guard trips: no further cells start


class DiskLow(RuntimeError):
    pass


def check_disk():
    """Stop before the disk fills: a full disk mid-round truncates logs and results."""
    free = min(shutil.disk_usage(p).free for p in (ROOT, tempfile.gettempdir(), Path.home()))
    if free < MIN_FREE_GB * 1e9:
        raise DiskLow(f"only {free / 1e9:.1f} GB free (minimum {MIN_FREE_GB:g} GB)")


def remove_session_logs(session_ids):
    """The CLI keeps a transcript (and spilled tool results) per session under
    ~/.claude/projects/<mangled cwd>/. The round*.jsonl logs already hold everything the
    benchmark uses, so a finished cell's transcripts are deleted. Matched by session id,
    because the three arms of one copy share a checkout and may be running at once."""
    for sid in session_ids:
        for f in CLAUDE_PROJECTS.glob(f"*/{sid}.jsonl"):
            f.unlink(missing_ok=True)
        for d in CLAUDE_PROJECTS.glob(f"*/{sid}"):
            shutil.rmtree(d, ignore_errors=True)


def clean_env():
    """Environment for a cell: drop CLAUDE*/CLAUDECODE variables inherited from a parent
    Claude Code session (effort level, child-session flags), so a cell behaves the same
    whether the harness is started from a terminal or from inside another session."""
    return {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE")}

TOK = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def extract_findings(text: str):
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text or "", flags=re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b).get("findings", []), True
        except json.JSONDecodeError:
            continue
    return [], False


SLICE_BYTES = 150_000  # Java source assigned per continuation round


def package_slices(repo: Path):
    """Deterministic coverage plan, identical for every arm: non-test Java packages
    (directories), largest first, grouped into slices of about SLICE_BYTES. Each
    continuation round is assigned the next slice, so "keep auditing" always names code
    to look at instead of leaving the agent to decide it is done."""
    size, count = {}, {}
    for f in repo.rglob("*.java"):
        rel = f.relative_to(repo).as_posix()
        if not f.is_file() or "/test/" in "/" + rel or "/tests/" in "/" + rel:
            continue
        d = rel.rsplit("/", 1)[0] if "/" in rel else "."
        size[d] = size.get(d, 0) + f.stat().st_size
        count[d] = count.get(d, 0) + 1
    slices, cur, cur_bytes = [], [], 0
    for d in sorted(size, key=lambda d: (-size[d], d)):
        cur.append((d, count[d])); cur_bytes += size[d]
        if cur_bytes >= SLICE_BYTES:
            slices.append(cur); cur, cur_bytes = [], 0
    if cur:
        slices.append(cur)
    return slices


def assignment(slices, i):
    if i < len(slices):
        lines = "\n".join(f"- {d}/ ({n} files)" for d, n in slices[i])
        return ("Audit these packages next (slice %d of %d of the repository's non-test Java "
                "code):\n%s" % (i + 1, len(slices), lines))
    return ("Every package has now been assigned once. Make a second, deeper pass: pick the "
            "entry points and dangerous operations you have examined least and trace them "
            "end to end.")


LIMIT_WAIT_S, LIMIT_MAX_WAITS = 900, 96  # poll every 15 min, give up after 24 h


def rate_limited(final):
    """A usage/rate limit, as opposed to any other API error. Limits are waited out."""
    return bool(final.get("is_error")) and (
        final.get("api_error_status") in (429, 529)
        or re.search(r"usage limit|rate.?limit|limit reached|overloaded", str(final.get("result")), re.I))


def one_round(cmd, repo, log, errlog, timeout):
    """Run one CLI invocation; return (result_event, tool_calls, last_text,
    tool_result_chars, mcp_ok, escapes). `escapes` lists file-tool calls that reached
    outside the audited repo (where the other variant and the advisories live)."""
    with open(log, "w") as tf, open(errlog, "w") as ef:
        try:
            subprocess.run(cmd, cwd=repo, stdout=tf, stderr=ef, timeout=timeout,
                           stdin=subprocess.DEVNULL, env=clean_env())
        except subprocess.TimeoutExpired:
            pass
    final, calls, last_text, result_chars, names = {}, {}, "", {}, {}
    mcp_ok, escapes = True, []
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
                    for key in ("file_path", "path", "pattern"):
                        v = str((c.get("input") or {}).get(key) or "")
                        # Judge the normalised target: a path that uses ".." but stays
                        # inside the repo is fine, as is the CLI's own spill file for
                        # an oversized tool result.
                        if not (v.startswith("/") or ".." in v.split("/")):
                            continue
                        p = os.path.normpath(os.path.join(str(repo), v))
                        inside = p == str(repo) or p.startswith(str(repo) + "/")
                        spill = "/.claude/projects/" in p and "/tool-results/" in p
                        # Only the benchmark's own tree holds answers (the other
                        # variant, advisories, earlier runs); a look at ~/.m2 for a
                        # dependency is not a leak.
                        leak = p == str(ROOT) or p.startswith(str(ROOT) + "/")
                        if leak and not (inside or spill):
                            escapes.append(f"{c['name']}:{v[:200]}")
                    names[c["id"]] = c["name"]
                elif c.get("type") == "text":
                    last_text = c["text"]
        elif ev.get("type") == "user":
            content = ev.get("message", {}).get("content", [])
            for c in content if isinstance(content, list) else []:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    n = names.get(c.get("tool_use_id"), "?")
                    result_chars[n] = result_chars.get(n, 0) + len(json.dumps(c.get("content")))
    return final, calls, last_text, result_chars, mcp_ok, escapes


def run_cell(task, arm, variant, seed, model, budget_usd, max_findings, timeout, max_rounds):
    out = RUNS / arm.name / variant / task.slug / f"seed{seed}"
    if (out / "result.json").exists():
        cached = json.loads((out / "result.json").read_text())
        if cached.get("valid"):
            return cached  # invalid cells (rate limit, crash, no output) are re-run
    check_disk()
    out.mkdir(parents=True, exist_ok=True)
    for f in [*out.glob("round*.jsonl"), *out.glob("round*.stderr"), out / "result.json"]:
        f.unlink(missing_ok=True)  # a re-run must not leave an earlier attempt's rounds behind
    repo = checkout(task, variant)
    prep = arm.prepare(repo) if arm.prepare else {}
    prompt = (ROOT / "prompts/audit.md").read_text().format(max_findings=max_findings)
    if arm.prompt_addendum:
        prompt += "\n" + arm.prompt_addendum + "\n"
    cont_tpl = (ROOT / "prompts/continue.md").read_text()
    slices = package_slices(repo)
    base = ["--output-format", "stream-json", "--verbose", "--model", model,
            "--tools", ",".join(arm.tools), "--strict-mcp-config", "--setting-sources", ""]
    joern_ws = tempfile.mkdtemp(prefix="bench-joern-")  # removed in the finally below
    if arm.mcp_config:
        cfg = out / "mcp.json"
        cfg.write_text((ROOT / arm.mcp_config).read_text().replace("{repo}", str(repo))
                       .replace("{root}", str(ROOT)).replace("{python}", sys.executable).replace("{cpg}", prep.get("cpg", ""))
                       .replace("{joern_ws}", joern_ws))
        base += ["--mcp-config", str(cfg), "--allowedTools", ",".join(arm.mcp_allowed)]

    sessions = set()
    try:
        return _rounds(task, arm, variant, seed, model, budget_usd, max_rounds, timeout,
                       out, repo, prep, prompt, cont_tpl, slices, base, sessions)
    finally:
        shutil.rmtree(joern_ws, ignore_errors=True)
        remove_session_logs(sessions)


def _rounds(task, arm, variant, seed, model, budget_usd, max_rounds, timeout,
            out, repo, prep, prompt, cont_tpl, slices, base, sessions):
    n_cont = 0
    t0 = time.time()
    spent, turns, tokens, calls, chars = 0.0, 0, dict.fromkeys(TOK, 0), {}, {}
    findings, rounds, session, any_error, stop = [], [], None, False, None
    waits = 0
    for rnd in range(1, max_rounds + LIMIT_MAX_WAITS + 1):
        remaining = budget_usd - spent
        if remaining < 0.15 * budget_usd or len([r for r in rounds if r["stop"] != "rate_limited"]) >= max_rounds:
            break
        check_disk()  # raises DiskLow: the cell is left without a result.json and re-run later
        cont = cont_tpl.replace("{assignment}", assignment(slices, n_cont))
        cmd = ["claude", "-p", cont if session else prompt, *base,
               "--max-budget-usd", f"{remaining:.2f}"]
        if session:
            cmd += ["--resume", session]
        final, c, last_text, rc, mcp_ok, esc = one_round(cmd, repo, out / f"round{rnd}.jsonl",
                                            out / f"round{rnd}.stderr", timeout)
        if esc:  # looked outside the repo: could have seen the answer, so not a fair run
            any_error, stop = True, "escaped_repo"
            rounds.append({"round": rnd, "stop": stop, "parsed": False, "escapes": esc[:20]})
            break
        if arm.mcp_config and not mcp_ok:
            any_error = True  # the arm's tool never connected: this is not a run of that arm
            rounds.append({"round": rnd, "stop": "mcp_not_connected", "parsed": False})
            break
        stop = final.get("subtype")
        limited = rate_limited(final)
        if final.get("session_id"):
            sessions.add(final["session_id"])
        if (final.get("usage", {}).get("output_tokens") or 0) > 0 or not limited:
            session = final.get("session_id") or session  # never resume a session that did no work
        # total_cost_usd is cumulative over a resumed session (usage tokens are per call), so
        # take it as the running total rather than adding it up.
        spent = max(spent, final.get("total_cost_usd") or 0)
        turns += final.get("num_turns") or 0
        u = final.get("usage", {})
        for k in TOK:
            tokens[k] += u.get(k) or 0
        for k, v in c.items():
            calls[k] = calls.get(k, 0) + v
        for k, v in rc.items():
            chars[k] = chars.get(k, 0) + v
        if limited:  # wait it out and carry on; partial spend above is still counted
            rounds.append({"round": rnd, "stop": "rate_limited", "parsed": False,
                           "cum_cost_usd": round(spent, 4)})
            waits += 1
            if waits > LIMIT_MAX_WAITS:
                any_error, stop = True, "rate_limited"
                break
            print(f"  usage limit hit ({str(final.get('result'))[:80]!r}); waiting {LIMIT_WAIT_S}s", flush=True)
            time.sleep(LIMIT_WAIT_S)
            continue
        n_cont += 1 if "--resume" in cmd else 0  # this slice was worked on; next round gets the next
        f, parsed = extract_findings(final.get("result") or last_text)
        over_budget = stop == "error_max_budget_usd"
        if final.get("is_error") and not over_budget:
            any_error = True  # auth failure, rate limit, API error: reported with subtype "success"
            stop = f"api_error_{final.get('api_error_status') or final.get('terminal_reason')}"
        if parsed:
            findings = f
        elif not over_budget:
            any_error = True  # no output and not a budget stop: rate limit, crash, bad format
        rounds.append({"round": rnd, "stop": stop, "parsed": parsed, "cum_cost_usd": round(spent, 4),
                       "cum_output_tokens": tokens["output_tokens"],
                       "tool_calls": sum(c.values()), "findings": f if parsed else None})
        if not final or any_error or over_budget or not session:
            break
        if len(rounds) >= 2 and all(r.get("tool_calls") == 0 for r in rounds[-2:]):
            stop = "idle"  # two rounds in a row without a single tool call: nothing is being
            break          # audited any more, so further spend would only buy repetition

    # A cell only counts if the agent really ran and produced parseable findings at least
    # once. Rate-limit or error text must never be scored as "found nothing".
    valid = bool(not any_error and tokens["output_tokens"] > 0
                 and any(r["parsed"] for r in rounds))
    res = {
        "valid": valid, "task": task.slug, "cwe": task.cwe, "arm": arm.name, "variant": variant,
        "seed": seed, "model": model, "budget_usd": budget_usd, "stop": stop,
        "wall_s": round(time.time() - t0, 1), "limit_waits": waits, "turns": turns,
        "n_rounds": len(rounds),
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
    global RUNS, MIN_FREE_GB
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", nargs="+", required=True, help="slugs, 'pilot' (bench/pilot_tasks.json) or 'all'")
    ap.add_argument("--arms", nargs="+", default=["grep"])
    ap.add_argument("--variants", nargs="+", default=["vuln"], choices=["vuln", "fixed"])
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--model", default="claude-sonnet-5-5")  # pinned: aliases can move
    ap.add_argument("--budget-usd", type=float, default=2.0)
    ap.add_argument("--max-findings", type=int, default=10)
    ap.add_argument("--max-rounds", type=int, default=40)
    ap.add_argument("--jobs", type=int, default=1, help="cells run in parallel")
    ap.add_argument("--runs-dir", default="runs", help="output directory, relative to the repo root")
    ap.add_argument("--timeout", type=int, default=3600, help="seconds per round")
    ap.add_argument("--min-free-gb", type=float, default=MIN_FREE_GB,
                    help="stop the run cleanly when free disk falls below this")
    a = ap.parse_args()
    RUNS = ROOT / a.runs_dir
    MIN_FREE_GB = a.min_free_gb
    try:
        check_disk()
    except DiskLow as e:
        raise SystemExit(f"DISK GUARD: {e}. Free some space before starting the run.")
    tasks = load_tasks()
    if a.tasks == ["pilot"]:
        slugs = [t["slug"] for t in json.loads((ROOT / "bench/pilot_tasks.json").read_text())["tasks"]]
    else:
        slugs = list(tasks) if a.tasks == ["all"] else a.tasks
    for arm_name in a.arms:
        if not ARMS[arm_name].ready:
            raise SystemExit(f"arm '{arm_name}' is not wired yet (see bench/arms.py)")
    # Seeds outermost, arms innermost: every arm advances together, so a usage-limit pause,
    # an interruption or time-of-day effects fall on all arms alike.
    cells = [(slug, arm_name, variant, seed) for seed in range(1, a.seeds + 1) for slug in slugs
             for variant in a.variants for arm_name in a.arms]

    def go(cell):
        slug, arm_name, variant, seed = cell
        if STOP.is_set():
            return
        try:
            r = run_cell(tasks[slug], ARMS[arm_name], variant, seed, a.model, a.budget_usd,
                         a.max_findings, a.timeout, a.max_rounds)
        except DiskLow as e:
            if not STOP.is_set():
                print(f"\nDISK GUARD: {e}. Stopping: no new cells will start; cells already "
                      "running stop before their next round. Free space and re-run the same "
                      "command; unfinished cells are re-run from scratch.\n", flush=True)
            STOP.set()
            print(f"{arm_name:13} {variant:5} s{seed} {slug[:44]:44} STOPPED (disk guard)", flush=True)
            return
        except Exception as e:  # e.g. graph build failed: report, keep the other cells going
            print(f"{arm_name:13} {variant:5} s{seed} {slug[:44]:44} FAILED {type(e).__name__}: "
                  f"{str(e)[:200]}", flush=True)
            return
        s, t = r["score"], r["tokens"]
        print(f"{arm_name:13} {variant:5} s{seed} {slug[:44]:44} valid={r['valid']} "
              f"stop={r['stop']} file_hit={s['file_hit']} n={s['n_findings']} "
              f"rounds={r['n_rounds']} ${r['cost_usd']} tools={r['tool_calls']}", flush=True)

    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(go, cells))
    if STOP.is_set():
        raise SystemExit("Run stopped by the disk guard (see DISK GUARD above).")


if __name__ == "__main__":
    main()
