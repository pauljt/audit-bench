# Pilot status and next steps (paused 2026-12-05)

Read this to pick the work up in a new session.

## What the experiment is

Question: does giving an LLM security auditor a code graph (Joern) beat plain grep/read, per dollar? The long-term target is very large Java monoliths, so repo size and trace depth matter more than headline accuracy.

- **Dataset:** CWE-Bench-Java (`vendor/cwe-bench-java`).
- **Pilot tasks:** 15, fixed in `bench/pilot_tasks.json`.
  - Four CWE classes: path traversal (022), XSS (079), code injection (094), command injection (078).
  - Weighted to larger repos.
  - All 15 are tasks the no-tools memorisation control never solved (`bench/control_summary.json`).
- **Arms:** the only thing that differs between arms is the navigation tooling. Same model, base prompt and budget.
  - `grep`: Grep, Read and Glob only.
  - `joern`: grep plus an optional `mcp__joern__cpgql` tool.
  - `joern-guided`: the same tool, plus `prompts/joern_guided.md` (a generic graph-first workflow).
- **Cell:** one arm × task × copy (vulnerable or fixed) × seed.
  - $2 notional budget per cell, run as multi-round sessions with a per-round findings checkpoint.
  - Cells run on `claude-sonnet-5-5` (`--model` is set by the harness; this chat's `/model` does not affect it).
  - The judge runs on Opus.
- **Auth:** the Claude subscription login, not an API key. Usage limits are waited out: the harness polls every 15 minutes for up to 24 hours.

## Where the pilot is

There are 270 cells in total: 15 tasks × 3 arms × 2 copies × 3 seeds.

| Seed | Valid | Invalid (to re-run) | Not yet run |
|---|---|---|---|
| 1 | 86 | 4 | 0 |
| 2 | 75 | 2 | 13 |
| 3 | 0 | 0 | 90 |
| **Total** | **161** | **6** | **103** |

The 6 invalid cells:
- `joern` fixed s1, script-security-plugin: escaped_repo (`~/.m2`)
- `grep` vuln s1, script-security-plugin: escaped_repo (`~/.m2`)
- `joern-guided` fixed s1, script-security-plugin: escaped_repo (`~/.m2`)
- `joern-guided` fixed s1, workflow-cps-plugin: one round's output did not parse
- `grep` vuln s2, james-project: escaped_repo (a `..` path that stayed inside the repo; a false alarm)
- `joern-guided` vuln s2, james-project: escaped_repo (the same false alarm)

**Results are not judged yet**, so there are no detection numbers. The run logs print only `file_hit` (whether any finding named the right file), which is not the score.

### Why it keeps hitting usage limits

Each cell is pushed to use most of its $2; the median spend is $1.72. A cheaper model just takes more turns to reach that, so Sonnet does not buy more cells per window.

A median cell is about 5.1 M cached-read tokens, 0.14 M cache-write and 54 k output. Almost all of that is re-sending the growing conversation on each of roughly 70 tool calls.

With 3 cells in parallel, one 5-hour window holds about 40–45 cells. The remaining ~109 cells need roughly 3 windows, and each window locks you out of Claude in the meantime.

## Changes to the harness

All changes are committed on branch `pilot-harness` (one commit on top of `9a81aeb`; not merged into `main` or pushed).

- `work/pilot-harness.diff` is the harness the first run started with. `work/pilot-harness-2.diff` is the harness at the restart.
- The only change between the two is in `bench/run.py` (`one_round`): the "escaped the repo" check now invalidates a cell only when a path, after normalising `..`, lands inside the benchmark's own tree (`ROOT`, outside the audited repo). That tree holds the other copy, the advisories and earlier runs.
- Allowed under the new check: `..` paths that stay in the repo, the CLI's own tool-result spill files under `~/.claude/projects/.../tool-results/`, and looking up dependencies in `~/.m2`.
- **Decision for you:** confirm or revert this. It affects only cells run after the restart. Some seed-1 cells were invalidated under the stricter rule and are being re-run under the looser one.

## Things noticed so far (seed 1, unjudged)

- **Graph use is light.**
  - The guided arm makes 1–6 `cpgql` calls per cell against 50–100 grep and read calls.
  - The optional arm made zero calls on the 8 largest tasks and 1–2 on some smaller ones.
- **Spend:** most cells reach about $1.70 of the $2. Small repos (antisamy, spring-security-oauth, spring-boot-admin) stop idle at about $1.
- **Joern failed to index 5 of the 20 repos tried:**
  - aws-sdk-java hit the 60-minute / 10 GB build limit.
  - Payara, wildfly, keycloak and activemq crash in Joern's data-flow pass.
  - Each was replaced by the next task down in its class; the substitutions are recorded in `bench/pilot_tasks.json`.
  - Report this as a scale and reliability finding.
- **The size range is narrower than planned.** The largest task is camel (73 MB of Java), and outside path traversal only nifi is above 4 MB.

## Next steps

1. **Decide how much more to run:**
   - (a) Finish seed 2 only: 6 re-runs + 13 cells, under one usage window. This gives every task 2 seeds per arm on both copies, which is enough for the paired analysis.
   - (b) Run all three seeds: about 109 cells, about 3 windows.
   - (c) Lower the budget for new cells. Not recommended mid-pilot: it mixes two conditions. Curves at a $1 cutoff can be read from the existing per-round checkpoints instead.
2. **Resume the run.** It skips finished cells and re-runs invalid ones:
   ```bash
   caffeinate -i .venv/bin/python -m bench.run --tasks pilot --arms grep joern joern-guided --variants vuln fixed --seeds 3 --budget-usd 2 --jobs 3 2>&1 | tee work/pilot-3.log
   ```
   For seed 2 only, use `--seeds 2`. Using `--jobs 2` is slower but leaves some allowance free for you.
3. **Judge:** `.venv/bin/python -m bench.judge` (Opus, one call per finding, about $16 notional for the full pilot).
4. **Report:** `.venv/bin/python -m bench.report`.
5. **Analyse:** `.venv/bin/python -m bench.analyze`.
   - It produces paired per-task differences with 10k-resample bootstrap 95% intervals, detection against cumulative spend, results by repo-size thirds, `cpgql` usage, and a per-task table.
   - It is written but **untested on real data**, so expect to fix small things.
6. **Unfinished side question:** how much of each repo does a $2 cell get through?
   - The plan was to compare slices assigned (`package_slices` in `bench/run.py`; round *n* is assigned slice *n−1*) with Java files and bytes actually Read, from the `runs/**/round*.jsonl` logs.
   - The script was stopped mid-way because walking camel and nifi is slow. It reads only logs, so it costs nothing against the allowance.
7. **Later (step 6 of the original brief; not started):** Trailmark arm (via its Python QueryEngine API), LSP arm, static-map arm, retrieval/vector arm, then a hierarchical graph design for monolith scale.
8. **Merge `pilot-harness` into `main`** when you're happy with it.

## Where things are

| Path | What |
|---|---|
| `runs/<arm>/<variant>/<task>/seed<N>/` | `result.json` plus per-round `.jsonl` and `.stderr` |
| `runs-control/` | No-tools memorisation control (judged) |
| `work/pilot.log`, `work/pilot-2.log` | Run logs (first run, restart) |
| `work/src/<opaque id>/` | Checkouts; ids are opaque so the CVE does not leak through the path |
| `work/cpg/` | Joern graphs |
| `work/prebuild.json` | Checkout and graph build status |
| `bench/pilot_tasks_unfiltered.json` | Original selection and the full 65-task pool |
| `.venv/` | Python 3.12 environment; run everything with `.venv/bin/python` |
