# Pilot status (finished 2026-12-06: seeds 1 and 2, judged and analysed)

Read this to pick the work up in a new session. Full numbers: `results/pilot-s12-analysis.txt`
(all 15 tasks), `results/pilot-s12-analysis-no-oauth.txt` (spring-security-oauth excluded, see
"Judge"), `results/pilot-s12-report.txt`.

## What the experiment is

Question: does giving an LLM security auditor a code graph (Joern) beat plain grep/read, per dollar? The long-term target is very large Java monoliths, so repo size and trace depth matter more than headline accuracy.

- **Dataset:** CWE-Bench-Java (`vendor/cwe-bench-java`).
- **Pilot tasks:** 15, fixed in `bench/pilot_tasks.json`: path traversal (022, 5), XSS (079, 4), code injection (094, 3), command injection (078, 3); weighted to larger repos; all never solved by the no-tools memorisation control.
- **Arms** differ only in navigation tooling (same model, prompt, budget):
  - `grep`: Grep, Read, Glob.
  - `joern`: grep plus an optional `mcp__joern__cpgql` tool.
  - `joern-guided`: the same tool plus `prompts/joern_guided.md` (graph-first workflow).
- **Cell:** arm × task × copy (vulnerable or fixed) × seed. $2 notional budget, multi-round with per-round findings checkpoints, `claude-sonnet-5-5`. Judge: Opus, one call per finding, blind to arm and copy.
- **Auth:** Claude subscription login; usage limits are waited out.

## Final state

- **Decided:** seeds 1 and 2 only. Seed 3 was dropped. 17 seed-3 cells exist on disk and are excluded everywhere (`--seeds 2`).
- **180 / 180 cells valid** (15 tasks × 3 arms × 2 copies × 2 seeds), all judged. Balanced: every task has 2 runs per arm per copy.
- Notional spend: cells $280.66, judge $68.09 (1,054 findings graded, ~$0.065 each: 4× the earlier $16 estimate, because every call carries the fix diff, up to 40k chars).
- The loosened "escaped the repo" rule is **kept for now**. It let through **4 of 180 cells**, all `~/.m2` dependency lookups (1 grep, 1 joern, 2 joern-guided; none of them a detection, none a false positive). Under the original rule they would have been re-run.

## Results (seeds 1–2, 15 tasks, each task weighted equally)

### Detection and false positives

| Arm | Detection (vuln copy) | + partial | False positive (fixed copy) | $/cell | cpgql/cell |
|---|---|---|---|---|---|
| grep | 0.57 | 0.67 | 0.03 | 1.59 | 0 |
| joern | 0.60 | 0.70 | 0.00 | 1.52 | 0.6 |
| joern-guided | 0.60 | 0.73 | 0.10 | 1.56 | 3.1 |

Paired per-task differences, bootstrap 95% CI (10k resamples of tasks):

| Comparison | Detection | False positives |
|---|---|---|
| joern − grep | +0.03 [−0.07, +0.13]; better on 2 tasks, worse on 1, tied on 12 | −0.03 [−0.10, 0.00] |
| guided − grep | +0.03 [−0.10, +0.17]; better on 3, worse on 2, tied on 10 | +0.07 [0.00, +0.17] |
| guided − joern | 0.00 [−0.13, +0.13] | +0.10 [0.00, +0.27] |

Without the mislabeled oauth task (14 tasks): both Joern arms +0.07 over grep on detection, guided −grep FP still +0.07. Every difference rests on 1–3 tasks. A bound of exactly 0.00 means some resamples contain none of the tasks that differ; it is not evidence of an effect.

### Detection against cumulative spend (share of vuln cells; first round the match appeared)

| Arm | ≤$0.25 | ≤$0.50 | ≤$1.00 | ≤$1.50 | ≤$2.00 |
|---|---|---|---|---|---|
| grep | 0.40 | 0.43 | 0.53 | 0.57 | 0.57 |
| joern | 0.43 | 0.47 | 0.57 | 0.60 | 0.60 |
| joern-guided | 0.37 | 0.47 | 0.47 | 0.57 | 0.60 |

Mean spend at first detection: grep $0.28, joern $0.30, guided $0.44. The graph-first workflow spends its early budget on graph exploration and finds things later. After $1.50 only one more cell detects anything (a guided one).

### By repository size (Java bytes; tasks in thirds of 5)

| Arm | small 0.3–1.1 MB | medium 2.6–5.3 MB | large 5.8–73 MB |
|---|---|---|---|
| grep | det 0.30 | 0.70 | 0.70 |
| joern | 0.50 | 0.60 | 0.70 |
| joern-guided | 0.30 | 0.60 (fp 0.30) | 0.90 |

The guided arm's lead on large repos is graylog (2/2 vs 1/2) and nifi (1/2 vs 0/2): two tasks, one cell each.

### By CWE class (detection; false positives are 0 except where noted)

| Arm | 022 path (5) | 078 command (3) | 079 XSS (4) | 094 code inj. (3) |
|---|---|---|---|---|
| grep | 0.90 | 0.00 | 0.62 (fp 0.12) | 0.50 |
| joern | 0.90 | 0.00 | 0.75 | 0.50 |
| joern-guided | 1.00 | 0.17 | 0.62 (fp 0.25) | 0.33 (fp 0.17) |

Command injection is almost never found (script-security, workflow-cps, nifi: 1 detection in 18 cells).

### Graph use

- `joern` (optional): mean 0.6 cpgql calls per cell, median 0, max 4; **36 of 60 cells never called it**; 0.9% of all tool calls.
- `joern-guided`: mean 3.1, median 3, max 8; every cell used it; 4.6% of tool calls. Grep and Read still make up ~95%.
- More use did not go with better results. By call bucket, guided vuln-copy match rate is 0.50 (1–2 calls), 0.63 (3–5) and 0.67 (6+, n=3). Within a task, comparing the seed with more calls against the one with fewer: the more-calls seed alone detected in 1 task, the fewer-calls seed alone in 0, same outcome in 10 (joern: 0 / 0 / 3). There is no usable signal.

### Tokens and spend per cell

All arms look alike: mean $1.51–1.60, median ~$1.72; ~52k output tokens, ~135k cache-write, 4.7–5.1 M cache-read; ~90 turns; about a third of cells stop idle before the budget. Joern build time per repo is 8 s (antisamy) to 170 s (camel, 73 MB → 84 MB CPG); the full table is in the analysis file.

## Joern indexing failures (a finding in its own right)

The fixed recipe (javasrc frontend, default overlays, 10 GB heap, 60-minute limit) failed on **5 of the 20 repositories tried (25%)**:

| Repo | Java size | Failure |
|---|---|---|
| aws-sdk-java | 735 MB, 110k files | timed out at 60 min |
| Payara | 66 MB | crashed after 145 s |
| wildfly | 35 MB | crashed after 55 s |
| activemq | 20 MB | crashed after 75 s |
| keycloak (fixed copy; the vuln copy built) | 3 MB | crashed after 29 s |

- The crashes are **not about size**: camel (73 MB) and nifi (54 MB) built in 2–3 minutes, while keycloak at 3 MB crashed. They are attributed to Joern's data-flow pass (diagnosis from the earlier session; only the last 800 characters of each log were kept, so the root exception is not recorded).
- Only the build that exceeded the limit was a scale failure, and that is the one size that matters for the monolith target.
- Each failed task was replaced by the next one down in its class (`bench/pilot_tasks.json`). So the pilot **only contains repos Joern could index**, which flatters the graph arms: in practice a graph tool fails to exist for a quarter of real repos.

## Judge

Spot-checked by hand: about 30 findings across oauth, antisamy, xwiki, ff4j and camel, including every method that several arms flagged and that got mixed grades (12 of 222 such pairs).

- **Where the ground truth is right, vulnerable-copy grades are consistent.** All antisamy and ff4j matches describe the real mechanism. Same-method findings that describe a different mechanism are correctly graded partial.
- **Wrong ground truth: spring-security-oauth CVE-2018-1260.** CWE-Bench-Java's fix data points at a Bearer-casing change in `DefaultOAuth2RequestAuthenticator`. The advisory (and every agent) describes SpEL injection via scope names on the whitelabel approval page. All three arms found the real bug in both seeds, but the judge graded six near-identical findings as 1 match, 4 partial and 1 none. That task's scores are noise; `--exclude spring-security-oauth` gives the sensitivity run.
- **Hedged findings are graded inconsistently.** On the xwiki fixed copy, four near-identical "javascript: link reaches href; I couldn't confirm the sanitizer blocks it" findings got match, partial, partial, match. These decide the xwiki false positives, and so most of the guided arm's FP excess.
- **The judge cannot check fixed-copy claims.** It sees the fix diff, not the code the finding was written against. The guided ff4j fixed-copy "match" says the class is instantiated before the type check (false in the fixed code), though its static-initialiser point is a real residue of the fix. The FP rate therefore means "still reports the patched bug", not "is wrong".

## What this pilot can and cannot conclude

**Can:**
- The harness works end to end at this scale. Cells are cheap to compare: every arm spends about the same per cell.
- With a $2 budget, an optional graph tool is mostly ignored (60% of cells never call it). Telling the agent to use it first makes it call the graph about 3 times per cell, and that does not change what it finds.
- Joern's off-the-shelf indexing is unreliable on real Java repos (5 of 20 failed). That matters as much as accuracy for the monolith goal.
- Command injection tasks are hard for every arm. Path traversal is nearly solved by every arm.

**Cannot:**
- Whether either Joern arm detects more than grep. The observed +0.03 (+0.07 without oauth) comes from 2–3 tasks out of 15, and every interval spans zero or touches it. With 15 tasks × 2 seeds, a real difference smaller than roughly ±0.15 would not show up reliably.
- Whether the guided arm really has more false positives: +0.07, from 2 tasks, decided by judge grades that were inconsistent on exactly those findings.
- Anything about monolith scale. The largest task indexed is 73 MB; the one that would test scale (aws-sdk, 735 MB) could not be indexed.
- Per-CWE or per-size differences (3–5 tasks per bucket).

## Changes to the harness in this session

- **The disk filled because of Joern workspaces.** The MCP server made a new workspace in `$TMPDIR` on every server start (every round) and `importCpg` copies the graph into it; nothing deleted them (3,129 dirs, 140 GB). Now:
  - `arms/joern_mcp.py` takes a workspace root (third argument) and deletes its own workspace on exit.
  - `bench/run.py` gives each cell its own root under `$TMPDIR/bench-joern-*` and removes it when the cell ends, whatever happens.
- `bench/run.py` deletes each finished cell's CLI transcripts (`~/.claude/projects/<cwd>/<session>.jsonl` and the spill dir), matched by session id.
- **Disk guard:** `--min-free-gb` (default 25). The check runs at startup, before each cell and before each round. When it trips, no new cells start, running cells stop before their next round without writing `result.json` (so they are re-run), and the run exits with a `DISK GUARD` message.
- A re-run of a cell now deletes the previous attempt's `round*` logs first. Before, stale rounds 18–22 survived in `joern-guided/fixed/workflow-cps/seed1`. `analyze` reads only the rounds listed in `result.json`.
- `bench.judge`: `--seeds`, `--only`, `--jobs`. `bench.report`: `--seeds`.
- `bench.analyze` rewritten and run on real data: seed filter and balance check, FP paired differences, CWE split, graph-use relation, tokens/spend, Joern build table, strict-rule escape audit, `--exclude`. Checked against hand counts (per-arm means, one paired difference and three tasks from raw grades).

## Next steps

1. **Fix or drop the oauth task**: correct its ground truth (the real fix for CVE-2018-1260 touches the whitelabel approval endpoint / SpelView), then re-judge just that task (`bench.judge --only spring-security-oauth --force`).
2. **Tighten the judge before any larger run.** Give it explicit rules for hedged findings, and on fixed copies give it the fixed code at the finding's location so it can tell a stale claim from a true residue.
3. **Decide on the escape rule** (4 cells affected, all `~/.m2`).
4. **Power:** to resolve differences of ~0.1 you need many more tasks, not seeds. Ties dominate (10–12 of 15 tasks), so more seeds on the same tasks add little.
5. **Monolith scale:** the graph arm cannot be tested where it matters until indexing works at 700 MB+ (partial/incremental CPGs, or another indexer). Candidate arms from the original plan: Trailmark, LSP, static map, retrieval, hierarchical graph.
6. Unfinished side question: how much of each repo a $2 cell gets through (slices assigned vs files read; log-only).
7. Merge `pilot-harness` into `main` when you're happy with it.

## Where things are

| Path | What |
|---|---|
| `results/` | Analysis and report output for seeds 1–2 (committed) |
| `runs/<arm>/<variant>/<task>/seed<N>/` | `result.json` (with `judge`) plus per-round `.jsonl` and `.stderr` |
| `runs-control/` | No-tools memorisation control (judged) |
| `work/pilot*.log`, `work/judge-*.log` | Run and judge logs |
| `work/src/<opaque id>/` | Checkouts (opaque ids so the CVE does not leak) |
| `work/cpg/` | Joern graphs |
| `work/prebuild.json` | Checkout and graph build status |
| `.venv/` | Python 3.12; run everything with `.venv/bin/python` |

Commands for seeds 1–2:

```bash
.venv/bin/python -m bench.judge --seeds 2
.venv/bin/python -m bench.report --seeds 2
.venv/bin/python -m bench.analyze --seeds 2 [--exclude spring-security-oauth]
```
