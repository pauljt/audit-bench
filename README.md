# audit-bench

Does giving an LLM auditor a code graph beat plain grep, per dollar? Controlled comparison on
CWE-Bench-Java (120 real Java CVEs, whole repositories).

Arms differ only in navigation tooling (`bench/arms.py`): `grep` (Read/Grep/Glob) and `joern`
(the same plus a CPGQL query tool over a pre-built code property graph). `lsp`, `trailmark`
and `map` are declared but not wired.

    pip install -r requirements.txt          # mcp<2
    # Joern: unpack joern-cli-linux-x86_64.zip (version in arms/JOERN_VERSION) to work/tools/
    # Dataset: git clone https://github.com/iris-sast/cwe-bench-java vendor/cwe-bench-java
    python -m bench.run --tasks <slug...> --arms grep joern --variants vuln fixed --seeds 3 --budget-usd 2
    python -m bench.judge
    python -m bench.report

Design rules
- Every cell is pushed to spend its dollar budget (multi-round "keep auditing"), with findings
  checkpointed per round, so arms are compared at equal spend.
- A cell is invalid, excluded and re-run if the model produced no parseable output, errored,
  or the arm's tool server did not connect. Failures are never scored as "found nothing".
- Scoring is an LLM judge that sees the advisory and fix diff but not the arm. The fixed
  checkout gives the false-positive rate. File-level location match is kept as a lower bound.
- Index build time is recorded separately from audit spend.
