"""Arms differ ONLY in navigation tooling. Model, prompt and budget are held constant.

An arm = built-in tools + optional MCP servers + optional pre-computed context + an
optional `prepare(repo) -> dict` step whose cost is recorded separately (graph build).
"""
import os, subprocess, time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
JOERN = ROOT / "work" / "tools" / "joern-cli"


def build_joern_cpg(repo: Path) -> dict:
    """Generic recipe, identical for every task: javasrc frontend + default overlays.
    The CPG lives outside the repo so grep/glob cannot see it."""
    cpg = ROOT / "work" / "cpg" / repo.parent.name / (repo.name + ".bin")
    meta = cpg.with_suffix(".json")
    if not meta.exists():
        cpg.parent.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        p = subprocess.run([str(JOERN / "joern-parse"), str(repo), "--language", "javasrc",
                            "-o", str(cpg)], capture_output=True, text=True,
                           env={**os.environ, "JAVA_OPTS": "-Xmx10g"})
        if p.returncode or not cpg.exists():
            raise RuntimeError("joern-parse failed: " + (p.stdout + p.stderr)[-800:])
        import json
        meta.write_text(json.dumps({"seconds": round(time.time() - t0, 1),
                                    "bytes": cpg.stat().st_size}))
    import json
    return {**json.loads(meta.read_text()), "cpg": str(cpg)}

BASE_TOOLS = ["Read", "Grep", "Glob"]


@dataclass
class Arm:
    name: str
    tools: list = field(default_factory=lambda: list(BASE_TOOLS))
    mcp_config: Optional[str] = None      # path to an MCP json, {repo} is substituted
    mcp_allowed: list = field(default_factory=list)  # e.g. ["mcp__joern"]
    prompt_addendum: str = ""             # how to use the extra capability
    prepare: Optional[Callable] = None    # index build; returns {"seconds":..., "bytes":...}
    ready: bool = True


ARMS = {a.name: a for a in [
    Arm("grep"),
    # --- not wired yet: each needs an MCP server config under arms/ and a prepare() step ---
    Arm("lsp", mcp_config="arms/lsp.mcp.json", mcp_allowed=["mcp__lsp"], ready=False,
        prompt_addendum="You also have go-to-definition / find-references via the lsp tools."),
    Arm("joern", mcp_config="arms/joern.mcp.json", mcp_allowed=["mcp__joern__cpgql"],
        prepare=build_joern_cpg,
        prompt_addendum="A Joern code property graph of this repo (call graph, type hierarchy, "
        "data flow) is pre-built. Query it with the mcp__joern__cpgql tool alongside Read/Grep/Glob."),
    Arm("trailmark", mcp_config="arms/trailmark.mcp.json", mcp_allowed=["mcp__trailmark"], ready=False,
        prompt_addendum="A Trailmark code graph of this repo is pre-built; query it with the trailmark tools."),
    Arm("map", ready=False,
        prompt_addendum="A pre-computed map of entry points, sinks and call paths is in .bench/MAP.md. Read it first."),
]}
