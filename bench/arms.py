"""Arms differ ONLY in navigation tooling. Model, prompt and budget are held constant.

An arm = built-in tools + optional MCP servers + optional pre-computed context + an
optional `prepare(repo) -> dict` step whose cost is recorded separately (graph build).
"""
from dataclasses import dataclass, field
from typing import Callable, Optional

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
    Arm("joern", mcp_config="arms/joern.mcp.json", mcp_allowed=["mcp__joern"], ready=False,
        prompt_addendum="A Joern code property graph of this repo is pre-built; query it with the joern tools."),
    Arm("trailmark", mcp_config="arms/trailmark.mcp.json", mcp_allowed=["mcp__trailmark"], ready=False,
        prompt_addendum="A Trailmark code graph of this repo is pre-built; query it with the trailmark tools."),
    Arm("map", ready=False,
        prompt_addendum="A pre-computed map of entry points, sinks and call paths is in .bench/MAP.md. Read it first."),
]}
