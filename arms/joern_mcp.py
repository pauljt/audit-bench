"""MCP server exposing one tool: run a CPGQL query against a pre-built Joern CPG.

  python arms/joern_mcp.py <cpg.bin> <joern-cli-dir> [workspace-root]
Joern boots in the background; the first query waits for it. Joern copies the graph into its
workspace on importCpg, so every server start costs a graph-sized directory: it is made under
workspace-root (the harness gives each cell its own and removes it when the cell ends) and
deleted again when this server exits.
"""
import atexit, json, os, re, shutil, signal, socket, tempfile, subprocess, sys, threading, time, urllib.request
from mcp.server.fastmcp import FastMCP

CPG, JOERN = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
WS_ROOT = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
if WS_ROOT:
    os.makedirs(WS_ROOT, exist_ok=True)
WS = tempfile.mkdtemp(prefix="joern-ws-", dir=WS_ROOT)  # out of the audited repo
MAX_CHARS = 20000
ANSI = re.compile(r"\x1b\[[0-9;]*m")
mcp = FastMCP("joern")
_state = {"ready": False, "error": None}


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


PORT = _free_port()


def _post(query, timeout):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/query-sync",
                                 data=json.dumps({"query": query}).encode(),
                                 headers={"content-type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())


def _boot():
    env = {**os.environ, "JAVA_OPTS": os.environ.get("JOERN_JAVA_OPTS", "-Xmx8g")}
    proc = subprocess.Popen([f"{JOERN}/joern", "--server", "--server-host", "127.0.0.1",
                             "--server-port", str(PORT)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=env,
                            cwd=WS,
                            start_new_session=True)  # own process group: joern is a wrapper script
    _state["pgid"] = proc.pid
    for _ in range(150):
        try:
            _post("1", 5); break
        except Exception:
            time.sleep(1)
    else:
        _state["error"] = "Joern server did not start"; return
    try:
        r = _post(f'importCpg("{CPG}")', 900)
        if "Some(" not in r.get("stdout", ""):
            _state["error"] = "importCpg failed: " + r.get("stdout", "")[-500:]
    except Exception as e:
        _state["error"] = f"importCpg failed: {e}"
    _state["ready"] = True


def _cleanup(*_):
    if _state.get("pgid"):
        try:
            os.killpg(_state["pgid"], signal.SIGKILL)
        except ProcessLookupError:
            pass
    shutil.rmtree(WS, ignore_errors=True)
    os._exit(0)


atexit.register(_cleanup)
signal.signal(signal.SIGTERM, _cleanup)
def _boot_safe():
    try:
        _boot()
    except Exception as e:  # a failed boot must surface as a tool error, not a hang
        _state["error"] = f"Joern boot failed: {e}"
    _state["ready"] = True


threading.Thread(target=_boot_safe, daemon=True).start()


@mcp.tool()
def cpgql(query: str) -> str:
    """Run a CPGQL (Joern, Scala) query against the code property graph of this repository.
    The graph is loaded as `cpg`. Results are truncated to 20k characters, so project to the
    fields you need and end with `.l` or `.take(n).l`. Timeout 180s. File names are relative
    to the repo root. Examples:
      cpg.method.name("unzip.*").map(m => (m.fullName, m.filename, m.lineNumber)).l
      cpg.method.fullNameExact("a.B.c:void(java.lang.String)").caller.fullName.l       // callers
      cpg.method.name("handle").callee.fullName.dedup.l                                // callees
      cpg.call.name("exec").map(c => (c.code, c.method.fullName, c.lineNumber)).l      // call sites
      cpg.typeDecl.name("Foo").method.name.l ; cpg.typeDecl.name("Foo").derivedTypeDecl.name.l
      cpg.annotation.name("Path|GET|POST|RequestMapping").method.fullName.l            // entry points
      def src = cpg.method.name("doGet").parameter; def snk = cpg.call.name("exec").argument
      snk.reachableByFlows(src).map(_.elements.map(e => (e.code, e.location.methodShortName, e.lineNumber)).l).take(5).l
      cpg.method.name("readEntry").repeat(_.caller)(_.maxDepth(4).emit).fullName.dedup.l  // transitive callers
    """
    while not _state["ready"]:
        time.sleep(1)
    if _state["error"]:
        return "ERROR: " + _state["error"]
    try:
        r = _post(query, 180)
    except Exception as e:
        return f"ERROR: query failed or timed out ({e})"
    out = ANSI.sub("", r.get("stdout", ""))
    if len(out) > MAX_CHARS:
        out = out[:MAX_CHARS] + f"\n... [truncated, {len(out)} chars total; narrow the query]"
    return out or "(empty result)"


if __name__ == "__main__":
    mcp.run()
