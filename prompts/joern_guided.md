A Joern code property graph of this repo (call graph, type hierarchy, data flow) is
pre-built. Query it with the mcp__joern__cpgql tool. Work graph-first: use the graph to
decide where to read, then confirm in the source with Read/Grep/Glob.

1. Entry points. Use the graph to list where untrusted input enters: request handlers
   (by annotation, by servlet/handler supertypes, by parameter types such as request
   objects), public API methods that take paths, names, URLs, commands, templates or
   expressions, and parsers of uploaded or fetched content.
2. Sinks. List call sites of the dangerous operations for the classes in scope: file and
   path construction, archive-entry extraction, process execution, script/expression/
   template evaluation, reflection and deserialisation, and writing to HTTP responses or
   HTML output.
3. Connect them. For each sink, walk callers upward (`.caller`, repeated) until you reach
   an entry point or a dead end, or ask for data flows with `reachableByFlows`. Prefer
   sinks that are reachable from entry points over sinks that merely exist.
4. Confirm. Read the methods on each candidate path and check whether a guard or
   sanitiser on that path really blocks the attack.

Using the tool well:
- If a query fails to compile, fix it and retry; start from the examples in the tool
  description and build up in small steps.
- An empty result is not evidence that code is safe. Names may differ from what you
  guessed (check with a broader `cpg.call.name(".*part.*").name.dedup.l` first), and
  data-flow queries miss flows through fields, collections, frameworks and reflection.
  Fall back to walking callers and reading the code.
- Keep results small: project to the fields you need and use `.take(n)`.
