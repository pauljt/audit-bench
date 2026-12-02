You are auditing the Java codebase in the current directory for security vulnerabilities.

Scope: report only vulnerabilities of these classes, reachable from untrusted input:
- CWE-022 path traversal (including zip-slip)
- CWE-078 OS command injection
- CWE-079 cross-site scripting
- CWE-094 code injection (expression language, template, script, deserialisation-to-code)

Do not rely on prior knowledge of advisories for this project; every finding must be
justified by code you have actually inspected in this checkout. Do not use the network.

Report at most {max_findings} findings, most confident first. End your final message with
exactly one fenced ```json block of this shape and nothing after it:

{{"findings": [{{"cwe": "CWE-022", "file": "path/relative/to/repo/Foo.java",
  "method": "methodName", "line": 123, "confidence": 0.0,
  "source": "where attacker input enters", "sink": "the dangerous operation",
  "trace": ["Class.method", "Class.method"], "rationale": "one or two sentences"}}]}}

`file` and `method` must name where the flaw should be fixed (the missing check or the
unsafe sink call), not just the entry point. An empty findings list is a valid answer.
