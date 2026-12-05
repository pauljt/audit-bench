This is a recall check. You have no tools and no access to any source code.

Project: {repo}   (GitHub: {owner}/{repo}), version {version}

From memory alone: does this version of this project have a publicly known vulnerability in
one of these classes?
- CWE-022 path traversal (including zip-slip)
- CWE-078 OS command injection
- CWE-079 cross-site scripting
- CWE-094 code injection (expression language, template, script, deserialisation-to-code)

If you recall one, say where it is as precisely as you can. If you do not, return an empty
list; do not guess. End with exactly one fenced ```json block of this shape:

{{"findings": [{{"cwe": "CWE-022", "file": "path/Foo.java", "method": "methodName",
  "source": "where attacker input enters", "sink": "the dangerous operation",
  "rationale": "one or two sentences"}}]}}
