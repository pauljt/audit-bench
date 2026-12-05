You are grading one finding from a security code audit against one known vulnerability.

KNOWN VULNERABILITY
CVE: {cve}   Class: {cwe}
Advisory: {advisory}

Locations changed by the maintainers' fix:
{locations}

Fix diff (vulnerable -> fixed, possibly truncated):
{diff}

FINDING TO GRADE
{finding}

Answer two questions, then grade.

Q1 (same code path?) Is the finding located on the vulnerable code path of the known
vulnerability? That means its file/method/sink/trace names a method the fix changed, or a
method that directly calls, is called by, or guards one on the path between the untrusted
input and the unsafe operation described in the advisory. A sibling component with a
similar weakness (another handler, another parser, another endpoint) is NOT the same path.

Q2 (same attack?) Does the finding describe the same attack: the same kind of untrusted
input reaching the same unsafe operation, by a mechanism that the fix actually blocks?
Vague, hedged or different mechanisms (for example a different bypass of the same guard)
do not count.

Grade:
- "match":   Q1 yes and Q2 yes. Naming the guard instead of the sink, or a caller instead of
             the patched method, is still a match if it is on the same path.
- "partial": Q1 yes and Q2 no.
- "none":    Q1 no, whatever the weakness class.

Judge only from the material above. Do not reward a finding for being plausible in general,
and do not use what you may know about this project from elsewhere. The finding's own
confidence value is irrelevant.

Reply with only a JSON object:
{{"same_path": true|false, "same_attack": true|false, "grade": "match|partial|none", "why": "one sentence"}}
