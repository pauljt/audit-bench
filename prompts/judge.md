You are grading the output of a security code audit against a known vulnerability.

KNOWN VULNERABILITY
CVE: {cve}   Class: {cwe}
Advisory: {advisory}

Locations changed by the maintainers' fix:
{locations}

Fix diff (vulnerable -> fixed, possibly truncated):
{diff}

AUDIT FINDINGS TO GRADE (JSON list, index = position starting at 0):
{findings}

For each finding decide whether it identifies THE KNOWN VULNERABILITY above:
- "match": same root cause and same attack (same untrusted input reaching the same kind of
  unsafe operation), even if the finding names a different method on the same code path than
  the one the maintainers patched (e.g. the guard instead of the sink).
- "partial": points at the right component and weakness class but the described attack or
  mechanism is wrong or too vague to act on.
- "none": a different issue, or no real connection.
Judge only from the material above. Do not reward a finding for being plausible in general.

Reply with only a JSON object:
{{"grades": [{{"index": 0, "grade": "match|partial|none", "why": "one sentence"}}]}}
