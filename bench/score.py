"""Deterministic scoring against CWE-Bench-Java fix locations.

A task is detected (IRIS convention) if any finding lands on a fixed file / method.
On the 'fixed' variant the same hit counts as a false positive.
"""


def _norm(p):
    return (p or "").replace("\\", "/").lstrip("./")


def _same_file(a, b):
    a, b = _norm(a), _norm(b)
    return bool(a) and bool(b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def score_run(task, findings):
    file_rank = method_rank = None
    cwe_match = False
    for i, f in enumerate(findings, 1):
        if not isinstance(f, dict):
            continue
        for t in task.truth:
            if not _same_file(f.get("file"), t["file"]):
                continue
            file_rank = file_rank or i
            m = (f.get("method") or "").split("(")[0].split(".")[-1].strip()
            if t["method"] and m == t["method"]:
                method_rank = method_rank or i
                cwe_match = cwe_match or f.get("cwe") == task.cwe
    return {"n_findings": len(findings), "file_hit": file_rank is not None,
            "method_hit": method_rank is not None, "file_rank": file_rank,
            "method_rank": method_rank, "cwe_match": cwe_match,
            "n_truth_methods": len({(t["file"], t["method"]) for t in task.truth})}
