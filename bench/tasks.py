"""CWE-Bench-Java task loading and checkout (vulnerable + fixed variants)."""
import csv, shutil, subprocess
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "vendor" / "cwe-bench-java" / "data"
WORK = ROOT / "work"


@dataclass
class Task:
    slug: str
    cve: str
    cwe: str
    url: str
    buggy_commit: str
    fix_commits: list
    truth: list = field(default_factory=list)  # [{file, class, method}]

    @property
    def truth_files(self):
        return {t["file"] for t in self.truth}


def load_tasks():
    fixes = {}
    for r in csv.DictReader(open(DATA / "fix_info.csv")):
        if "/test/" in "/" + r["file"]:  # fix commits also touch tests; not ground truth
            continue
        fixes.setdefault(r["project_slug"], []).append(
            {"file": r["file"], "class": r["class"], "method": r["method"]})
    tasks = {}
    for r in csv.DictReader(open(DATA / "project_info.csv")):
        tasks[r["project_slug"]] = Task(
            slug=r["project_slug"], cve=r["cve_id"], cwe=r["cwe_id"], url=r["github_url"],
            buggy_commit=r["buggy_commit_id"], fix_commits=r["fix_commit_ids"].split(";"),
            truth=fixes.get(r["project_slug"], []))
    return tasks


def _git(*args, cwd=None):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def checkout(task: Task, variant: str) -> Path:
    """variant: 'vuln' (buggy commit) or 'fixed' (last fix commit). .git is removed so the
    agent cannot read history or diff against the fix."""
    assert variant in ("vuln", "fixed")
    dest = WORK / "src" / variant / task.slug
    if (dest / ".bench-ready").exists():
        return dest
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    commit = task.buggy_commit if variant == "vuln" else task.fix_commits[-1]
    _git("init", "-q", cwd=dest)
    _git("remote", "add", "origin", task.url, cwd=dest)
    _git("fetch", "-q", "--depth", "1", "origin", commit, cwd=dest)
    _git("checkout", "-q", "FETCH_HEAD", cwd=dest)
    shutil.rmtree(dest / ".git")
    (dest / ".bench-ready").write_text(commit)
    return dest


def repo_stats(path: Path):
    files = [p for p in path.rglob("*.java") if p.is_file()]
    return {"java_files": len(files), "java_bytes": sum(p.stat().st_size for p in files)}
