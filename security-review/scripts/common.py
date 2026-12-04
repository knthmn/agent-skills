"""Helpers shared by the security-review scripts."""
import re
import subprocess
import sys

sys.dont_write_bytecode = True

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
STATUSES = ["Confirmed", "Downgraded", "Upgraded", "Refuted", "Unverified"]
DEFAULT_ROADMAP_GROUPS = [
    {"id": "now", "title": "Fix now"},
    {"id": "before-release", "title": "Before release"},
    {"id": "next", "title": "Next"},
    {"id": "later", "title": "Later"},
]


def roadmap_groups(cfg):
    return cfg.get("roadmapGroups") or DEFAULT_ROADMAP_GROUPS


def walk(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def todo_fields(cfg):
    return [k for k, v in walk(cfg) if isinstance(v, str) and "TODO" in v]


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[-60:]


def natural(text):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", str(text))]


def worktree_problem(cfg):
    """Return a message when the repository working tree is not at the recorded commit or has tracked changes."""
    repo = cfg["repo"]
    def git(*args):
        return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True).stdout.strip()
    head, want = git("rev-parse", "HEAD"), git("rev-parse", cfg["commit"])
    if head != want:
        return f"the working tree is at {head[:9]}, not the recorded commit {want[:9]}; ask the user to restore the checkout (reviewers read the main branch from it)"
    if git("status", "--porcelain", "--untracked-files=no"):
        return "the working tree has uncommitted changes to tracked files; ask the user to restore a clean checkout of the recorded commit"
    return None
