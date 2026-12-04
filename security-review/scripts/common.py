"""Helpers shared by the security-review scripts."""
import ipaddress
import re
import subprocess
import sys
import urllib.parse

sys.dont_write_bytecode = True

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
STATUSES = ["Reproduced", "Confirmed", "Downgraded", "Upgraded", "Refuted", "Unverified"]
VERIFY_MODES = ["none", "local", "deployed"]
REQUIREMENTS = re.compile(r"^CR:[LMH]/IR:[LMH]/AR:[LMH]$")
DEFAULT_ROADMAP_GROUPS = [
    {"id": "now", "title": "Fix now"},
    {"id": "before-release", "title": "Before release"},
    {"id": "next", "title": "Next"},
    {"id": "later", "title": "Later"},
]


def roadmap_groups(cfg):
    return cfg.get("roadmapGroups") or DEFAULT_ROADMAP_GROUPS


def deployment_requirements(deployments):
    """Return {key: "CR:x/IR:x/AR:x"} for a list of deployments. Raise ValueError that names every bad entry."""
    out, problems = {}, []
    for d in deployments or []:
        key = d.get("key") if isinstance(d, dict) else None
        if not key:
            problems.append(f"deployment without a key: {d}")
            continue
        req = str(d.get("requirements") or "").strip()
        if not REQUIREMENTS.match(req):
            problems.append(f"deployment {key}: requirements {req!r} must be CR:<L|M|H>/IR:<L|M|H>/AR:<L|M|H>")
        if key in out:
            problems.append(f"deployment {key} is listed more than once")
        out[key] = req
    if problems:
        raise ValueError("; ".join(problems))
    return out


def parse_environments(text):
    """Parse "key=<modified metrics or ->;key=..." into {key: modified}, with "" for no modified metrics."""
    out = {}
    for item in [p.strip() for p in str(text or "").split(";") if p.strip()]:
        key, sep, mods = item.partition("=")
        key, mods = key.strip(), mods.strip()
        if not sep or not re.match(r"^[A-Za-z0-9_.-]+$", key):
            raise ValueError(f"environments entry {item!r} must be <deployment key>=<modified metrics or ->")
        if key in out:
            raise ValueError(f"environments name deployment {key} more than once")
        out[key] = "" if mods in ("", "-") else mods
    return out


def format_environments(envs):
    return ";".join(f"{k}={v or '-'}" for k, v in envs.items())


def verify_targets(cfg):
    """Return (local targets, deployed targets) from review.json verify, as normalised base URLs."""
    v = cfg.get("verify") or {}
    return [normal_url(t) for t in v.get("targets") or []], [normal_url(t) for t in v.get("deployedTargets") or []]


def verify_problems(cfg):
    """Return the problems in the review.json verify block; an empty list means it is safe to use."""
    v = cfg.get("verify") or {"mode": "none"}
    mode = v.get("mode", "none")
    if mode not in VERIFY_MODES:
        return [f"verify.mode {mode!r} must be one of {VERIFY_MODES}"]
    if mode == "none":
        return []
    problems = []
    local, deployed = verify_targets(cfg)
    for t in local:
        if not is_loopback(t):
            problems.append(f"verify.targets: {t} is not a loopback address (localhost, *.localhost, 127.0.0.0/8 or ::1)")
    if mode == "local" and deployed:
        problems.append("verify.deployedTargets is allowed only in mode 'deployed'")
    if mode == "deployed":
        auth = str(v.get("authorisation") or "")
        if deployed and not auth.strip():
            problems.append("verify.authorisation must name who authorised testing of the deployed targets, when, and the exact hosts")
        elif deployed:
            if not re.search(r"\b\d{4}-\d{2}-\d{2}\b", auth):
                problems.append("verify.authorisation must give the date of the authorisation as YYYY-MM-DD")
            for t in deployed:
                host = urllib.parse.urlsplit(t).hostname or ""
                if host.lower() not in auth.lower():
                    problems.append(f"verify.authorisation does not name the host {host}")
        for t in deployed:
            if is_loopback(t):
                problems.append(f"verify.deployedTargets: {t} is a loopback address; list it in verify.targets")
    for t in local + deployed:
        parts = urllib.parse.urlsplit(t)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            problems.append(f"verify target {t!r} must be an http or https base URL")
    if not local + deployed:
        problems.append(f"verify mode {mode} needs at least one target")
    for key in ["accounts", "reset"] + (["start"] if local else []):
        if not str(v.get(key) or "").strip():
            problems.append(f"verify.{key} is empty; ask the user")
    return problems


def is_loopback(url):
    host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normal_url(url):
    return str(url).strip().rstrip("/")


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
