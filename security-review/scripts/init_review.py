#!/usr/bin/env python3
"""Create a review workspace and a review.json skeleton.

  init_review.py --repo <path> --out <review-dir> [--main <branch>] [--branch <name> ...] [--id-prefix ABC-SEC] [--mode full|pilot]

The review dir has no default. If it is inside a git work tree, the script refuses a directory that holds tracked
files, writes a git-ignore guard, and refuses to continue unless git then ignores the directory. The script records the
main branch commit and the commit of every extra branch, and refuses to overwrite an existing review.json.
Fill the TODO fields in review.json before running make_scopes.py and make_tasks.py. The user decides the
security requirements (CR, IR, AR) of each deployment. The verify phase is off ("mode": "none") unless the
user opts in.
"""
import argparse
import json
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import DEFAULT_ROADMAP_GROUPS  # noqa: E402

REQUIREMENTS_TODO = ("TODO: CR:<L|M|H>/IR:<L|M|H>/AR:<L|M|H>. The user decides how much confidentiality, integrity "
                     "and availability matter on this deployment")
LAYOUT = ["brief", "exports", "static", "scopes", "findings", "coverage", "refute", "tasks", "report/data/sections", "report/assets", "report/out"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True, help="review directory; ask the user if no instruction names one")
    ap.add_argument("--main")
    ap.add_argument("--branch", action="append", default=[])
    ap.add_argument("--id-prefix", default="SEC")
    ap.add_argument("--mode", choices=["full", "pilot"], default="full")
    args = ap.parse_args()

    repo = pathlib.Path(args.repo).resolve()
    out = pathlib.Path(args.out).expanduser().resolve()
    config_path = out / "review.json"
    if config_path.exists():
        sys.exit(f"{config_path} exists; edit it instead")
    main_branch = args.main or git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    top = work_tree(out)
    if top and git(top, "ls-files", "--", str(out)):
        sys.exit(f"{out} holds files tracked by git in {top}; choose another review directory")
    for d in LAYOUT:
        (out / d).mkdir(parents=True, exist_ok=True)
    if top:
        guard = out / ".gitignore"
        if not guard.exists():
            guard.write_text("*\n")
        if subprocess.run(["git", "-C", str(top), "check-ignore", "-q", str(config_path)]).returncode != 0:
            sys.exit(f"git in {top} does not ignore {out}; ignore it there or choose a directory outside the work tree")
    config = {
        "title": f"{repo.name} security review",
        "system": "TODO: one-line system description",
        "organisation": "TODO: organisation or team",
        "repo": str(repo),
        "reviewDir": str(out),
        "mainBranch": main_branch,
        "commit": git(repo, "rev-parse", main_branch),
        "branches": [{"name": b, "commit": git(repo, "rev-parse", b), "role": "TODO"} for b in args.branch],
        "relatedRepos": [],
        "libraries": [],
        "contextFiles": [p for p in ["AGENTS.md", "CLAUDE.md", "README.md"] if (repo / p).exists()],
        "idPrefix": args.id_prefix,
        "deployments": [{"key": "prod", "label": "Production", "short": "Production", "branch": main_branch, "requirements": REQUIREMENTS_TODO},
                        {"key": "dev", "label": "Developer machines", "short": "Developer", "branch": main_branch, "requirements": REQUIREMENTS_TODO}],
        "roles": ["unauthenticated visitor", "TODO: each signed-in role", "a user whose access was removed", "a staff or admin user", "an insider with repository or CI access"],
        "offLimits": [],
        "outOfScope": [],
        "notes": [],
        "projectRules": [],
        "extraConcerns": [],
        "reportChannel": "TODO: how agents report back to the lead, for example a session-manager send command",
        "locale": "en",
        "roadmapGroups": DEFAULT_ROADMAP_GROUPS,
        "models": {kind: "TODO: model for this agent kind (a strong model with high reasoning recommended)" for kind in
                   ["reviewer", "analyst", "triage", "dedupe", "refuter", "verifier", "data", "coldread", "compare"]},
        "scopeTarget": 6000,
        "mode": args.mode,
        "pilot": {"scopes": [], "concerns": ["01-access-control", "10-dos-abuse"], "maxRefuteBatches": 2, "baseline": ""},
        "verify": {"mode": "none", "targets": [], "deployedTargets": [], "authorisation": "", "start": "", "accounts": "", "reset": ""},
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n")
    print(f"created {out}\nedit {config_path} (replace every TODO), then run make_scopes.py --config {config_path}")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def work_tree(path):
    """Top of the git work tree that contains path, or None."""
    p = path
    while not p.exists():
        p = p.parent
    r = subprocess.run(["git", "-C", str(p), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return pathlib.Path(r.stdout.strip()) if r.returncode == 0 else None


if __name__ == "__main__":
    main()
