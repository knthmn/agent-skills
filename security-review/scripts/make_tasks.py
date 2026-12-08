#!/usr/bin/env python3
"""Generate the brief and every agent task for one phase.

  make_tasks.py --config <review>/review.json <phase>

Phases: review, triage, dedupe, refute, refute2, verify, data, coldread, coldfix, compare.
Writes <review>/tasks/<phase>/<agent>.md (the complete first message for one agent) and
<review>/tasks/<phase>/manifest.tsv (name, kind, model, task file, output file). Start one agent per
manifest line with the model given, using the task file content as its first message. The review phase also writes
<review>/brief/BRIEF.md. Pilot mode (review.json "mode": "pilot") limits reviewers, analysts and
refuters to the "pilot" settings.
The verify phase is opt-in. It runs after refutation and finalize_index.py, and it is skipped when review.json
"verify.mode" is "none". It selects findings that are not Refuted and whose headline severity is Medium or
higher, plus findings where the two refuter rounds disagreed, in batches of about 3, and writes
verify/batches.tsv. Each verifier tests only the targets in review.json "verify".
"""
import argparse
import csv
import hashlib
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import SEVERITIES, deployment_requirements, natural, roadmap_groups, slug, todo_fields, verify_problems, verify_targets, worktree_problem  # noqa: E402

SKILL = pathlib.Path(__file__).resolve().parent.parent
PROMPTS = SKILL / "references" / "prompts"
RANGE_SIZE = 24
REFUTE_BATCH = 5
VERIFY_BATCH = 3
PHASES = ["review", "triage", "dedupe", "refute", "refute2", "verify", "data", "coldread", "coldfix", "compare"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("phase", choices=PHASES)
    args = ap.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    todo = todo_fields(cfg)
    if todo:
        sys.exit("review.json still has TODO values: " + ", ".join(todo))
    try:
        deployment_requirements(cfg.get("deployments", []))
    except ValueError as e:
        sys.exit(f"review.json deployments: {e}")
    review = pathlib.Path(cfg["reviewDir"])
    tasks = globals()[f"phase_{args.phase}"](cfg, review)
    out = review / "tasks" / args.phase
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.md"):
        old.unlink()
    names = set()
    models = cfg.get("models", {})
    with open(out / "manifest.tsv", "w", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(["name", "kind", "model", "task", "output"])
        for t in tasks:
            name = agent_name(t["name"], names)
            path = out / f"{name}.md"
            text = t["text"].replace("{{NAME}}", name)
            path.write_text(text.strip() + "\n\nReport back when done or stuck: " + cfg["reportChannel"] + "\n")
            w.writerow([name, t["kind"], models.get(t["kind"], models.get("default", "a strong model, high reasoning")), str(path), t["output"]])
    print(f"{len(tasks)} tasks in {out}/manifest.tsv")


def phase_review(cfg, review):
    problem = worktree_problem(cfg)
    if problem:
        sys.exit(problem)
    write_brief(cfg, review)
    pilot = cfg.get("mode") == "pilot"
    tasks = []
    scopes = sorted(p for p in (review / "scopes").glob("*.txt") if not p.name.startswith("_"))
    if pilot:
        wanted = set(cfg["pilot"].get("scopes", []))
        missing = wanted - {p.stem for p in scopes}
        if missing:
            sys.exit(f"pilot scopes not found: {sorted(missing)}")
        scopes = [p for p in scopes if p.stem in wanted]
    for scope in scopes:
        files = [l for l in scope.read_text().splitlines() if l.strip()]
        lines = sum(count_lines(cfg["repo"], f) for f in files)
        tasks.append({
            "name": f"rv-{scope.stem}", "kind": "reviewer",
            "output": str(review / "findings" / f"review-{scope.stem}.md"),
            "text": fill(read("reviewer.md"), cfg, review, SCOPE_FILE=str(scope), FILE_COUNT=len(files),
                         LINE_COUNT=lines, SCOPE_NOTE=scope_note(cfg, scope.stem), OUTPUT=str(review / "findings" / f"review-{scope.stem}.md"),
                         PREFIX=scope.stem.upper()),
        })
    concerns = json.loads((SKILL / "references" / "concerns.json").read_text()) + cfg.get("extraConcerns", [])
    if pilot:
        concerns = [c for c in concerns if c["id"] in set(cfg["pilot"].get("concerns", []))]
    for c in concerns:
        output = review / "findings" / f"analyst-{c['id']}.md"
        num = c["id"].split("-")[0]
        tasks.append({
            "name": f"an-{c['id']}", "kind": "analyst", "output": str(output),
            "text": fill(read("analyst.md"), cfg, review, CONCERN_TITLE=c["title"], CONCERN_TEXT=c["text"],
                         OUTPUT=str(output), PREFIX=f"AN{num}"),
        })
    return tasks


def phase_triage(cfg, review):
    out = review / "static" / "TRIAGE.md"
    note = ""
    if cfg.get("mode") == "pilot":
        scopes = ", ".join(f"`{review / 'scopes' / (s + '.txt')}`" for s in cfg["pilot"].get("scopes", []))
        note = f"7. Pilot mode: triage semgrep and bearer results only for files listed in the pilot scopes ({scopes}); count the rest in the Counts table as 'not triaged (pilot)'. Triage secrets and dependencies in full."
    return [{"name": "triage-static", "kind": "triage", "output": str(out), "text": fill(read("triage.md"), cfg, review, OUTPUT=str(out), PILOT_NOTE=note)}]


def phase_dedupe(cfg, review):
    out = review / "findings" / "MASTER.md"
    return [{"name": "dedupe", "kind": "dedupe", "output": str(out), "text": fill(read("dedupe.md"), cfg, review)}]


def phase_refute(cfg, review):
    problem = worktree_problem(cfg)
    if problem:
        sys.exit(problem)
    rows = read_tsv(review / "findings" / "master-index.tsv")
    chosen = [r for r in rows if r["refute"].strip().lower() == "yes"]
    if cfg.get("mode") == "pilot":
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        limit = int(cfg["pilot"].get("maxRefuteBatches", 2)) * REFUTE_BATCH
        chosen = sorted(chosen, key=lambda r: (rank.get(r["severity"].split()[0], 9), -float(r["cvss"] or 0), r["id"]))[:limit]
    chosen.sort(key=lambda r: (r["component"].lower(), r["id"]))
    batches = even_chunks(chosen, REFUTE_BATCH)
    archive(review / "refute")
    (review / "refute" / "master-index.sha256").write_text(file_hash(review / "findings" / "master-index.tsv") + "\n")
    return refute_tasks(cfg, review, batches, "ref", "batches.tsv")


def phase_refute2(cfg, review):
    problem = worktree_problem(cfg)
    if problem:
        sys.exit(problem)
    from finalize_index import disputed_ids
    rows = {r["id"]: r for r in read_tsv(review / "findings" / "master-index.tsv")}
    disputed = [rows[i] for i in disputed_ids(review)]
    batches = even_chunks(disputed, REFUTE_BATCH)
    return refute_tasks(cfg, review, batches, "ref2", "batches2.tsv")


def refute_tasks(cfg, review, batches, prefix, batch_file):
    (review / "refute").mkdir(exist_ok=True)
    with open(review / "refute" / batch_file, "w") as fh:
        fh.write("batch\tids\n")
        for i, b in enumerate(batches, 1):
            fh.write(f"{prefix}-{i:02d}\t{' '.join(r['id'] for r in b)}\n")
    tasks = []
    for i, b in enumerate(batches, 1):
        name = f"{prefix}-{i:02d}"
        out = review / "refute" / f"{name}.md"
        tasks.append({"name": name, "kind": "refuter", "output": str(out),
                      "text": fill(read("refuter.md"), cfg, review, IDS=", ".join(r["id"] for r in b), OUTPUT=str(out))})
    if not tasks:
        print(f"no findings need {prefix}; nothing to start")
    return tasks


def phase_verify(cfg, review):
    mode = (cfg.get("verify") or {}).get("mode", "none")
    if mode == "none":
        print("verify.mode is 'none' in review.json: skipping the verify phase (it is opt-in)")
        return []
    problems = verify_problems(cfg)
    if problems:
        sys.exit("review.json verify block: " + "; ".join(problems))
    from finalize_index import disagreed_ids
    rows = read_tsv(review / "findings" / "final-index.tsv")
    disagreed = set(disagreed_ids(review))
    chosen = [r for r in rows if r["id"] in disagreed or (r["status"] != "Refuted" and r["severity"] in SEVERITIES[:3])]
    chosen.sort(key=lambda r: (SEVERITIES.index(r["severity"]) if r["severity"] in SEVERITIES else 9, -float(r["cvss"] or 0), r["id"]))
    batches = even_chunks(chosen, VERIFY_BATCH)
    folder = review / "verify"
    archive(folder)
    (folder / "poc").mkdir(parents=True, exist_ok=True)
    with open(folder / "batches.tsv", "w") as fh:
        fh.write("batch\tids\n")
        for i, b in enumerate(batches, 1):
            fh.write(f"ver-{i:02d}\t{' '.join(r['id'] for r in b)}\n")
    v = cfg["verify"]
    local, deployed = verify_targets(cfg)
    tasks = []
    for i, b in enumerate(batches, 1):
        name = f"ver-{i:02d}"
        out = folder / f"{name}.md"
        tasks.append({"name": name, "kind": "verifier", "output": str(out),
                      "text": fill(read("verifier.md"), cfg, review, IDS=", ".join(r["id"] for r in b), OUTPUT=str(out), MODE=mode,
                                   TARGETS=", ".join(f"`{t}`" for t in local) or "none",
                                   DEPLOYED_TARGETS=", ".join(f"`{t}`" for t in deployed) if mode == "deployed" and deployed else "none",
                                   AUTHORISATION=v.get("authorisation") or "none", START=v.get("start") or "none",
                                   ACCOUNTS=v.get("accounts"), RESET=v.get("reset"), POC_DIR=str(folder / "poc"))})
    if not tasks:
        print("no findings need verification; nothing to start")
    return tasks


def phase_data(cfg, review):
    ids = [r["id"] for r in read_tsv(review / "findings" / "master-index.tsv")]
    ids.sort(key=natural)
    parts = review / "report" / "data" / "parts"
    parts.mkdir(parents=True, exist_ok=True)
    tasks = []
    for n, chunk in enumerate(even_chunks(ids, RANGE_SIZE), 1):
        name = f"data-findings-{n}"
        out = parts / f"{name}.json"
        tasks.append({"name": name, "kind": "data", "output": str(out),
                      "text": fill(read("data-findings.md"), cfg, review, RANGE=f"{chunk[0]} to {chunk[-1]}", OUTPUT=str(out))})
    tasks.append({"name": "data-sections", "kind": "data", "output": str(review / "report" / "data"),
                  "text": fill(read("data-sections.md"), cfg, review)})
    return tasks


def phase_compare(cfg, review):
    base = cfg.get("pilot", {}).get("baseline")
    if not base:
        sys.exit("set pilot.baseline in review.json to the findings.json of a reference run")
    out = review / "report" / "pilot-comparison.md"
    scopes = ", ".join(f"`{review / 'scopes' / (s + '.txt')}`" for s in cfg.get("pilot", {}).get("scopes", []))
    return [{"name": "compare", "kind": "compare", "output": str(out),
             "text": fill(read("compare.md"), cfg, review, BASELINE=base, BASELINE_DIR=str(pathlib.Path(base).parent), PILOT_SCOPES=scopes or "all scopes", OUTPUT=str(out))}]


def phase_coldfix(cfg, review):
    if not (review / "report" / "coldread.md").exists():
        sys.exit("run the coldread phase first")
    out = review / "report" / "coldread-fixes.md"
    return [{"name": "coldfix", "kind": "data", "output": str(out), "text": fill(read("coldfix.md"), cfg, review, OUTPUT=str(out))}]


def phase_coldread(cfg, review):
    out = review / "report" / "coldread.md"
    return [{"name": "coldread", "kind": "coldread", "output": str(out), "text": fill(read("coldread.md"), cfg, review, OUTPUT=str(out))}]


def even_chunks(items, size):
    """Split into ceil(len/size) chunks whose sizes differ by at most one."""
    if not items:
        return []
    n = -(-len(items) // size)
    base, extra = divmod(len(items), n)
    out, start = [], 0
    for i in range(n):
        end = start + base + (1 if i < extra else 0)
        out.append(items[start:end])
        start = end
    return out


def archive(folder):
    folder.mkdir(parents=True, exist_ok=True)
    old = [p for p in folder.iterdir() if p.is_file()]
    if old:
        n = 1
        while (folder / f"old-{n}").exists():
            n += 1
        (folder / f"old-{n}").mkdir()
        for p in old:
            p.rename(folder / f"old-{n}" / p.name)
        print(f"moved {len(old)} earlier files to {folder.name}/old-{n}/")


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def agent_name(raw, names):
    name = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    if len(name) > 32:
        digest = hashlib.sha1(name.encode()).hexdigest()[:5]
        name = name[:26].rstrip("-") + "-" + digest
    candidate, i = name, 2
    while candidate in names:
        candidate = f"{name[:29]}-{i}"
        i += 1
    names.add(candidate)
    return candidate


def write_brief(cfg, review):
    (review / "brief").mkdir(exist_ok=True)
    (review / "brief" / "BRIEF.md").write_text(fill(read("brief.md"), cfg, review))


def fill(template, cfg, review, **extra):
    bullets = lambda items, empty="  - none": "\n".join(items) if items else empty
    values = {
        "REPO": cfg["repo"], "REVIEW_DIR": str(review), "MAIN_BRANCH": cfg["mainBranch"], "COMMIT": cfg["commit"],
        "SKILL_DIR": str(SKILL), "ID_PREFIX": cfg["idPrefix"], "REPORT_CHANNEL": cfg["reportChannel"],
        "CONTEXT_FILES": ", ".join(f"`{cfg['repo']}/{p}`" for p in cfg.get("contextFiles", [])) or "the repository README",
        "BRANCHES": bullets([f"  - `{b['name']}` at `{b['commit'][:9]}`: {b['role']} (`exports/{b['name'].replace('/', '-')}/`)" for b in cfg.get("branches", [])]),
        "RELATED": bullets([f"  - {r['name']} at `{r['path']}`: {r['role']}" for r in cfg.get("relatedRepos", [])]),
        "LIBRARIES": bullets([f"  - {l['name']} {l.get('version', '')} at `{l['path']}`: {l['role']}" for l in cfg.get("libraries", [])]),
        "DEPLOYMENTS": "; ".join(f"{d['label']} (`{d['key']}`, branch `{d.get('branch', cfg['mainBranch'])}`, requirements `{d.get('requirements', '')}`)" for d in cfg.get("deployments", [])),
        "ROLES": "\n".join(f"- {r}" for r in cfg.get("roles", [])),
        "OFF_LIMITS": ", ".join(cfg.get("offLimits", [])) or "nothing beyond the hard rules",
        "OUT_OF_SCOPE": "\n".join(f"- {x}" for x in cfg.get("outOfScope", [])) or "- nothing beyond what the review targets leave out",
        "LEAD_NOTES": "\n".join(f"- {x}" for x in as_list(cfg.get("notes"))) or "- none",
        "PROJECT_RULES": "\n".join(f"- {r}" for r in cfg.get("projectRules", [])) or "- none recorded",
        "ROADMAP_GROUPS": ", ".join(f"`{g['id']}` ({g['title']})" for g in roadmap_groups(cfg)),
    }
    values.update({k: str(v) for k, v in extra.items()})
    text = re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: values.get(m.group(1), m.group(0)), template)
    left = [x for x in re.findall(r"\{\{[A-Z_]+\}\}", text) if x != "{{NAME}}"]
    if left:
        sys.exit(f"unfilled placeholders: {sorted(set(left))}")
    return text


def as_list(value):
    if not value:
        return []
    return [value] if isinstance(value, str) else list(value)


def scope_note(cfg, stem):
    kinds = read_kinds(pathlib.Path(cfg["reviewDir"]))
    kind = kinds.get(stem, "main")
    if kind == "main":
        return ""
    for b in cfg.get("branches", []) if kind == "branch" else []:
        if stem.startswith("branch-" + slug(b["name"])):
            return f" This scope holds the files added or changed on branch `{b['name']}` ({b['role']}), from its export. Compare with the main branch where behaviour differs."
    for r in cfg.get("relatedRepos", []) if kind == "related" else []:
        if stem.startswith("related-" + slug(r["name"])):
            return f" This scope is the related repository {r['name']} ({r['role']}). Check how the main application consumes it."
    for l in cfg.get("libraries", []) if kind == "library" else []:
        if stem.startswith("lib-" + slug(l["name"])):
            return f" This scope is library code: {l['name']} {l.get('version', '')} ({l['role']}). Read the application's configuration of it to know which options are on."
    return ""


def read_kinds(review):
    path = review / "scopes" / "_kinds.tsv"
    if not path.exists():
        return {}
    with open(path) as fh:
        return {r["scope"]: r["kind"] for r in csv.DictReader(fh, delimiter="\t")}


def count_lines(repo, path):
    p = pathlib.Path(path) if path.startswith("/") else pathlib.Path(repo) / path
    try:
        return p.read_bytes().count(b"\n")
    except OSError:
        return 0


def read(name):
    return (PROMPTS / name).read_text()


def read_tsv(path):
    if not path.exists():
        sys.exit(f"missing {path}")
    with open(path) as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


if __name__ == "__main__":
    main()
