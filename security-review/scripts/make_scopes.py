#!/usr/bin/env python3
"""Split the review targets into reviewer scopes of about N lines.

  make_scopes.py --config <review-dir>/review.json

Main branch: tracked text files of the repo, grouped by directory, about `scopeTarget` lines per scope.
Extra branches: files added or changed against the main branch, read from a git-archive export.
Related repositories and libraries: their text files.
Writes <review>/scopes/<name>.txt (one path per line, relative to the repo root or absolute for
out-of-repo files), _all.txt (main-branch files), _counts.tsv and _kinds.tsv (scope name and kind:
main, branch, related or library) and _files.tsv (path and scope, to find the scope of a file). Exports every branch at its recorded commit into exports/<branch>/.
Fails when review.json still has TODO values, or when the working tree is not at the recorded main commit
or has uncommitted changes to tracked files (reviewers read the main branch from the working tree; the
user prepares that checkout and keeps it unchanged until the refute phase ends).
"""
import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import slug, todo_fields, worktree_problem  # noqa: E402

BINARY = re.compile(r"\.(png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|mp4|webm|mov|mp3|wav|ogg|woff2?|ttf|otf|eot|pdf|zip|gz|tgz|jar|wasm|bin|exe|dll|so|dylib|map)$")
EXCLUDES = [re.compile(p) for p in [
    r"\.(png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|mp4|webm|mov|mp3|wav|ogg|woff2?|ttf|otf|eot|pdf|zip|gz|tgz|jar|wasm|bin|exe|dll|so|dylib|map)$",
    r"(^|/)(locales?|i18n)/",
    r"\.po$",
    r"(^|/)(pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb?|Cargo\.lock|poetry\.lock|uv\.lock|Gemfile\.lock|composer\.lock|go\.sum)$",
    r"(^|/)(dist|build|vendor|node_modules|\.git)/",
    r"\.min\.(js|css)$",
    r"\.d\.(m|c)?ts$",
]]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    todo = todo_fields(cfg)
    if todo:
        sys.exit("review.json still has TODO values: " + ", ".join(todo))
    repo, review = pathlib.Path(cfg["repo"]), pathlib.Path(cfg["reviewDir"])
    problem = worktree_problem(cfg)
    if problem:
        sys.exit(problem)
    target = int(cfg.get("scopeTarget", 6000))
    out = review / "scopes"
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.txt"):
        old.unlink()

    files = [f for f in git(repo, "ls-tree", "-r", "-z", "--name-only", cfg["commit"]).split("\0") if f]
    counted = [(p, n) for p in files if not excluded(p) for n in [line_count_git(repo, cfg["commit"], p)] if n is not None]
    (out / "_all.txt").write_text("".join(p + "\n" for p, _ in counted))
    (out / "_counts.tsv").write_text("".join(f"{n}\t{p}\n" for p, n in counted))

    names = set()
    total_files = total_lines = 0
    rows = []
    for prefix, items in merge_small(split_tree(counted, target), target):
        rows.append(write_scope(out, unique(slug(prefix) or "root", names), items) + ("main",))
    for b in cfg.get("branches", []):
        export = export_ref(repo, review, b["name"], b["commit"])
        changed = [p for p in git(repo, "diff", "-z", "--name-only", "--diff-filter=AMR", f"{cfg['commit']}...{b['commit']}").split("\0") if p]
        rel = export.relative_to(repo) if is_inside(export, repo) else export
        items = [(f"{rel}/{p}", n) for p in changed if not excluded(p) for n in [line_count(export / p)] if n is not None]
        rows += [r + ("branch",) for r in chunked(out, f"branch-{slug(b['name'])}", items, target, names)]
    for kind, key in [("related", "relatedRepos"), ("library", "libraries")]:
        for r in cfg.get(key, []):
            base = pathlib.Path(r["path"])
            paths = r.get("files") or [str(p.relative_to(base)) for p in sorted(base.rglob("*")) if p.is_file()]
            keep = (lambda p: not BINARY.search(p) and "/node_modules/" not in f"/{p}") if kind == "library" else (lambda p: not excluded(p))
            if r.get("files"):
                keep = lambda p: True
            shown = (lambda p, base=base: str((base / p).relative_to(repo))) if is_inside(base, repo) else (lambda p, base=base: str(base / p))
            items = [(shown(p), n) for p in paths if keep(p) for n in [line_count(base / p)] if n is not None]
            if sum(n for _, n in items) < 200:
                print(f"warning: {kind} {r['name']} has only {sum(n for _, n in items)} text lines; list its files explicitly with 'files'", file=sys.stderr)
            rows += [x + (kind,) for x in chunked(out, f"{'lib' if kind == 'library' else kind}-{slug(r['name'])}", items, target, names)]
    (out / "_kinds.tsv").write_text("scope\tkind\n" + "".join(f"{name}\t{kind}\n" for _, _, name, kind in rows))
    lines = ["path\tscope\n"]
    for _, _, name, _ in rows:
        lines += [f"{p}\t{name}\n" for p in (out / f"{name}.txt").read_text().splitlines() if p]
    (out / "_files.tsv").write_text("".join(lines))
    for lines, nfiles, name, _ in rows:
        total_files += nfiles
        total_lines += lines
        print(f"{lines:7d} lines {nfiles:4d} files  {name}")
    print(f"{len(rows)} scopes, {total_files} files, {total_lines} lines")


def excluded(path):
    return any(rx.search(path) for rx in EXCLUDES)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def line_count_git(repo, commit, path):
    data = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{path}"], capture_output=True).stdout
    return count(data)


def line_count(path):
    try:
        return count(pathlib.Path(path).read_bytes()) if pathlib.Path(path).is_file() else None
    except OSError:
        return None


def count(data):
    if b"\0" in data[:8192]:
        return None
    return data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)


def export_ref(repo, review, name, commit):
    target = review / "exports" / name.replace("/", "-")
    stamp = review / "exports" / f".{name.replace('/', '-')}.commit"
    full = git(repo, "rev-parse", commit).strip()
    if target.exists() and stamp.exists() and stamp.read_text().strip() == full:
        return target
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    archive = subprocess.run(["git", "-C", str(repo), "archive", full], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(target)], input=archive, check=True)
    stamp.write_text(full + "\n")
    return target


def split_tree(counted, target):
    root = {"files": [], "dirs": {}}
    for path, n in counted:
        node = root
        for part in path.split("/")[:-1]:
            node = node["dirs"].setdefault(part, {"files": [], "dirs": {}})
        node["files"].append((path, n))
    groups = []
    split(root, "", target, groups)
    return groups


def size(node):
    return sum(n for _, n in node["files"]) + sum(size(d) for d in node["dirs"].values())


def flatten(node):
    out = sorted(node["files"])
    for name in sorted(node["dirs"]):
        out += flatten(node["dirs"][name])
    return out


def split(node, prefix, target, groups):
    if size(node) <= target * 1.3:
        if size(node):
            groups.append((prefix, flatten(node)))
        return
    pending, pending_size = [], 0
    for path, n in sorted(node["files"]):
        if pending and pending_size + n > target:
            groups.append((prefix, pending))
            pending, pending_size = [], 0
        pending.append((path, n))
        pending_size += n
    if pending:
        groups.append((prefix, pending))
    for name in sorted(node["dirs"]):
        split(node["dirs"][name], f"{prefix}/{name}" if prefix else name, target, groups)


def merge_small(groups, target):
    merged = []
    for prefix, items in groups:
        n = sum(x for _, x in items)
        if merged:
            last_prefix, last_items = merged[-1]
            last_n = sum(x for _, x in last_items)
            if (n < target / 2 or last_n < target / 2) and last_n + n <= target * 1.15:
                merged[-1] = (common(last_prefix, prefix), last_items + items)
                continue
        merged.append((prefix, items))
    return merged


def chunked(out, base, items, target, names):
    rows, pending, pending_size, part = [], [], 0, 1
    for path, n in items:
        if pending and pending_size + n > target * 1.3:
            rows.append(write_scope(out, unique(f"{base}-{part}", names), pending))
            pending, pending_size, part = [], 0, part + 1
        pending.append((path, n))
        pending_size += n
    if pending:
        rows.append(write_scope(out, unique(base if part == 1 else f"{base}-{part}", names), pending))
    return rows


def write_scope(out, name, items):
    (out / f"{name}.txt").write_text("".join(p + "\n" for p, _ in items))
    return sum(n for _, n in items), len(items), name


def common(a, b):
    out = []
    for x, y in zip(a.split("/"), b.split("/")):
        if x != y:
            break
        out.append(x)
    if out:
        return "/".join(out)
    return "" if not a or not b else a.split("/")[0]


def unique(name, names):
    candidate, i = name, 2
    while candidate in names:
        candidate, i = f"{name}-{i}", i + 1
    names.add(candidate)
    return candidate


def is_inside(path, parent):
    try:
        pathlib.Path(path).resolve().relative_to(pathlib.Path(parent).resolve())
        return True
    except ValueError:
        return False


if __name__ == "__main__":
    sys.exit(main())
