#!/usr/bin/env python3
"""Phase gates for a security review. Each gate prints its problems; the exit code is 1 if any gate fails.

  check.py --config <review>/review.json <gate> [--part <file>] [--sections-only]

Gates:
  scopes     main-branch scopes partition scopes/_all.txt exactly; no scope is empty
  static     every tool in the fixed set ran and wrote output; TRIAGE.md has the required sections
  coverage   every file of every reviewed scope has a "read fully" line in that scope's reviewer output
  findings   every agent in tasks/review/manifest.tsv wrote its output, and every output parses
  master     MASTER.md, master-index.tsv and mapping.tsv agree; every source finding is mapped once;
             a source mapped to out-of-scope is listed under '## Out of scope' in MASTER.md;
             Base scores match vectors; environments name known deployments; the severity is the
             highest Environmental band; the refute flag follows the rule
  refute     every finding that needs refutation has exactly one verdict in the round's batch files;
             each verdict's stated severity matches the computed headline and the verdict matches the change
  verify     skipped when verify.mode is "none"; otherwise the verify config is safe, every assigned finding
             has a valid result, every target is allowed for the mode, and every Reproduced result has a PoC
  data       report data is complete and matches final-index.tsv; Base, Environmental and headline scores
             are recomputed; meta.json requirements match review.json; evidence snippets match the source
             --part <file> checks one findings part; --sections-only skips findings
  secrets    no secret-like strings in report/data or report/out (prints file:line and rule only)
  build      REPORT.pdf has no near-empty pages; REPORT.html loads no external resources
  all        scopes, static, coverage, findings, master, refute, verify, data, secrets, build
"""
import argparse
import csv
import json
import pathlib
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import SEVERITIES, STATUSES, deployment_requirements, format_environments, natural, parse_environments, roadmap_groups, verify_problems, worktree_problem  # noqa: E402
from cvss31 import band, finding_problems, headline, parse, score  # noqa: E402

GATES = ["scopes", "static", "coverage", "findings", "master", "refute", "verify", "data", "secrets", "build"]
OUT_OF_SCOPE = "out-of-scope"
MASTER_COLUMNS = ["id", "severity", "cvss", "vector", "environments", "title", "component", "agents_count", "refute"]
TRIAGE_SECTIONS = ["## Tool versions", "## Counts", "## True positives worth a finding", "## Dependency vulnerabilities", "## Tool errors"]
STATIC_OUTPUTS = {"trufflehog": "trufflehog/git-all.redacted.jsonl", "bearer": "bearer/security.json"}
SECTIONS = {
    "executive-summary": ["## Key points", "## Deployments", "## Issues that matter most", "## What to do first"],
    "scope-and-method": ["## Branches reviewed", "## Also reviewed", "## Method", "## Agents, models and tools", "## Coverage", "## Limitations"],
    "roadmap": [], "static-results": [], "dependencies": [], "no-findings": [], "access-matrix": [], "severity-method": [],
}
SECRET_RULES = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "AWS access key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{36,}", "GitLab token": r"\bglpat-[A-Za-z0-9_-]{20,}", "Slack token": r"\bxox[abpors]-[A-Za-z0-9-]{10,}",
    "Stripe key": r"\bsk_live_[A-Za-z0-9]{20,}", "Google API key": r"\bAIza[0-9A-Za-z_-]{35}", "JWT": r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}",
}
GENERIC_SECRET = r"(?i)\b(secret|password|passwd|token|api[_-]?key)\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"


class Gate:
    def __init__(self, cfg):
        self.cfg = cfg
        self.review = pathlib.Path(cfg["reviewDir"])
        self.repo = pathlib.Path(cfg["repo"])
        self.problems, self.warnings = [], []

    def requirements(self):
        """Deployment requirements from review.json, or None after recording the problem."""
        try:
            return deployment_requirements(self.cfg.get("deployments", []))
        except ValueError as e:
            self.fail(f"review.json deployments: {e}")
            return None

    def fail(self, msg):
        self.problems.append(msg)

    def warn(self, msg):
        self.warnings.append(msg)

    def kinds(self):
        rows = read_tsv(self.review / "scopes" / "_kinds.tsv", self) or []
        return {r["scope"]: r["kind"] for r in rows}

    def reviewed_scopes(self):
        names = sorted(self.kinds())
        if self.cfg.get("mode") == "pilot":
            names = [n for n in names if n in set(self.cfg["pilot"].get("scopes", []))]
        return names

    def scopes(self):
        all_files = set(read_lines(self.review / "scopes" / "_all.txt"))
        seen = {}
        for name, kind in self.kinds().items():
            lines = read_lines(self.review / "scopes" / f"{name}.txt")
            if not lines:
                self.fail(f"scope {name} is empty or missing")
            if kind != "main":
                continue
            for f in lines:
                if f in seen:
                    self.fail(f"{f} is in both {seen[f]} and {name}")
                seen[f] = name
        for f in sorted(all_files - set(seen))[:20]:
            self.fail(f"not in any scope: {f}")
        for f in sorted(set(seen) - all_files)[:20]:
            self.fail(f"scoped but not in _all.txt: {f}")

    def static(self):
        path = self.review / "static" / "status.txt"
        lines = path.read_text().splitlines() if path.exists() else []
        if not lines:
            self.fail("static/status.txt is missing or empty: run run_static.sh")
        for tool in ["semgrep", "gitleaks", "trufflehog", "osv", "bearer"]:
            mine = [l for l in lines if l.split(" ", 1)[0] == tool]
            if not mine:
                self.fail(f"{tool}: no run recorded in static/status.txt")
            for l in mine:
                if l.endswith(" missing"):
                    self.fail(f"{tool}: not installed ({l})")
                m = re.search(r" exit (\d+)$", l)
                if m and int(m.group(1)) in (126, 127) or (m and int(m.group(1)) > 128):
                    self.fail(f"{tool}: did not run ({l})")
        for l in lines:
            parts = l.split()
            if parts and parts[0] == "semgrep" and len(parts) >= 2 and "exit" in parts:
                if not (self.review / "static" / "semgrep" / f"{parts[1]}.json").exists():
                    self.fail(f"semgrep {parts[1]}: no JSON output")
        for tool, rel in STATIC_OUTPUTS.items():
            if any(l.startswith(tool) and " exit " in l for l in lines) and not (self.review / "static" / rel).exists():
                self.fail(f"{tool}: output {rel} missing")
        for l in lines:
            parts = l.split()
            if parts[:1] == ["gitleaks"] and "exit" in parts:
                name = "history-all.json" if parts[1] == "all-refs" else f"branch-{parts[1]}.json"
                if not (self.review / "static" / "gitleaks" / name).exists():
                    self.fail(f"gitleaks {parts[1]}: no report gitleaks/{name} (the run failed)")
        triage = self.review / "static" / "TRIAGE.md"
        if not triage.exists():
            self.fail("static/TRIAGE.md missing")
        else:
            text = triage.read_text()
            for s in TRIAGE_SECTIONS:
                if s not in text:
                    self.fail(f"TRIAGE.md lacks section '{s}'")

    def coverage(self):
        problem = worktree_problem(self.cfg)
        if problem:
            self.fail(problem)
        pattern = re.compile(r"^\s*-\s*read fully:\s*`?(.+?)`?,\s", re.M)
        rows, gaps = [], []
        total = covered = 0
        for name in self.reviewed_scopes():
            out = self.review / "findings" / f"review-{name}.md"
            read = {p.strip() for p in pattern.findall(out.read_text())} if out.exists() else set()
            paths = read_lines(self.review / "scopes" / f"{name}.txt")
            missing = [p for p in paths if p not in read]
            gaps += [f"{name}\t{p}" for p in missing]
            rows.append(f"{name}\t{len(paths) - len(missing)}/{len(paths)}")
            total += len(paths)
            covered += len(paths) - len(missing)
        rows.append(f"TOTAL\t{covered}/{total}")
        out = self.review / "coverage"
        out.mkdir(exist_ok=True)
        (out / "summary.tsv").write_text("scope\tcovered\n" + "\n".join(rows) + "\n")
        (out / "gaps.tsv").write_text("".join(g + "\n" for g in gaps))
        print(rows[-1])
        for g in gaps[:40]:
            self.fail(f"not read by its reviewer: {g}")
        if len(gaps) > 40:
            self.fail(f"... and {len(gaps) - 40} more (coverage/gaps.tsv)")

    def findings(self):
        for r in read_tsv(self.review / "tasks" / "review" / "manifest.tsv", self) or []:
            if not pathlib.Path(r["output"]).exists():
                self.fail(f"{r['name']}: no output at {r['output']}")
        p = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("parse_findings.py")), "--config", str(self.review / "review.json")], capture_output=True, text=True)
        print(p.stdout.strip())
        if p.returncode:
            self.fail("parse_findings.py reported format problems (see above)")

    def master(self):
        master = self.review / "findings" / "MASTER.md"
        index = read_tsv(self.review / "findings" / "master-index.tsv", self)
        mapping = read_tsv(self.review / "findings" / "mapping.tsv", self)
        if not master.exists():
            self.fail("findings/MASTER.md missing")
        if index is None or mapping is None or not master.exists():
            return
        requirements = self.requirements()
        if requirements is None:
            return
        for col in MASTER_COLUMNS:
            if index and col not in index[0]:
                self.fail(f"master-index.tsv: missing column {col}")
                return
        master_text = master.read_text()
        heads = re.findall(r"^### ([A-Z0-9][A-Z0-9-]*-\d+):", master_text, re.M)
        ids = [r["id"] for r in index]
        if sorted(heads) != sorted(ids):
            self.fail(f"MASTER.md headings and master-index.tsv ids differ: {sorted(set(heads) ^ set(ids))[:10]}")
        prefix = self.cfg["idPrefix"]
        if sorted(ids) != [f"{prefix}-{i:03d}" for i in range(1, len(ids) + 1)]:
            self.fail(f"ids are not {prefix}-001..{len(ids):03d} without gaps or duplicates")
        for r in index:
            sev = (r["severity"] or "").split()[0] if r["severity"] else ""
            if sev not in SEVERITIES:
                self.fail(f"{r['id']}: bad severity {r['severity']!r}")
                continue
            cvss = self.check_score(r["id"], r.get("cvss"), r.get("vector"))
            if cvss is None:
                continue
            try:
                envs = parse_environments(r.get("environments"))
                top_sev, top = headline(r.get("vector") or "", envs, requirements)
            except ValueError as e:
                self.fail(f"{r['id']}: environments: {e}")
                continue
            if sev != top_sev:
                self.fail(f"{r['id']}: severity {sev} but the highest Environmental band is {top_sev} (CVSS {top}); run cvss31.py --deployments")
            try:
                agents = int(r["agents_count"])
            except (TypeError, ValueError):
                self.fail(f"{r['id']}: agents_count must be an integer")
                continue
            needs = bool({sev, band(cvss)} & {"Critical", "High", "Medium"}) or agents > 1
            if needs != ((r["refute"] or "").strip().lower() == "yes"):
                self.fail(f"{r['id']}: refute should be {'yes' if needs else 'no'}")
        index_path = self.review / "findings" / "index.jsonl"
        if not index_path.exists():
            self.fail("findings/index.jsonl missing: run the findings gate first")
            return
        sources = [json.loads(l) for l in index_path.read_text().splitlines() if l.strip()]
        keys = [(pathlib.Path(m["source_file"]).name, m["source_id"]) for m in mapping]
        for k in sorted({k for k in keys if keys.count(k) > 1}):
            self.fail(f"mapping.tsv: {k[0]} {k[1]} appears more than once")
        mapped = set(keys)
        for s in sources:
            if (s["file"], s["id"]) not in mapped:
                self.fail(f"source {s['file']} {s['id']} is not in mapping.tsv")
        triage = self.review / "static" / "TRIAGE.md"
        if triage.exists():
            for sid in re.findall(r"^### (STATIC-\d+)", triage.read_text(), re.M):
                if (("TRIAGE.md", sid) not in mapped):
                    self.fail(f"{sid} from TRIAGE.md is not in mapping.tsv (source_file TRIAGE.md)")
        dropped = [m for m in mapping if m["master_id"] == OUT_OF_SCOPE]
        for m in mapping:
            if m["master_id"] != OUT_OF_SCOPE and m["master_id"] not in ids:
                self.fail(f"mapping.tsv: {m['source_id']} maps to unknown {m['master_id']}")
        if dropped:
            part = re.split(r"^## Out of scope\s*$", master_text, maxsplit=1, flags=re.M)
            listed = part[1] if len(part) == 2 else ""
            for m in dropped:
                if not re.search(rf"(?<![\w-]){re.escape(m['source_id'])}(?![\w-])", listed):
                    self.fail(f"mapping.tsv: {m['source_id']} is out-of-scope but not listed under '## Out of scope' in MASTER.md")
            self.warn(f"{len(dropped)} source findings mapped to out-of-scope; the lead confirms them with the user")
        self.out_of_scope_locations(master_text)

    def out_of_scope_locations(self, master_text):
        """Warn when a master entry's Locations name an outOfScope item (a branch or path without spaces)."""
        tokens = [x.strip("`") for x in self.cfg.get("outOfScope", []) if x.strip() and not re.search(r"\s", x.strip())]
        if not tokens:
            return
        body = re.split(r"^## Out of scope\s*$", master_text, maxsplit=1, flags=re.M)[0]
        for fid, part in re.findall(r"^### ([A-Z0-9][A-Z0-9-]*-\d+):(.*?)(?=^### |\Z)", body, re.M | re.S):
            loc = re.search(r"^- Locations:(.*?)(?=^- [A-Z][\w ]*:|\Z)", part, re.M | re.S)
            hits = [t for t in tokens if loc and t in loc.group(1)]
            if hits:
                self.warn(f"{fid}: Locations name out-of-scope {', '.join(hits)}; keep it only if its cause is in a review target")

    def refute(self):
        problem = worktree_problem(self.cfg)
        if problem:
            self.fail(problem)
        from finalize_index import apply_verdict, read_round
        requirements = self.requirements()
        if requirements is None:
            return
        index = read_tsv(self.review / "findings" / "master-index.tsv", self) or []
        rows = {r["id"]: r for r in index}
        batches = read_tsv(self.review / "refute" / "batches.tsv", self) or []
        batched = {i for b in batches for i in b["ids"].split()}
        required = {r["id"] for r in index if (r.get("refute") or "").strip().lower() == "yes"}
        needed = batched if self.cfg.get("mode") == "pilot" else required
        for i in sorted(needed - batched):
            self.fail(f"{i}: needs refutation but is in no batch")
        for name, batch_file in [("first", "batches.tsv"), ("second", "batches2.tsv")]:
            if not (self.review / "refute" / batch_file).exists():
                continue
            found, problems = read_round(self.review, batch_file)
            for p in problems:
                self.fail(p)
            ids = {i for b in read_tsv(self.review / "refute" / batch_file, self) or [] for i in b["ids"].split()}
            for i in sorted(ids if name == "second" else needed):
                v = found.get(i)
                if not v:
                    self.fail(f"{i}: no verdict in the {name} refutation round")
                elif i in rows:
                    for p in apply_verdict(rows[i], v, requirements)[1]:
                        self.fail(p)
        if (self.review / "refute" / "batches.tsv").exists():
            from finalize_index import disputed_ids
            disputed = disputed_ids(self.review)
            second_ids = {i for b in (read_tsv(self.review / "refute" / "batches2.tsv", self) if (self.review / "refute" / "batches2.tsv").exists() else []) for i in b["ids"].split()}
            missing = [i for i in disputed if i not in second_ids]
            if missing:
                self.fail(f"High or Critical findings lowered by the first refuter need the second round (make_tasks.py refute2): {missing}")
        stamp = self.review / "refute" / "master-index.sha256"
        if stamp.exists():
            import hashlib
            current = hashlib.sha256((self.review / "findings" / "master-index.tsv").read_bytes()).hexdigest()
            if stamp.read_text().strip() != current:
                self.fail("master-index.tsv changed after refutation started; run make_tasks.py refute again")

    def verify(self):
        mode = (self.cfg.get("verify") or {}).get("mode", "none")
        if mode == "none":
            print("verify.mode is 'none': the verify phase is skipped")
            return
        for p in verify_problems(self.cfg):
            self.fail(f"review.json {p}")
        from finalize_index import read_verify
        batches = read_tsv(self.review / "verify" / "batches.tsv", self)
        if batches is None:
            return
        for b in batches:
            if not (self.review / "verify" / f"{b['batch']}.md").exists():
                self.fail(f"{b['batch']}: no output at verify/{b['batch']}.md")
        results, problems = read_verify(self.review, self.cfg)
        for p in problems:
            self.fail(p)
        for i in sorted({i for b in batches for i in b["ids"].split()} - set(results), key=natural):
            self.fail(f"{i}: no result block with a valid '- Result:' line in the verify outputs")

    def data(self, part=None, sections_only=False):
        data = self.review / "report" / "data"
        if not sections_only:
            findings = load_json(pathlib.Path(part), self) if part else merged_findings(data, self)
            if findings is not None:
                self.check_findings(findings, partial=bool(part))
        if part:
            return
        meta = load_json(data / "meta.json", self) or {}
        for key in ["title", "system", "organisation", "date", "overallRisk", "branches", "deployments", "sectionOrder"]:
            if not meta.get(key):
                self.fail(f"meta.json: missing {key}")
        requirements = self.requirements() or {}
        findings_path = data / "findings.json"
        used = set()
        if not sections_only and findings_path.exists():
            used = {d for f in (load_json(findings_path, self) or []) if isinstance(f, dict) for d in (f.get("deployments") or [])}
        listed = set()
        shorts = {d.get("key"): d.get("short") for d in self.cfg.get("deployments", []) if isinstance(d, dict)}
        for d in meta.get("deployments", []) or []:
            key = d.get("key") if isinstance(d, dict) else None
            if key not in requirements:
                self.fail(f"meta.json deployments: {key!r} is not in review.json deployments")
            elif d.get("requirements") != requirements[key]:
                self.fail(f"meta.json deployments: {key} requirements {d.get('requirements')!r} must equal review.json ({requirements[key]!r})")
            elif shorts.get(key) and d.get("short") != shorts[key]:
                self.fail(f"meta.json deployments: {key} short {d.get('short')!r} must equal review.json ({shorts[key]!r})")
            listed.add(key)
        for key in sorted(used - listed):
            self.fail(f"meta.json deployments: add {key}; findings use it")
        for stem in meta.get("sectionOrder", []):
            if not (data / "sections" / f"{stem}.md").exists():
                self.fail(f"meta.json sectionOrder names {stem}, but sections/{stem}.md is missing")
        for stem, heads in SECTIONS.items():
            p = data / "sections" / f"{stem}.md"
            if not p.exists():
                self.fail(f"sections/{stem}.md missing")
                continue
            text = p.read_text()
            self.check_markdown(f"sections/{stem}.md", text)
            if re.search(r"^# ", text, re.M):
                self.fail(f"sections/{stem}.md: start at '##'; the build adds the title")
            for h in heads:
                if h not in text:
                    self.fail(f"sections/{stem}.md: missing heading '{h}'")
        road = data / "sections" / "roadmap.md"
        if road.exists():
            found = set(re.findall(r"^##\s+.+\{#([\w-]+)\}\s*$", road.read_text(), re.M))
            expected = {g["id"] for g in roadmap_groups(self.cfg)}
            if found != expected:
                self.fail(f"roadmap.md group ids {sorted(found)} must be exactly {sorted(expected)}")
        glossary = load_json(data / "glossary.json", self) or []
        if not glossary:
            self.fail("glossary.json missing or empty")
        for g in glossary:
            if not isinstance(g, dict) or not g.get("term") or not g.get("definition"):
                self.fail(f"glossary entry needs term and definition: {g}")

    def check_findings(self, findings, partial):
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            self.fail("findings data must be a JSON array of objects")
            return
        final = {r["id"]: r for r in (read_tsv(self.review / "findings" / "final-index.tsv", self) or [])}
        ids = [f.get("id") for f in findings]
        for i in sorted({i for i in ids if ids.count(i) > 1}):
            self.fail(f"{i}: appears more than once in the findings data")
        if not partial:
            for i in sorted(set(final) - set(ids)):
                self.fail(f"{i}: in final-index.tsv but not in findings.json")
        groups = {g["id"] for g in roadmap_groups(self.cfg)}
        requirements = self.requirements()
        if requirements is None:
            return
        for f in findings:
            fid = f.get("id", "?")
            for key in ["id", "title", "severity", "cvss", "status", "component", "summary", "affectedCode", "remediation"]:
                if f.get(key) in (None, ""):
                    self.fail(f"{fid}: missing {key}")
            if f.get("severity") not in ("Informational", None):
                for key in ["impact", "attack"]:
                    if not f.get(key):
                        self.fail(f"{fid}: missing {key}")
            if f.get("severity") not in SEVERITIES:
                self.fail(f"{fid}: bad severity {f.get('severity')!r}")
            if f.get("status") not in STATUSES:
                self.fail(f"{fid}: bad status {f.get('status')!r}")
            for p in finding_problems(f, requirements):
                self.fail(f"{fid}: {p}")
            fin = final.get(fid)
            if fin is None and final:
                self.fail(f"{fid}: not in final-index.tsv")
            elif fin:
                for key in ["severity", "status", "vector", "reproducedOn"]:
                    if str(f.get(key) or "") != (fin.get(key) or ""):
                        self.fail(f"{fid}: {key} {f.get(key)!r} but final-index.tsv says {fin.get(key)!r}")
                for key in ["cvss", "baseCvss"]:
                    try:
                        if abs(float(f.get(key) or 0) - float(fin.get(key) or 0)) > 0.001:
                            self.fail(f"{fid}: {key} {f.get(key)} but final-index.tsv says {fin.get(key)}")
                    except (TypeError, ValueError):
                        self.fail(f"{fid}: {key} {f.get(key)!r} is not a number")
                envs = f.get("environments") if isinstance(f.get("environments"), dict) else {}
                mine = format_environments({k: str(e.get("modified") or "").strip() if isinstance(e, dict) else "" for k, e in envs.items()})
                try:
                    theirs = format_environments(parse_environments(fin.get("environments")))
                except ValueError as e:
                    theirs = f"(unreadable: {e})"
                if mine != theirs:
                    self.fail(f"{fid}: environments {mine!r} but final-index.tsv says {theirs!r}")
            refuted = bool(fin.get("refutedBy")) if fin else f.get("status") not in ("Unverified", "Reproduced", None)
            if not refuted and f.get("verification"):
                self.fail(f"{fid}: findings without a refuter verdict must have verification null")
            if refuted and not f.get("verification"):
                self.fail(f"{fid}: findings with a refuter verdict need a verification object")
            if f.get("roadmap") and f["roadmap"] not in groups:
                self.fail(f"{fid}: roadmap '{f['roadmap']}' is not one of {sorted(groups)}")
            if "`" in (f.get("component") or ""):
                self.fail(f"{fid}: component must be plain text")
            for r in f.get("references") or []:
                if not isinstance(r, dict) or not re.match(r"^https?://", r.get("url", ""), re.I):
                    self.fail(f"{fid}: reference URLs must be http(s): {r}")
            for key, value in markdown_strings(f):
                self.check_markdown(f"{fid} {key}", value)
            ev = f.get("evidence")
            if ev is not None:
                if not isinstance(ev, dict) or not isinstance(ev.get("snippets"), list) or not ev["snippets"]:
                    self.fail(f"{fid}: evidence must be null or an object with a non-empty snippets list")
                    continue
                if len(ev["snippets"]) > 2:
                    self.fail(f"{fid}: at most 2 snippets")
                for s in ev["snippets"]:
                    if not isinstance(s, dict) or not s.get("file") or not s.get("code") or not str(s.get("startLine", "")).isdigit():
                        self.fail(f"{fid}: each snippet needs file, startLine and code")
                    else:
                        self.check_snippet(fid, s)

    def check_markdown(self, where, value):
        prose = re.sub(r"```.*?```|`[^`]*`", "", value, flags=re.S)
        targets = re.findall(r"\]\(([^)\s]+)", prose) + re.findall(r"^\s*\[[^\]]+\]:\s*(\S+)", prose, re.M)
        for url in targets:
            if not re.match(r"^(https?://|mailto:)", url, re.I):
                self.fail(f"{where}: link target '{url[:40]}' must be http(s) or mailto; issue IDs link automatically")
        if re.search(r"\]\{|^:::", prose, re.M):
            self.fail(f"{where}: pandoc attribute or div syntax is not allowed")

    def check_score(self, fid, cvss, vector):
        try:
            value = float(cvss or 0)
        except (TypeError, ValueError):
            self.fail(f"{fid}: cvss {cvss!r} is not a number")
            return None
        if not vector:
            if value != 0:
                self.fail(f"{fid}: cvss {value} but no vector")
            return value
        try:
            parse(vector, base_only=True)
            s = score(vector)
        except ValueError as e:
            self.fail(f"{fid}: {e}")
            return None
        if abs(s - value) > 0.001:
            self.fail(f"{fid}: cvss {value} but the Base vector scores {s}")
        return s

    def check_snippet(self, fid, s):
        lines = s["code"].split("\n")
        if len(lines) > 14:
            self.fail(f"{fid}: snippet {s['file']} has {len(lines)} lines (max 14)")
        file = s["file"]
        try:
            rel = self.review.resolve().relative_to(pathlib.Path(self.cfg["repo"]).resolve())
            file = re.sub(r"^" + re.escape(str(rel)) + r"/exports/[^/]+/", "", file)
        except ValueError:
            pass
        file = re.sub(r"^(" + re.escape(str(self.review)) + r"/)?exports/[^/]+/", "", file)
        source = self.source_text(file, s.get("ref") or "")
        if source is None:
            self.fail(f"{fid}: cannot find {s['file']} at ref '{s.get('ref') or self.cfg['mainBranch']}'"
                      " (for a library, set its source directory in review.json libraries[].path)")
            return
        src = source.split("\n")
        start = int(s["startLine"])
        actual = src[start - 1: start - 1 + len(lines)] if start > 0 else []
        if [l.rstrip() for l in actual] != [l.rstrip() for l in lines]:
            hits = [i + 1 for i, l in enumerate(src) if l.rstrip() == lines[0].rstrip()]
            hint = f" (first line found at {hits[:3]})" if hits else ""
            self.fail(f"{fid}: snippet {s['file']}:{start} does not match the source at ref '{s.get('ref') or self.cfg['mainBranch']}'{hint}")

    def source_text(self, file, ref):
        if not ref or ref in (self.cfg["mainBranch"], f"{self.cfg['mainBranch']}@{self.cfg['commit'][:len(ref.split('@')[-1])]}"):
            return git_show(self.repo, self.cfg["commit"], file)
        name, _, version = ref.rpartition("@")
        if not name:
            name, version = version, ""
        for b in self.cfg.get("branches", []):
            if name == b["name"]:
                return git_show(self.repo, version or b["commit"], file)
        for r in self.cfg.get("relatedRepos", []):
            if name == r["name"]:
                return git_show(pathlib.Path(r["path"]), version or "HEAD", file) or read_file(pathlib.Path(r["path"]) / file)
        rel = re.sub(rf"^.*?node_modules/{re.escape(name)}/", "", file)
        for lib in self.cfg.get("libraries", []):
            if name == lib["name"] and lib.get("path"):
                text = read_file(pathlib.Path(lib["path"]) / rel)
                if text is not None:
                    return text
        text = read_file(self.repo / "node_modules" / name / rel)
        if text is not None:
            return text
        pnpm = self.repo / "node_modules" / ".pnpm"
        for d in sorted(pnpm.glob(f"{name.replace('/', '+')}@{version}*")) if pnpm.exists() else []:
            text = read_file(d / "node_modules" / name / rel)
            if text is not None:
                return text
        return None

    def secrets(self):
        rules = {k: re.compile(v) for k, v in SECRET_RULES.items()}
        generic = re.compile(GENERIC_SECRET)
        for base in [self.review / "report" / "data", self.review / "report" / "out"]:
            for p in sorted(base.rglob("*")) if base.exists() else []:
                if not p.is_file() or p.suffix not in {".json", ".md", ".typ", ".html", ".tsv"}:
                    continue
                for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
                    for name, rx in rules.items():
                        if rx.search(line):
                            self.fail(f"{p.relative_to(self.review)}:{n}: matches rule '{name}'")
                    if generic.search(line):
                        self.warn(f"{p.relative_to(self.review)}:{n}: looks like a hard-coded credential; confirm it is a placeholder")

    def build(self):
        out = self.review / "report" / "out"
        pdf, page = out / "REPORT.pdf", out / "REPORT.html"
        for p in [pdf, page, out / "REPORT.md"]:
            if not p.exists():
                self.fail(f"{p.relative_to(self.review)} missing: run build_report.py")
        if pdf.exists():
            if shutil.which("pdftotext") and shutil.which("pdfinfo"):
                pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True).stdout).group(1))
                for i in range(1, pages + 1):
                    words = len(subprocess.run(["pdftotext", "-f", str(i), "-l", str(i), str(pdf), "-"], capture_output=True, text=True).stdout.split())
                    if words < 8:
                        self.fail(f"REPORT.pdf page {i} has only {words} words")
                    elif words < 25:
                        self.warn(f"REPORT.pdf page {i} has only {words} words; check it by eye")
            else:
                self.warn("pdftotext/pdfinfo not installed: check the PDF for blank pages by eye")
        if page.exists():
            html = page.read_text()
            for m in re.finditer(r"<(script|link|img|iframe)\b[^>]*\b(src|href)=[\"'](https?:)?//", html):
                self.fail(f"REPORT.html loads an external resource: {m.group(0)[:80]}")
            if re.search(r"__(TITLE|FONTS|VENDOR|DATA)__", html):
                self.fail("REPORT.html still has template placeholders")
            m = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', html, re.S)
            payload = json.loads(m.group(1)) if m else {}
            fragments = [s.get("html", "") for s in payload.get("sections", [])] + [v for f in payload.get("findings", []) for v in f.get("html", {}).values()]
            for frag in fragments:
                bad = re.search(r"<[^>]*\s(on\w+|style|src|srcset)\s*=|<(img|iframe|object|embed|script|style)\b", frag or "", re.I)
                if bad:
                    self.fail(f"REPORT.html content has a disallowed element or attribute: {bad.group(0)[:60]}")
                    break


def markdown_strings(obj, prefix=""):
    if isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k not in ("code", "vector", "id", "title", "component", "url"):
                yield from markdown_strings(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from markdown_strings(v, f"{prefix}[{i}]")


def merged_findings(data, gate):
    parts = sorted((data / "parts").glob("*.json")) if (data / "parts").exists() else []
    if parts:
        merged = []
        for p in parts:
            merged += load_json(p, gate) or []
        merged.sort(key=lambda f: natural(f.get("id", "")))
        target = data / "findings.json"
        if target.exists() and target.stat().st_mtime > max(p.stat().st_mtime for p in parts):
            current = load_json(target, gate)
            if current is not None and current != merged:
                gate.fail("findings.json was edited after the parts; edit report/data/parts/*.json instead, then rerun this gate")
                return current
        target.write_text(json.dumps(merged, ensure_ascii=False, indent=1) + "\n")
        print(f"merged {len(parts)} parts into findings.json ({len(merged)} findings)")
        return merged
    return load_json(data / "findings.json", gate)


def git_show(repo, ref, file):
    p = subprocess.run(["git", "-C", str(repo), "show", f"{ref}:{file}"], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def read_file(path):
    try:
        return path.read_text()
    except (OSError, UnicodeDecodeError):
        return None


def read_lines(path):
    return [l.strip() for l in path.read_text().splitlines() if l.strip()] if path.exists() else []


def read_tsv(path, gate):
    if not path.exists():
        gate.fail(f"missing {path.relative_to(gate.review) if str(path).startswith(str(gate.review)) else path}")
        return None
    with open(path) as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def load_json(path, gate):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        gate.fail(f"cannot read {path}: {e}")
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("gate", choices=GATES + ["all"])
    ap.add_argument("--part")
    ap.add_argument("--sections-only", action="store_true")
    args = ap.parse_args()
    gate = Gate(json.loads(pathlib.Path(args.config).read_text()))
    order = GATES if args.gate == "all" else [args.gate]
    for name in order:
        before = len(gate.problems)
        try:
            if name == "data":
                gate.data(part=args.part, sections_only=args.sections_only)
            else:
                getattr(gate, name)()
        except (KeyError, IndexError, ValueError, TypeError) as e:
            gate.fail(f"{name}: malformed input ({type(e).__name__}: {e})")
        print(f"[{name}] {'ok' if len(gate.problems) == before else f'{len(gate.problems) - before} problems'}")
    for w in gate.warnings:
        print("warning:", w)
    for p in gate.problems:
        print("problem:", p)
    return 1 if gate.problems else 0


if __name__ == "__main__":
    sys.exit(main())
