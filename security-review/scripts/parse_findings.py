#!/usr/bin/env python3
"""Parse reviewer and analyst outputs into findings/index.jsonl and report format problems.

  parse_findings.py --config <review>/review.json

Reads findings/review-*.md and findings/analyst-*.md. Writes findings/index.jsonl with one object per
finding: file, id, title, severity, cvss, vector, cwe, deploymentDifferences, fields present. Exit code 1 on
format problems. A finding with a vector must carry the Base vector only, its stated score must match, and
its label must be the band of the Base score. A finding without a vector must be Informational.
"""
import argparse
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import SEVERITIES  # noqa: E402
from cvss31 import band, parse as parse_vector, score  # noqa: E402

REQUIRED = ["Severity", "CWE", "Location", "Confidence", "Description", "Impact", "Fix"]
REQUIRED_ACTIVE = ["Preconditions", "Exploit narrative"]
HEAD = re.compile(r"^### ([A-Z0-9][A-Z0-9-]*-\d+[a-z]?):\s*(.+)$", re.M)
FIELD = re.compile(r"^- ([A-Z][A-Za-z ]+?):\s*(.*)$", re.M)
SEV = re.compile(r"^(Critical|High|Medium|Low|Informational)\b")
VEC = re.compile(r"CVSS:3\.1/[A-Z:/]+[A-Z]")
SCORE = re.compile(r"CVSS 3\.1\s*([0-9]+(?:\.[0-9])?)")


def parse(review):
    entries, problems = [], []
    files = sorted((review / "findings").glob("review-*.md")) + sorted((review / "findings").glob("analyst-*.md"))
    seen = set()
    for f in files:
        text = f.read_text()
        if "## Files reviewed" not in text:
            problems.append(f"{f.name}: no '## Files reviewed' section")
        start = re.search(r"^## Findings\s*$", text, re.M)
        if not start:
            problems.append(f"{f.name}: no '## Findings' section")
            if HEAD.search(text):
                problems.append(f"{f.name}: finding headings found outside a '## Findings' section")
            continue
        rest = text[start.end():]
        stop = re.search(r"^## ", rest, re.M)
        body = rest[: stop.start()] if stop else rest
        if HEAD.search(text[: start.start()]) or (stop and HEAD.search(rest[stop.start():])):
            problems.append(f"{f.name}: finding headings found outside the '## Findings' section")
        heads = list(HEAD.finditer(body))
        for i, h in enumerate(heads):
            block = body[h.end(): heads[i + 1].start() if i + 1 < len(heads) else len(body)]
            fields = {m.group(1).strip(): m.group(2).strip() for m in FIELD.finditer(block)}
            fid = h.group(1)
            sev_m = SEV.match(fields.get("Severity", ""))
            severity = sev_m.group(1) if sev_m else None
            entry = {
                "file": f.name, "id": fid, "title": h.group(2).strip(), "severity": severity,
                "cvss": float(SCORE.search(fields.get("Severity", "")).group(1)) if SCORE.search(fields.get("Severity", "")) else None,
                "vector": (VEC.search(fields.get("Severity", "")) or [None])[0] if VEC.search(fields.get("Severity", "")) else None,
                "cwe": re.findall(r"CWE-(\d+)", fields.get("CWE", "")),
                "deploymentDifferences": fields.get("Deployment differences", ""),
                "fields": sorted(fields),
            }
            entries.append(entry)
            if (f.name, fid) in seen:
                problems.append(f"{f.name}: duplicate finding id {fid}")
            seen.add((f.name, fid))
            if severity not in SEVERITIES:
                problems.append(f"{f.name} {fid}: Severity must start with one of {sorted(SEVERITIES)}")
            needed = REQUIRED + (REQUIRED_ACTIVE if severity and severity != "Informational" else [])
            missing = [k for k in needed if not any(name.startswith(k) for name in fields)]
            if missing:
                problems.append(f"{f.name} {fid}: missing fields {missing}")
            if severity and severity != "Informational" and not entry["vector"]:
                problems.append(f"{f.name} {fid}: no CVSS 3.1 vector in Severity")
            if severity and entry["vector"]:
                try:
                    parse_vector(entry["vector"], base_only=True)
                    base = score(entry["vector"])
                except ValueError as e:
                    problems.append(f"{f.name} {fid}: {e}")
                else:
                    if entry["cvss"] is None or abs(entry["cvss"] - base) > 0.001:
                        problems.append(f"{f.name} {fid}: stated CVSS {entry['cvss']} but the vector scores {base} (run cvss31.py)")
                    if band(base) != severity:
                        problems.append(f"{f.name} {fid}: {severity} is not the band of the Base score {base} ({band(base)}); a finding with no security impact on its own has no vector")
    return entries, problems


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    review = pathlib.Path(json.loads(pathlib.Path(args.config).read_text())["reviewDir"])
    entries, problems = parse(review)
    with open(review / "findings" / "index.jsonl", "w") as fh:
        for e in entries:
            fh.write(json.dumps(e) + "\n")
    counts = {}
    for e in entries:
        counts[e["severity"]] = counts.get(e["severity"], 0) + 1
    print(f"{len(entries)} findings: {counts}")
    if problems:
        print(f"{len(problems)} format problems:", *problems, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
