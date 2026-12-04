#!/usr/bin/env python3
"""Apply refuter verdicts and verify results to the master index.

  finalize_index.py --config <review>/review.json

Reads findings/master-index.tsv, the refuter outputs listed in refute/batches.tsv (first round) and
refute/batches2.tsv (second round, which wins), and the verifier outputs listed in verify/batches.tsv.
Writes findings/final-index.tsv with one row per master ID:
- vector and baseCvss: the CVSS 3.1 Base vector and score;
- environments: the modified metrics per deployment ("key=<metrics or ->;..."); the requirements come from
  review.json deployments;
- severity and cvss: the headline, which is the band and value of the highest Environmental score;
- status: the refuter verdict (Confirmed, Downgraded, Upgraded or Refuted), Unverified without a verdict,
  or Reproduced when a verifier reproduced the finding (severity does not change);
- reproducedOn: "local" or the deployment key of a reproduced finding, otherwise empty.
Refuted findings, and findings that the refuter gives no Base vector, are Informational with CVSS 0.0.
Every score is recomputed with cvss31.py. The verdict must match the change of the headline severity, and
the refuter's stated final severity and score must match the computation.
Run it after the refute gate, and again after the verify gate when the verify phase ran.
"""
import argparse
import csv
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import SEVERITIES, deployment_requirements, format_environments, normal_url, parse_environments, verify_targets  # noqa: E402
from cvss31 import band, headline, parse, score  # noqa: E402

FIELDS = ["id", "severity", "cvss", "vector", "baseCvss", "environments", "status", "originalSeverity", "refutedBy", "reproducedOn", "title"]
VERDICT = re.compile(r"^- Verdict:\s*(Confirmed|Downgraded|Upgraded|Refuted)\b", re.M)
FINAL = re.compile(r"^- Final severity:\s*(Critical|High|Medium|Low|Informational)\b(.*)$", re.M)
BASE = re.compile(r"^- Base vector:\s*(.*)$", re.M)
ENVIRONMENTS = re.compile(r"^- Environments:\s*(.*)$", re.M)
VECTOR = re.compile(r"CVSS:3\.1/[A-Z:/]+[A-Z]")
SCORE = re.compile(r"CVSS 3\.1\s*([0-9]+(?:\.[0-9])?)")
RESULTS = ["Reproduced", "Not reproduced", "Not attempted"]
RESULT = re.compile(r"^- Result:\s*(Reproduced|Not reproduced|Not attempted)\b", re.M)
VFIELD = re.compile(r"^- (Target|Deployment|PoC|Output|Cleanup|Notes):\s*(.*)$", re.M)


def read_round(review, round_file):
    """Return ({id: entry}, problems) for one round, reading only the files its batch list names."""
    out, problems = {}, []
    for f, assigned in batch_files(review / "refute", round_file):
        for fid, part in id_blocks(f.read_text()):
            v = VERDICT.search(part)
            if not v or fid not in assigned:
                continue
            fin = FINAL.search(part)
            base = BASE.search(part)
            vec = VECTOR.search(base.group(1)) if base else None
            env = ENVIRONMENTS.search(part)
            stated = SCORE.search(fin.group(2)) if fin else None
            entry = {"verdict": v.group(1), "severity": fin.group(1) if fin else None, "cvss": float(stated.group(1)) if stated else None,
                     "baseLine": base.group(1).strip() if base else None, "vector": vec.group(0) if vec else "",
                     "environments": env.group(1).strip() if env else None, "by": f.stem}
            if fid in out:
                problems.append(f"{fid}: more than one verdict in {round_file}")
            out[fid] = entry
    return out, problems


def apply_verdict(row, v, requirements):
    """Return (final row, problems) for one master-index row and its refuter entry (or None)."""
    problems = []
    fid = row.get("id", "?")
    master_sev = (row.get("severity") or "").split()[0] if row.get("severity") else ""
    if master_sev not in SEVERITIES:
        return None, [f"{fid}: master severity {row.get('severity')!r} is not valid"]
    try:
        master_envs = parse_environments(row.get("environments"))
    except ValueError as e:
        problems.append(f"{fid}: master-index environments: {e}")
        master_envs = {}
    status, by = "Unverified", ""
    vector, envs = row.get("vector") or "", master_envs
    if v is not None:
        status, by = v["verdict"], v["by"]
        if status == "Refuted":
            vector, envs = "", {k: "" for k in master_envs}
        else:
            if v["baseLine"] is None:
                problems.append(f"{fid}: {by} has no 'Base vector' line (give the vector, or 'none' when the finding has no security impact on its own)")
            elif not v["vector"] and not re.match(r"^none\b", v["baseLine"], re.I):
                problems.append(f"{fid}: 'Base vector' in {by} must be a CVSS 3.1 Base vector or 'none'")
            vector = v["vector"]
            if v["environments"] is None:
                if vector:
                    problems.append(f"{fid}: {by} has no 'Environments' line")
                envs = {k: "" for k in master_envs}
            else:
                try:
                    envs = parse_environments(v["environments"])
                except ValueError as e:
                    problems.append(f"{fid}: 'Environments' in {by}: {e}")
                    envs = {k: "" for k in master_envs}
    base = 0.0
    try:
        if vector:
            parse(vector, base_only=True)
            base = score(vector)
        severity, cvss = headline(vector, envs, requirements)
    except ValueError as e:
        problems.append(f"{fid}: {e}")
        severity, cvss = master_sev, 0.0
    if v is not None and status != "Refuted":
        if not v["severity"]:
            problems.append(f"{fid}: verdict in {by} has no 'Final severity' line")
        elif v["severity"] != severity or (v["cvss"] is not None and abs(v["cvss"] - cvss) > 0.001):
            problems.append(f"{fid}: {by} states {v['severity']} (CVSS 3.1 {v['cvss']}), but the computed headline is {severity} (CVSS 3.1 {cvss}), the highest Environmental score")
        change = SEVERITIES.index(master_sev) - SEVERITIES.index(severity)
        expected = "Confirmed" if change == 0 else "Upgraded" if change > 0 else "Downgraded"
        if status != expected:
            problems.append(f"{fid}: verdict {status} in {by} but the headline changes {master_sev} -> {severity}, which is {expected}")
    out = {"id": fid, "severity": severity, "cvss": cvss, "vector": vector, "baseCvss": base, "environments": format_environments(envs),
           "status": status, "originalSeverity": master_sev, "refutedBy": by, "reproducedOn": "", "title": row.get("title", "")}
    return out, problems


def disputed_ids(review):
    """Findings whose master Base band or headline is High or Critical and that the first refuter refuted or lowered."""
    rows = {r["id"]: r for r in read_rows(review / "findings" / "master-index.tsv")}
    first, _ = read_round(review, "batches.tsv")
    out = []
    for i, v in sorted(first.items()):
        row = rows.get(i, {})
        sev = (row.get("severity") or "").split()[:1]
        if not sev or sev[0] not in SEVERITIES:
            continue
        base_band = base_band_of(row.get("vector"))
        if not {sev[0], base_band} & {"Critical", "High"}:
            continue
        if v["verdict"] == "Refuted":
            out.append(i)
            continue
        lowered = v["severity"] in SEVERITIES and SEVERITIES.index(v["severity"]) > SEVERITIES.index(sev[0])
        new_band = base_band_of(v["vector"])
        if lowered or SEVERITIES.index(new_band) > SEVERITIES.index(base_band):
            out.append(i)
    return out


def disagreed_ids(review):
    """Findings where the two refuter rounds gave a different verdict or a different headline severity."""
    first, _ = read_round(review, "batches.tsv")
    second, _ = read_round(review, "batches2.tsv")
    return sorted(i for i, v in second.items() if i in first and (v["verdict"] != first[i]["verdict"] or v["severity"] != first[i]["severity"]))


def read_verify(review, cfg):
    """Return ({id: result}, problems) from the verifier outputs listed in verify/batches.tsv."""
    out, problems = {}, []
    local, deployed = verify_targets(cfg)
    keys = {d.get("key") for d in cfg.get("deployments", [])}
    for f, assigned in batch_files(review / "verify", "batches.tsv"):
        for fid, part in id_blocks(f.read_text()):
            if fid not in assigned:
                continue
            r = RESULT.search(part)
            if not r:
                problems.append(f"{fid}: {f.name} has no valid '- Result:' line ({' | '.join(RESULTS)})")
                continue
            fields = {m.group(1): m.group(2).strip() for m in VFIELD.finditer(part)}
            target = normal_url(fields.get("Target", ""))
            deployment = fields.get("Deployment", "").strip().strip("`")
            entry = {"result": r.group(1), "target": target, "deployment": deployment, "poc": fields.get("PoC", "").strip().strip("`"), "by": f.stem}
            if fid in out:
                problems.append(f"{fid}: more than one result in verify/batches.tsv files")
            out[fid] = entry
            if r.group(1) != "Not attempted" or target.lower() not in ("", "none"):
                if target in local:
                    if deployment != "local":
                        problems.append(f"{fid}: target {target} is a local instance; write 'Deployment: local'")
                elif target in deployed and cfg.get("verify", {}).get("mode") == "deployed":
                    if deployment not in keys:
                        problems.append(f"{fid}: target {target} is a deployed server; 'Deployment' must name its key in review.json deployments")
                else:
                    problems.append(f"{fid}: target {target or '(none)'} is not in the allowed targets for verify mode {cfg.get('verify', {}).get('mode', 'none')}")
            if r.group(1) == "Reproduced":
                poc_dir = (review / "verify" / "poc" / fid).resolve()
                given = pathlib.Path(entry["poc"]) if entry["poc"] and entry["poc"].lower() != "none" else None
                found = [p.resolve() for p in ([given, review / given, poc_dir / given] if given else []) if p.resolve().is_file()]
                if not any(poc_dir in p.parents for p in found):
                    problems.append(f"{fid}: Reproduced needs a PoC file under verify/poc/{fid}/ (got {entry['poc'] or 'none'})")
    return out, problems


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    review = pathlib.Path(cfg["reviewDir"])
    try:
        requirements = deployment_requirements(cfg.get("deployments", []))
    except ValueError as e:
        sys.exit(f"review.json deployments: {e}")
    rows = read_rows(review / "findings" / "master-index.tsv")
    first, problems = read_round(review, "batches.tsv")
    second, more = read_round(review, "batches2.tsv")
    problems += more
    found = {**first, **second}
    verified, more = read_verify(review, cfg)
    problems += more
    warnings = []
    out = []
    for r in rows:
        row, more = apply_verdict(r, found.get(r.get("id")), requirements)
        problems += more
        if row is None:
            continue
        v = verified.get(row["id"])
        if v and v["result"] == "Reproduced":
            if row["status"] == "Refuted":
                warnings.append(f"{row['id']}: reproduced although refuted; the severity stays as refuted. Ask the user whether to run the refutation again")
            row["status"], row["reproducedOn"] = "Reproduced", v["deployment"]
        out.append(row)
    with open(review / "findings" / "final-index.tsv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(out)
    counts = {}
    for o in out:
        counts[o["severity"]] = counts.get(o["severity"], 0) + 1
    print(f"{len(out)} findings: {counts}; verdicts applied: {sum(1 for o in out if o['refutedBy'])}; reproduced: {sum(1 for o in out if o['status'] == 'Reproduced')}")
    for w in warnings:
        print("warning:", w)
    if problems:
        print(*problems, sep="\n  ")
        return 1
    return 0


def base_band_of(vector):
    try:
        return band(score(vector)) if vector else "Informational"
    except ValueError:
        return "Informational"


def batch_files(folder, batch_file):
    path = folder / batch_file
    if not path.exists():
        return []
    out = []
    for b in read_rows(path):
        f = folder / f"{b['batch']}.md"
        if f.exists():
            out.append((f, set(b["ids"].split())))
    return out


def id_blocks(text):
    for part in re.split(r"^## ", text, flags=re.M)[1:]:
        m = re.match(r"([A-Z0-9][A-Z0-9-]*-\d+)\b", part)
        if m:
            yield m.group(1), part


def read_rows(path):
    with open(path) as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


if __name__ == "__main__":
    sys.exit(main())
