#!/usr/bin/env python3
"""Apply refuter verdicts to the master index.

  finalize_index.py --config <review>/review.json

Reads findings/master-index.tsv and the refuter outputs listed in refute/batches.tsv (first round) and
refute/batches2.tsv (second round, which wins). Writes findings/final-index.tsv with the final severity,
CVSS, vector and status per master ID:
- Confirmed, Downgraded or Upgraded: the refuter's final severity and vector. The verdict must match the
  direction of the change, and the label must be the CVSS band of the score, or one band lower when the
  refuter gives a "Label exception";
- Latent (the refuter writes "Latent: yes (<vector>)"): Informational, CVSS 0.0, empty vector, status
  Downgraded, and the latent vector in latentVector;
- Refuted: Informational, CVSS 0.0, empty vector;
- no verdict: Unverified, with the master severity and vector.
Scores are always recomputed from the vector with cvss31.py.
"""
import argparse
import csv
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import SEVERITIES  # noqa: E402
from cvss31 import band, score  # noqa: E402

FIELDS = ["id", "severity", "cvss", "vector", "status", "originalSeverity", "refutedBy", "latentVector", "latentCvss", "labelException", "title"]
VERDICT = re.compile(r"^- Verdict:\s*(Confirmed|Downgraded|Upgraded|Refuted)\b", re.M)
FINAL = re.compile(r"^- Final severity:\s*(Critical|High|Medium|Low|Informational)\b(.*)$", re.M)
VECTOR = re.compile(r"CVSS:3\.1/[A-Z:/]+[A-Z]")
LATENT = re.compile(r"^- Latent:\s*yes\b(.*)$", re.M | re.I)
EXCEPTION = re.compile(r"^- Label exception:\s*(\S.*)$", re.M)


def verdicts(review, round_file="batches.tsv"):
    """Return {id: verdict} for one refutation round."""
    return read_round(review, round_file)[0]


def read_round(review, round_file):
    """Return ({id: verdict}, problems) for one round, reading only the files its batch list names."""
    batch_path = review / "refute" / round_file
    out, problems = {}, []
    if not batch_path.exists():
        return out, problems
    with open(batch_path) as fh:
        batches = list(csv.DictReader(fh, delimiter="\t"))
    for b in batches:
        f = review / "refute" / f"{b['batch']}.md"
        if not f.exists():
            continue
        assigned = set(b["ids"].split())
        for part in re.split(r"^## ", f.read_text(), flags=re.M)[1:]:
            m = re.match(r"([A-Z0-9][A-Z0-9-]*-\d+)\b", part)
            v = VERDICT.search(part)
            if not m or not v or m.group(1) not in assigned:
                continue
            fin = FINAL.search(part)
            vec = VECTOR.search(fin.group(2)) if fin else None
            latent = LATENT.search(part)
            lvec = VECTOR.search(latent.group(1)) if latent else None
            exc = EXCEPTION.search(part)
            entry = {"verdict": v.group(1), "severity": fin.group(1) if fin else None, "vector": vec.group(0) if vec else None, "by": f.stem,
                     "latent": bool(latent), "latentVector": lvec.group(0) if lvec else "", "exception": exc.group(1).strip() if exc and not re.match(r"^(none|no|n/a)\b", exc.group(1).strip(), re.I) else ""}
            if m.group(1) in out:
                problems.append(f"{m.group(1)}: more than one verdict in {round_file}")
            out[m.group(1)] = entry
    return out, problems


def effective_severity(label, vector):
    """The higher of the label and the CVSS band, so a label exception cannot hide a High or Critical score."""
    try:
        b = band(score(vector)) if vector else label
    except ValueError:
        b = label
    return min(label, b, key=SEVERITIES.index)


def disputed_ids(review):
    """Findings whose label or CVSS band is High or Critical and that the first refuter refuted, made latent or lowered."""
    with open(review / "findings" / "master-index.tsv") as fh:
        rows = {r["id"]: r for r in csv.DictReader(fh, delimiter="\t")}
    first, _ = read_round(review, "batches.tsv")
    out = []
    for i, v in sorted(first.items()):
        row = rows.get(i, {})
        sev = (row.get("severity") or "").split()[:1]
        if not sev or sev[0] not in SEVERITIES:
            continue
        top = effective_severity(sev[0], row.get("vector") or "")
        if top not in ("Critical", "High"):
            continue
        lowered = v["severity"] in SEVERITIES and SEVERITIES.index(v["severity"]) > SEVERITIES.index(top)
        if v["verdict"] == "Refuted" or v["latent"] or lowered:
            out.append(i)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    review = pathlib.Path(json.loads(pathlib.Path(args.config).read_text())["reviewDir"])
    with open(review / "findings" / "master-index.tsv") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
    first, problems = read_round(review, "batches.tsv")
    second, more = read_round(review, "batches2.tsv")
    problems += more
    found = {**first, **second}
    out = []
    for r in rows:
        master_sev = (r.get("severity") or "").split()[0] if r.get("severity") else ""
        if master_sev not in SEVERITIES:
            problems.append(f"{r.get('id')}: master severity {r.get('severity')!r} is not valid")
            continue
        v = found.get(r["id"])
        latent_vector = exception = latent_cvss = ""
        if v is None:
            severity, vector, status = master_sev, r.get("vector") or "", "Unverified"
            exception = (r.get("label_exception") or "").strip()
        elif v["verdict"] == "Refuted":
            severity, vector, status = "Informational", "", "Refuted"
        elif v["latent"]:
            severity, vector, status = "Informational", "", "Downgraded" if master_sev != "Informational" else "Confirmed"
            latent_vector = v["latentVector"]
            try:
                latent_cvss = score(latent_vector) if latent_vector else ""
            except ValueError as e:
                problems.append(f"{r['id']}: latent vector: {e}")
            if not latent_vector:
                problems.append(f"{r['id']}: 'Latent: yes' in {v['by']} needs the latent CVSS 3.1 vector")
        else:
            severity, vector, status = v["severity"], v["vector"], v["verdict"]
            exception = v["exception"]
            if not severity:
                problems.append(f"{r['id']}: verdict in {v['by']} has no 'Final severity' line")
                severity = master_sev
            if not vector:
                problems.append(f"{r['id']}: 'Final severity' in {v['by']} has no CVSS 3.1 vector")
                vector = r.get("vector") or ""
            change = SEVERITIES.index(master_sev) - SEVERITIES.index(severity)
            expected = "Confirmed" if change == 0 else "Upgraded" if change > 0 else "Downgraded"
            if status != expected:
                problems.append(f"{r['id']}: verdict {status} in {v['by']} but {master_sev} -> {severity} is {expected}")
        try:
            cvss = score(vector) if vector else 0.0
        except ValueError as e:
            problems.append(f"{r['id']}: {e}")
            cvss = 0.0
        if status not in ("Refuted",) and not latent_vector and vector:
            gap = SEVERITIES.index(severity) - SEVERITIES.index(band(cvss))
            if gap == 0 and exception:
                problems.append(f"{r['id']}: a label exception is recorded, but {severity} is already the band of CVSS {cvss}; write 'Label exception: none'")
            if gap != 0 and not (exception and (gap == 1 or severity == "Informational")):
                problems.append(f"{r['id']}: {severity} is not the band of CVSS {cvss} ({band(cvss)}); only one band lower or Informational, with a stated label exception")
        out.append({"id": r["id"], "severity": severity, "cvss": cvss, "vector": vector, "status": status, "originalSeverity": master_sev,
                    "refutedBy": v["by"] if v else "", "latentVector": latent_vector, "latentCvss": latent_cvss, "labelException": exception, "title": r.get("title", "")})
    with open(review / "findings" / "final-index.tsv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(out)
    counts = {}
    for o in out:
        counts[o["severity"]] = counts.get(o["severity"], 0) + 1
    print(f"{len(out)} findings: {counts}; verdicts applied: {sum(1 for o in out if o['status'] != 'Unverified')}")
    if problems:
        print(*problems, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
