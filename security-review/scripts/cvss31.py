#!/usr/bin/env python3
"""CVSS 3.1 base score calculator.

  cvss31.py 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N'   print score and band
  cvss31.py --check findings.json                             check every finding's cvss against its vector
"""
import json
import math
import sys

sys.dont_write_bytecode = True

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
KEYS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def parse(vector):
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"not a CVSS 3.1 vector: {vector!r}")
    try:
        m = dict(p.split(":", 1) for p in parts[1:])
    except ValueError:
        raise ValueError(f"malformed vector: {vector!r}") from None
    missing = [k for k in KEYS if k not in m]
    extra = [k for k in m if k not in KEYS]
    if missing or extra:
        raise ValueError(f"vector must have exactly the base metrics {KEYS}: {vector!r}")
    allowed = {"AV": W["AV"], "AC": W["AC"], "PR": PR["U"], "UI": W["UI"], "S": {"U": 0, "C": 0}, "C": W["CIA"], "I": W["CIA"], "A": W["CIA"]}
    bad = [f"{k}:{m[k]}" for k in KEYS if m[k] not in allowed[k]]
    if bad:
        raise ValueError(f"invalid metric values {bad}: {vector!r}")
    return m


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def score(vector):
    m = parse(vector)
    scope = m["S"]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploit = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[scope][m["PR"]] * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(impact + exploit, 10)) if scope == "U" else roundup(min(1.08 * (impact + exploit), 10))


def band(s):
    if s == 0:
        return "Informational"
    if s < 4:
        return "Low"
    if s < 7:
        return "Medium"
    if s < 9:
        return "High"
    return "Critical"


def check(path):
    bad = 0
    for f in json.load(open(path)):
        vector = f.get("vector") or ""
        if not vector:
            if float(f.get("cvss") or 0) != 0:
                print(f"{f['id']}: cvss {f['cvss']} but no vector")
                bad += 1
            continue
        try:
            s = score(vector)
        except ValueError as e:
            print(f"{f['id']}: {e}")
            bad += 1
            continue
        if abs(s - float(f.get("cvss") or 0)) > 0.001:
            print(f"{f['id']}: cvss {f.get('cvss')} but vector scores {s}")
            bad += 1
    print("all CVSS scores match their vectors" if not bad else f"{bad} mismatches")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        sys.exit(check(sys.argv[2]))
    if len(sys.argv) == 2:
        try:
            s = score(sys.argv[1])
        except ValueError as e:
            sys.exit(str(e))
        print(f"{s} {band(s)}")
        sys.exit(0)
    sys.exit(__doc__)
