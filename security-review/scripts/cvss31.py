#!/usr/bin/env python3
"""CVSS 3.1 Base and Environmental score calculator. Temporal metrics (E, RL, RC) are not used.

  cvss31.py '<vector>'                                       print the Base score and band, and the
                                                             Environmental score and band when the vector
                                                             has Environmental metrics
  cvss31.py --env '<base vector>' '<CR:x/IR:x/AR:x>' '<modified metrics or ->'
                                                             compose and score one deployment's full vector
  cvss31.py --deployments review.json '<base vector>' '<key>=<modified or ->;...'
                                                             score every listed deployment and print the
                                                             headline (the highest Environmental score)
  cvss31.py --check findings.json [meta.json]                check every finding's scores; requirements come
                                                             from meta.json (default: next to findings.json)
"""
import json
import math
import pathlib
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REQUIREMENTS, deployment_requirements  # noqa: E402

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
    "REQ": {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
KEYS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
REQUIREMENT_KEYS = ["CR", "IR", "AR"]
MODIFIED_KEYS = ["MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"]
TEMPORAL_KEYS = ["E", "RL", "RC"]
ORDER = KEYS + REQUIREMENT_KEYS + MODIFIED_KEYS
ALLOWED = {
    "AV": set(W["AV"]), "AC": set(W["AC"]), "PR": set(PR["U"]), "UI": set(W["UI"]), "S": {"U", "C"},
    "C": set(W["CIA"]), "I": set(W["CIA"]), "A": set(W["CIA"]),
    "CR": set(W["REQ"]), "IR": set(W["REQ"]), "AR": set(W["REQ"]),
    "MAV": set(W["AV"]) | {"X"}, "MAC": set(W["AC"]) | {"X"}, "MPR": set(PR["U"]) | {"X"}, "MUI": set(W["UI"]) | {"X"},
    "MS": {"U", "C", "X"}, "MC": set(W["CIA"]) | {"X"}, "MI": set(W["CIA"]) | {"X"}, "MA": set(W["CIA"]) | {"X"},
}


def parse(vector, base_only=False):
    """Return the metrics of a CVSS 3.1 vector. Base metrics are required; Environmental metrics are optional."""
    parts = str(vector).strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"not a CVSS 3.1 vector: {vector!r}")
    m = metrics(parts[1:], ORDER, vector)
    missing = [k for k in KEYS if k not in m]
    if missing:
        raise ValueError(f"vector lacks the Base metrics {missing}: {vector!r}")
    extra = [k for k in m if k not in KEYS]
    if base_only and extra:
        raise ValueError(f"expected a Base vector, but it has Environmental metrics {extra}: {vector!r}")
    return m


def score(vector):
    """The CVSS 3.1 Base score. Environmental metrics in the vector are ignored."""
    m = parse(vector)
    scope = m["S"]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploit = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[scope][m["PR"]] * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(impact + exploit, 10)) if scope == "U" else roundup(min(1.08 * (impact + exploit), 10))


def env_score(vector):
    """The CVSS 3.1 Environmental score (specification section 7.3, with E = RL = RC = 1)."""
    m = parse(vector)

    def mod(k):
        v = m.get("M" + k, "X")
        return m[k] if v == "X" else v

    scope = mod("S")
    req = {k: W["REQ"][m.get(k, "X")] for k in REQUIREMENT_KEYS}
    miss = min(1 - (1 - W["CIA"][mod("C")] * req["CR"]) * (1 - W["CIA"][mod("I")] * req["IR"]) * (1 - W["CIA"][mod("A")] * req["AR"]), 0.915)
    if scope == "U":
        impact = 6.42 * miss
    else:
        impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    exploit = 8.22 * W["AV"][mod("AV")] * W["AC"][mod("AC")] * PR[scope][mod("PR")] * W["UI"][mod("UI")]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return roundup(roundup(min(impact + exploit, 10)))
    return roundup(roundup(min(1.08 * (impact + exploit), 10)))


def env_vector(base_vector, requirements, modified):
    """Compose the full vector: the Base vector, the deployment's requirements and its modified metrics."""
    base = parse(base_vector, base_only=True)
    if not REQUIREMENTS.match(str(requirements).strip()):
        raise ValueError(f"requirements {requirements!r} must be CR:<L|M|H>/IR:<L|M|H>/AR:<L|M|H>")
    req = metrics(str(requirements).strip().split("/"), REQUIREMENT_KEYS, requirements)
    text = str(modified or "").strip()
    mods = {} if text in ("", "-") else metrics(text.split("/"), MODIFIED_KEYS, modified)
    full = {**base, **req, **mods}
    vector = "CVSS:3.1/" + "/".join(f"{k}:{full[k]}" for k in ORDER if k in full)
    parse(vector)
    return vector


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


def scores_by_deployment(vector, environments, requirements):
    """Return one dict per deployment: key, modified, vector (full), score (Environmental) and band."""
    if not vector:
        bad = [k for k, v in environments.items() if v]
        if bad:
            raise ValueError(f"modified metrics for {bad} need a Base vector")
        return []
    if not environments:
        raise ValueError("a finding with a vector needs at least one deployment in its environments")
    out = []
    for key, modified in environments.items():
        if key not in requirements:
            raise ValueError(f"deployment {key!r} is not in review.json deployments")
        full = env_vector(vector, requirements[key], modified)
        s = env_score(full)
        out.append({"key": key, "modified": modified, "vector": full, "score": s, "band": band(s)})
    return out


def headline(vector, environments, requirements):
    """Return (severity, cvss): the band and value of the highest Environmental score, or Informational 0.0 without a vector."""
    scores = scores_by_deployment(vector, environments, requirements)
    top = max((s["score"] for s in scores), default=0.0)
    return band(top), top


def check(path, meta_path=None):
    meta_path = pathlib.Path(meta_path) if meta_path else pathlib.Path(path).with_name("meta.json")
    try:
        requirements = deployment_requirements(json.loads(meta_path.read_text()).get("deployments", []))
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print(f"cannot read the deployment requirements from {meta_path}: {e}")
        return 1
    bad = 0
    for f in json.load(open(path)):
        for problem in finding_problems(f, requirements):
            print(f"{f.get('id', '?')}: {problem}")
            bad += 1
    print("all CVSS scores match their vectors" if not bad else f"{bad} mismatches")
    return 1 if bad else 0


def finding_problems(f, requirements):
    """Score problems of one findings.json object: Base score, environments and headline."""
    problems = []
    vector = f.get("vector") or ""
    envs = f.get("environments")
    deps = f.get("deployments") or []
    if not isinstance(envs, dict) or any(not isinstance(e, dict) for e in envs.values()):
        return ["environments must be an object of {\"modified\": ..., \"note\": ...} per deployment"]
    if list(envs) != list(deps):
        problems.append(f"environments keys {list(envs)} must equal deployments {deps}, in the same order")
    for key, e in envs.items():
        modified, note = str(e.get("modified") or "").strip(), str(e.get("note") or "").strip()
        if modified and not note:
            problems.append(f"environments.{key}: give the reason for the modified metrics in note")
        if note and not modified:
            problems.append(f"environments.{key}: note must be empty when nothing is modified")
    try:
        base = score(vector) if vector else 0.0
        if vector:
            parse(vector, base_only=True)
        sev, top = headline(vector, {k: str(e.get("modified") or "").strip() for k, e in envs.items()}, requirements)
    except ValueError as e:
        return problems + [str(e)]
    for key, want in [("baseCvss", base), ("cvss", top)]:
        try:
            have = float(f.get(key) or 0)
        except (TypeError, ValueError):
            problems.append(f"{key} {f.get(key)!r} is not a number")
            continue
        if abs(have - want) > 0.001:
            problems.append(f"{key} {f.get(key)} but the computed value is {want}")
    if f.get("severity") != sev:
        problems.append(f"severity {f.get('severity')} but the highest Environmental band is {sev} (CVSS {top})")
    return problems


def metrics(parts, allowed_keys, source):
    m = {}
    for p in parts:
        k, sep, v = p.strip().partition(":")
        if not sep or not k or not v:
            raise ValueError(f"malformed metric {p!r} in {source!r}")
        if k in TEMPORAL_KEYS:
            raise ValueError(f"Temporal metric {k} is not allowed: this review uses Base and Environmental metrics only ({source!r})")
        if k not in allowed_keys:
            raise ValueError(f"unknown or misplaced metric {k!r} in {source!r}; allowed here: {allowed_keys}")
        if k in m:
            raise ValueError(f"metric {k} appears more than once in {source!r}")
        if v not in ALLOWED[k]:
            raise ValueError(f"invalid metric value {k}:{v} in {source!r}")
        m[k] = v
    return m


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def main(argv):
    try:
        if len(argv) in (2, 3) and argv[0] == "--check":
            return check(*argv[1:])
        if len(argv) == 4 and argv[0] == "--env":
            full = env_vector(*argv[1:])
            print(full)
            print(f"Base {score(full)} {band(score(full))}")
            print(f"Environmental {env_score(full)} {band(env_score(full))}")
            return 0
        if len(argv) == 4 and argv[0] == "--deployments":
            from common import parse_environments
            cfg = json.loads(pathlib.Path(argv[1]).read_text())
            requirements = deployment_requirements(cfg.get("deployments", []))
            envs = parse_environments(argv[3])
            print(f"Base {score(argv[2])} {band(score(argv[2]))}")
            for s in scores_by_deployment(argv[2], envs, requirements):
                print(f"{s['key']}: Environmental {s['score']} {s['band']}  {s['vector']}")
            sev, top = headline(argv[2], envs, requirements)
            print(f"Headline: {sev} {top}")
            return 0
        if len(argv) == 1 and not argv[0].startswith("--"):
            m = parse(argv[0])
            print(f"Base {score(argv[0])} {band(score(argv[0]))}")
            if any(k not in KEYS for k in m):
                print(f"Environmental {env_score(argv[0])} {band(env_score(argv[0]))}")
            return 0
    except (OSError, json.JSONDecodeError, ValueError) as e:
        sys.exit(str(e))
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
