#!/usr/bin/env python3
"""Self-test for the security-review scripts. Builds tiny fixtures in a temporary directory.

  python3 selftest.py        (needs git; no network, no agents)
"""
import csv
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

S = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(S))
from cvss31 import env_score, env_vector, score  # noqa: E402

MASTER_HEADER = ["id", "severity", "cvss", "vector", "environments", "title", "component", "agents_count", "refute"]
FINAL_HEADER = ["id", "severity", "cvss", "vector", "baseCvss", "environments", "status", "originalSeverity", "refutedBy", "reproducedOn", "title"]
FIRST_REFERENCE = [
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N/CR:H/IR:H/AR:H", 4.3, 5.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N/CR:L/IR:L/AR:L", 4.3, 3.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/CR:H/IR:M/AR:L/MC:N/MI:N/MA:N", 7.5, 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N/CR:M/IR:M/AR:M/MS:C", 8.1, 9.6),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N/CR:M/IR:M/AR:M/MS:U", 9.6, 8.1),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:H/AR:H/MS:C/MPR:H", 7.2, 9.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N/CR:L/IR:H/AR:M/MAV:A/MAC:L/MUI:N", 4.7, 6.2),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/CR:M/IR:M/AR:L", 7.5, 5.7),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N/CR:L/IR:L/AR:L", 1.6, 0.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N/CR:H/IR:M/AR:M/MI:H/MA:H", 8.6, 10.0),
]


def run(*args, cwd=None):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True, cwd=cwd)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


class Fixture:
    def __init__(self, tmp):
        self.root = pathlib.Path(tmp)
        self.repo = self.root / "repo"
        (self.repo / "lib" / "server").mkdir(parents=True)
        (self.repo / "lib" / "client").mkdir(parents=True)
        (self.repo / "app").mkdir()
        (self.repo / "lib" / "server" / "a.js").write_text("const a = 1;\nconst b = 2;\n")
        (self.repo / "lib" / "client" / "b.js").write_text("export const c = 3;\n")
        (self.repo / "app" / "c.js").write_text("console.log('x');\n")
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
        self.review = self.root / "review"
        r = run(S / "init_review.py", "--repo", self.repo, "--out", self.review, "--id-prefix", "T-SEC")
        assert r.returncode == 0, r.stderr
        self.config = self.review / "review.json"
        assert run(S / "init_review.py", "--repo", self.repo).returncode != 0, "--out must be required"
        inner = self.repo / "app"
        assert run(S / "init_review.py", "--repo", self.repo, "--out", inner).returncode != 0, "a dir with tracked files must be refused"
        r = run(S / "init_review.py", "--repo", self.repo, "--out", self.repo / "sec-review")
        assert r.returncode == 0, r.stderr
        st = subprocess.run(["git", "-C", str(self.repo), "status", "--porcelain"], capture_output=True, text=True).stdout
        assert st == "", "an in-repo review dir must be ignored"
        cfg = json.loads(self.config.read_text())
        assert all("TODO" in d["requirements"] for d in cfg["deployments"]), "init must leave the requirements to the user"
        assert cfg["verify"]["mode"] == "none", "verify must be off by default"
        for k, v in list(cfg.items()):
            if isinstance(v, str) and "TODO" in v:
                cfg[k] = "x"
        cfg["deployments"][0]["requirements"] = "CR:M/IR:H/AR:L"
        cfg["deployments"][1]["requirements"] = "CR:L/IR:L/AR:L"
        cfg["roles"] = ["visitor"]
        cfg["models"] = {k: "m" for k in cfg["models"]}
        cfg["scopeTarget"] = 2
        self.config.write_text(json.dumps(cfg))
        self.cfg = cfg

    def check(self, gate, *extra):
        return run(S / "check.py", "--config", self.config, gate, *extra)

    def update(self, **values):
        self.cfg.update(values)
        self.config.write_text(json.dumps(self.cfg))

    def write_tsv(self, path, header, rows):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh, delimiter="\t", lineterminator="\n")
            w.writerow(header)
            w.writerows(rows)


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.f = Fixture(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cvss_reference_scores(self):
        self.assertEqual(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"), 4.3)
        self.assertEqual(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        with self.assertRaises(ValueError):
            score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:M/I:L/A:N")

    def test_environmental_scores_match_first_reference(self):
        for vector, base, env in FIRST_REFERENCE:
            self.assertEqual((score(vector), env_score(vector)), (base, env), vector)

    def test_temporal_unknown_and_duplicate_metrics_are_rejected(self):
        for bad in ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/RL:O",
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/RC:C"]:
            with self.assertRaisesRegex(ValueError, "Temporal"):
                env_score(bad)
        with self.assertRaises(ValueError):
            score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:N")
        with self.assertRaises(ValueError):
            score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MC:N/MC:L")
        r = run(S / "cvss31.py", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Temporal", r.stderr)

    def test_env_vector_composes_base_requirements_and_modified(self):
        base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.assertEqual(env_vector(base, "CR:H/IR:M/AR:L", "-"), base + "/CR:H/IR:M/AR:L")
        self.assertEqual(env_score(env_vector(base, "CR:H/IR:M/AR:L", "-")), 9.3)
        self.assertEqual(env_vector(base, "CR:H/IR:M/AR:L", "MI:N/MC:N"), base + "/CR:H/IR:M/AR:L/MC:N/MI:N")
        with self.assertRaises(ValueError):
            env_vector(base, "CR:H/IR:M/AR:L", "CR:L")
        with self.assertRaises(ValueError):
            env_vector(base + "/MC:N", "CR:H/IR:M/AR:L", "")
        r = run(S / "cvss31.py", "--deployments", self.f.config, base, "prod=-;dev=MC:N")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Headline: High 7.5", r.stdout)

    def test_scopes_with_top_level_lib_directory(self):
        r = run(S / "make_scopes.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.f.check("scopes")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_long_agent_names_stay_unique(self):
        sys.path.insert(0, str(S))
        from make_tasks import agent_name
        names = set()
        a = agent_name("rv-branch-feature-patient-sleep-diary-export-1", names)
        b = agent_name("rv-branch-feature-patient-sleep-diary-export-2", names)
        self.assertNotEqual(a, b)
        self.assertTrue(len(a) <= 32 and len(b) <= 32)

    def test_parse_fails_without_findings_heading(self):
        out = self.f.review / "findings" / "review-x.md"
        out.write_text("# x\n\n## Issues\n\n### X-1: bad\n- Severity: High (CVSS 3.1 7.5, CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)\n\n## Files reviewed\n")
        r = run(S / "parse_findings.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_static_gate_fails_on_missing_tool(self):
        static = self.f.review / "static"
        (static / "status.txt").write_text("semgrep main exit 127\ngitleaks history missing\n")
        r = self.f.check("static")
        self.assertEqual(r.returncode, 1)
        self.assertIn("did not run", r.stdout)

    def master_fixture(self, rows):
        self.f.write_tsv(self.f.review / "findings" / "master-index.tsv", MASTER_HEADER, rows)

    def finalize(self):
        r = run(S / "finalize_index.py", "--config", self.f.config)
        rows = {}
        path = self.f.review / "findings" / "final-index.tsv"
        if path.exists():
            with open(path) as fh:
                rows = {x["id"]: x for x in csv.DictReader(fh, delimiter="\t")}
        return r, rows

    def test_finalize_reads_vector_with_trailing_text_and_refuted(self):
        v1 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.master_fixture([["T-SEC-001", "High", score(v1), v1, "prod=-", "a", "c", 1, "yes"], ["T-SEC-002", "High", score(v1), v1, "prod=-", "b", "c", 1, "yes"]])
        self.f.write_tsv(self.f.review / "refute" / "batches.tsv", ["batch", "ids"], [["ref-01", "T-SEC-001 T-SEC-002"]])
        (self.f.review / "refute" / "ref-01.md").write_text(
            "# r\n\n## T-SEC-001: a\n- Verdict: Downgraded\n- Base vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N; was PR:N\n"
            "- Environments: prod=-\n- Final severity: Medium (CVSS 3.1 5.0); was High\n\n"
            "## T-SEC-002: b\n- Verdict: Refuted\n- Final severity: Informational (CVSS 3.1 0.0)\n")
        r, rows = self.finalize()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((rows["T-SEC-001"]["severity"], rows["T-SEC-001"]["cvss"], rows["T-SEC-001"]["baseCvss"]), ("Medium", "5.0", "4.3"), "prod has IR:H")
        self.assertEqual((rows["T-SEC-002"]["severity"], rows["T-SEC-002"]["cvss"], rows["T-SEC-002"]["status"], rows["T-SEC-002"]["vector"]), ("Informational", "0.0", "Refuted", ""))
        r = self.f.check("refute")
        self.assertEqual(r.returncode, 1, "a downgraded High needs a second refuter round")
        self.assertIn("refute2", r.stdout)

    def test_feature_off_on_one_deployment_scores_zero_there(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=-;dev=MC:N/MI:N/MA:N", "a", "c", 1, "yes"]])
        r, rows = self.finalize()
        self.assertEqual(r.returncode, 0, r.stdout)
        row = rows["T-SEC-001"]
        self.assertEqual((row["severity"], row["cvss"], row["baseCvss"], row["status"]), ("High", "7.5", "7.5", "Unverified"))
        self.assertEqual(env_score(env_vector(v, "CR:L/IR:L/AR:L", "MC:N/MI:N/MA:N")), 0.0)
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=MC:N/MI:N/MA:N;dev=-", "a", "c", 1, "yes"]])
        r, rows = self.finalize()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((rows["T-SEC-001"]["severity"], rows["T-SEC-001"]["cvss"]), ("Medium", "5.7"), "headline comes from dev (CR:L) when prod turns the feature off")

    def test_master_gate_catches_wrong_headline(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        findings = self.f.review / "findings"
        (findings / "MASTER.md").write_text("# Master\n\n### T-SEC-001: a\n- Severity: High\n")
        (findings / "index.jsonl").write_text("")
        self.f.write_tsv(findings / "mapping.tsv", ["source_id", "source_file", "master_id"], [])
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=-;dev=-", "a", "c", 1, "yes"]])
        r = self.f.check("master")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.master_fixture([["T-SEC-001", "Medium", score(v), v, "prod=-;dev=-", "a", "c", 1, "yes"]])
        r = self.f.check("master")
        self.assertEqual(r.returncode, 1)
        self.assertIn("highest Environmental band is High", r.stdout)
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=-;staging=-", "a", "c", 1, "yes"]])
        r = self.f.check("master")
        self.assertEqual(r.returncode, 1)
        self.assertIn("staging", r.stdout)
        self.master_fixture([["T-SEC-001", "Informational", score(v), v, "prod=MC:N/MI:N/MA:N", "a", "c", 1, "no"]])
        r = self.f.check("master")
        self.assertEqual(r.returncode, 1, "a Base label of High needs refutation even when the headline is Informational")
        self.assertIn("refute should be yes", r.stdout)

    def test_master_gate_accepts_listed_out_of_scope_sources(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        findings = self.f.review / "findings"
        self.f.update(outOfScope=["chore/infra", "Pulumi code on the infra branch"])
        (findings / "index.jsonl").write_text(json.dumps({"file": "analyst-08.md", "id": "AN08-1"}) + "\n" + json.dumps({"file": "analyst-08.md", "id": "AN08-2"}) + "\n")
        self.f.write_tsv(findings / "mapping.tsv", ["source_id", "source_file", "master_id"], [["AN08-1", "analyst-08.md", "T-SEC-001"], ["AN08-2", "analyst-08.md", "out-of-scope"]])
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=-;dev=-", "a", "c", 1, "yes"]])
        entry = "# Master\n\n### T-SEC-001: a\n- Severity: High\n- Locations: `.ci.yml:3`; deploy job on chore/infra\n- Impact: x\n"
        (findings / "MASTER.md").write_text(entry)
        r = self.f.check("master")
        self.assertEqual(r.returncode, 1)
        self.assertIn("AN08-2 is out-of-scope but not listed", r.stdout)
        (findings / "MASTER.md").write_text(entry + "\n## Out of scope\n\n- AN08-2 (analyst-08.md): role trust, cause on chore/infra\n")
        r = self.f.check("master")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("T-SEC-001: Locations name out-of-scope chore/infra", r.stdout)
        self.assertIn("1 source findings mapped to out-of-scope", r.stdout)

    def test_brief_lists_out_of_scope_and_lead_notes(self):
        self.f.update(outOfScope=["chore/infra"], notes=["Verify is off."])
        r = run(S / "make_scopes.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(S / "make_tasks.py", "--config", self.f.config, "review")
        self.assertEqual(r.returncode, 0, r.stderr)
        brief = (self.f.review / "brief" / "BRIEF.md").read_text()
        self.assertIn("## Not in scope\n\n- chore/infra\n", brief)
        self.assertIn("## Lead notes\n\n- Verify is off.\n", brief)

    def test_refute_gate_catches_wrong_headline(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
        self.master_fixture([["T-SEC-001", "Medium", score(v), v, "prod=-", "a", "c", 1, "yes"]])
        self.f.write_tsv(self.f.review / "refute" / "batches.tsv", ["batch", "ids"], [["ref-01", "T-SEC-001"]])
        ref = self.f.review / "refute" / "ref-01.md"
        ref.write_text(f"## T-SEC-001: a\n- Verdict: Confirmed\n- Base vector: {v}\n- Environments: prod=-\n- Final severity: Medium (CVSS 3.1 5.0)\n")
        r = self.f.check("refute")
        self.assertEqual(r.returncode, 0, r.stdout)
        ref.write_text(f"## T-SEC-001: a\n- Verdict: Confirmed\n- Base vector: {v}\n- Environments: prod=-\n- Final severity: Medium (CVSS 3.1 4.3)\n")
        r = self.f.check("refute")
        self.assertEqual(r.returncode, 1, "prod has IR:H, so the headline score is 5.0, not the Base 4.3")
        self.assertIn("computed headline is Medium (CVSS 3.1 5.0)", r.stdout)
        ref.write_text(f"## T-SEC-001: a\n- Verdict: Downgraded\n- Base vector: {v}\n- Environments: prod=-\n- Final severity: Low (CVSS 3.1 5.0)\n")
        r = self.f.check("refute")
        self.assertEqual(r.returncode, 1)
        self.assertIn("computed headline is Medium", r.stdout)

    def test_empty_review_finalizes(self):
        self.master_fixture([])
        r, _ = self.finalize()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def data_fixture(self, finding, final=None):
        v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
        row = {"id": "T-SEC-001", "severity": "Medium", "cvss": 5.0, "vector": v, "baseCvss": 4.3, "environments": "prod=-;dev=MC:N/MI:N/MA:N",
               "status": "Unverified", "originalSeverity": "Medium", "refutedBy": "", "reproducedOn": "", "title": "t"}
        row.update(final or {})
        self.f.write_tsv(self.f.review / "findings" / "final-index.tsv", FINAL_HEADER, [[row[k] for k in FINAL_HEADER]])
        base = {"id": "T-SEC-001", "title": "t", "severity": "Medium", "cvss": 5.0, "vector": v, "baseCvss": 4.3, "status": "Unverified", "component": "c",
                "deployments": ["prod", "dev"], "environments": {"prod": {"modified": "", "note": ""}, "dev": {"modified": "MC:N/MI:N/MA:N", "note": "The feature is off."}},
                "reproducedOn": "", "summary": "s", "impact": "i", "attack": "a", "affectedCode": "- `lib/server/a.js:1`", "remediation": "r", "verification": None,
                "evidence": {"snippets": [{"file": "lib/server/a.js", "ref": "", "startLine": 1, "lang": "js", "code": "const a = 1;"}]}}
        base.update(finding)
        part = self.f.review / "part.json"
        part.write_text(json.dumps([base]))
        return self.f.check("data", "--part", part)

    def test_data_accepts_consistent_finding(self):
        r = self.data_fixture({})
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_data_rejects_score_drift_from_final_index(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
        r = self.data_fixture({"vector": v, "baseCvss": score(v), "cvss": 5.7})
        self.assertEqual(r.returncode, 1)
        self.assertIn("final-index", r.stdout)
        r = self.data_fixture({"environments": {"prod": {"modified": "", "note": ""}, "dev": {"modified": "", "note": ""}}})
        self.assertEqual(r.returncode, 1)
        self.assertIn("environments", r.stdout)

    def test_data_rejects_missing_snippet_source(self):
        r = self.data_fixture({"evidence": {"snippets": [{"file": "nope.js", "ref": "", "startLine": 1, "code": "x"}]}})
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot find", r.stdout)

    def test_data_rejects_wrong_snippet_line(self):
        r = self.data_fixture({"evidence": {"snippets": [{"file": "lib/server/a.js", "ref": "", "startLine": 2, "code": "const a = 1;"}]}})
        self.assertEqual(r.returncode, 1)

    def test_data_rejects_wrong_headline(self):
        r = self.data_fixture({"severity": "Low"}, final={"severity": "Low"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("highest Environmental band is Medium", r.stdout)
        r = self.data_fixture({"environments": {"prod": {"modified": "", "note": ""}, "dev": {"modified": "MC:N/MI:N/MA:N", "note": ""}}})
        self.assertEqual(r.returncode, 1)
        self.assertIn("reason", r.stdout)

    def test_data_without_vector_is_informational(self):
        envs = {"prod": {"modified": "", "note": ""}}
        r = self.data_fixture({"vector": "", "baseCvss": 0, "cvss": 0, "severity": "Informational", "deployments": ["prod"], "environments": envs},
                              final={"vector": "", "baseCvss": 0.0, "cvss": 0.0, "severity": "Informational", "environments": "prod=-"})
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_parse_checks_base_label_and_reads_deployment_differences(self):
        out = self.f.review / "findings" / "review-x.md"
        head = "# x\n\n## Findings\n\n### X-1: t\n"
        rest = ("- CWE: CWE-1 x\n- Location: a:1\n- Confidence: High\n- Preconditions: p\n- Description: d\n- Impact: i\n- Exploit narrative: e\n- Fix: f\n"
                "- Deployment differences: dev: the flag is off\n\n## Files reviewed\n")
        out.write_text(head + "- Severity: High (CVSS 3.1 7.5, CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)\n" + rest)
        r = run(S / "parse_findings.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 0, r.stdout)
        entry = json.loads((self.f.review / "findings" / "index.jsonl").read_text().splitlines()[0])
        self.assertEqual(entry["deploymentDifferences"], "dev: the flag is off")
        out.write_text(head + "- Severity: Medium (CVSS 3.1 7.5, CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)\n" + rest)
        self.assertEqual(run(S / "parse_findings.py", "--config", self.f.config).returncode, 1)
        out.write_text(head + "- Severity: High (CVSS 3.1 7.5, CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/MC:N)\n" + rest)
        self.assertEqual(run(S / "parse_findings.py", "--config", self.f.config).returncode, 1)

    def test_make_tasks_rejects_bad_requirements(self):
        deps = json.loads(json.dumps(self.f.cfg["deployments"]))
        deps[0]["requirements"] = "CR:H/IR:X/AR:L"
        self.f.update(deployments=deps)
        r = run(S / "make_tasks.py", "--config", self.f.config, "dedupe")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("requirements", r.stderr)

    def test_data_rejects_pandoc_attributes(self):
        r = self.data_fixture({"summary": 'Hover [here]{onmouseover="alert(1)"}.'})
        self.assertEqual(r.returncode, 1)

    def test_sanitizer_strips_handlers_and_unsafe_links(self):
        from build_report import sanitize_html
        out = sanitize_html('<p><span onmouseover="x" style="y">a</span><a href="javascript:z">b</a><img src=x onerror=1><script>c</script>d</p>')
        self.assertNotRegex(out, r"on\w+=|style=|javascript:|<img|<script")
        self.assertIn("d</p>", out)

    def test_code_blocks_and_internal_links_render_without_links(self):
        from build_report import convert
        out = convert({"x": "Fix:\n\n```ts\nconst a = 1;\nconst b = 2;\n```\n\nSee [roadmap](#roadmap)."}, "html")["x"]
        self.assertNotIn("<a", out)
        typ = convert({"x": "See [roadmap](#roadmap) and [the matrix](#/section/access-matrix)."}, "typst")["x"]
        self.assertNotIn("#link(<", typ)
        self.assertNotIn("#link(label", typ)

    def test_finalize_rejects_verdict_that_does_not_match_the_change(self):
        v1 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.master_fixture([["T-SEC-001", "High", score(v1), v1, "prod=-", "a", "c", 1, "yes"]])
        self.f.write_tsv(self.f.review / "refute" / "batches.tsv", ["batch", "ids"], [["ref-01", "T-SEC-001"]])
        (self.f.review / "refute" / "ref-01.md").write_text(
            "## T-SEC-001: a\n- Verdict: Confirmed\n- Base vector: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N\n- Environments: prod=-\n- Final severity: Low (CVSS 3.1 3.1)\n")
        r, _ = self.finalize()
        self.assertEqual(r.returncode, 1)
        self.assertIn("Downgraded", r.stdout)

    def verify_fixture(self, verify, result):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.master_fixture([["T-SEC-001", "High", score(v), v, "prod=-", "a", "c", 1, "yes"]])
        self.f.update(verify={"mode": "local", "targets": ["http://localhost:3000"], "deployedTargets": [], "authorisation": "",
                              "start": "npm run dev", "accounts": "alice@example.test", "reset": "npm run db:reset", **verify})
        self.f.write_tsv(self.f.review / "verify" / "batches.tsv", ["batch", "ids"], [["ver-01", "T-SEC-001"]])
        (self.f.review / "verify" / "ver-01.md").write_text("# v\n\n## T-SEC-001: a\n" + result)
        return self.f.check("verify")

    def test_verify_mode_none_skips_the_phase(self):
        r = run(S / "make_tasks.py", "--config", self.f.config, "verify")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skipping the verify phase", r.stdout)
        manifest = (self.f.review / "tasks" / "verify" / "manifest.tsv").read_text().splitlines()
        self.assertEqual(len(manifest), 1, "only the header")
        r = self.f.check("verify")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_verify_gate_checks_targets_and_poc(self):
        poc = self.f.review / "verify" / "poc" / "T-SEC-001" / "poc.sh"
        ok = f"- Result: Reproduced\n- Target: http://localhost:3000/\n- Deployment: local\n- PoC: {poc}\n- Output: 200\n- Cleanup: reset\n"
        r = self.verify_fixture({}, ok)
        self.assertEqual(r.returncode, 1, "no PoC file yet")
        self.assertIn("PoC", r.stdout)
        poc.parent.mkdir(parents=True)
        poc.write_text("curl http://localhost:3000/x\n")
        r = self.verify_fixture({}, ok)
        self.assertEqual(r.returncode, 0, r.stdout)
        r, rows = self.finalize()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((rows["T-SEC-001"]["status"], rows["T-SEC-001"]["reproducedOn"], rows["T-SEC-001"]["severity"]), ("Reproduced", "local", "High"))
        r = self.verify_fixture({"targets": ["http://10.0.0.5:3000"]}, ok)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not a loopback", r.stdout)
        r = self.verify_fixture({}, ok.replace("http://localhost:3000/", "https://app.example.org"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("not in the allowed targets", r.stdout)
        r = self.verify_fixture({"deployedTargets": ["https://app.example.org"]}, ok)
        self.assertEqual(r.returncode, 1, "deployed targets need deployed mode")
        r = self.verify_fixture({"mode": "deployed", "deployedTargets": ["https://app.example.org"]}, ok)
        self.assertEqual(r.returncode, 1)
        self.assertIn("authorisation", r.stdout)
        auth = "Jane Doe (system owner) authorised testing of app.example.org on 2026-12-01"
        deployed = "- Result: Not reproduced\n- Target: https://app.example.org\n- Deployment: prod\n- PoC: none\n- Output: 403\n- Cleanup: none needed\n"
        r = self.verify_fixture({"mode": "deployed", "deployedTargets": ["https://app.example.org"], "authorisation": auth}, deployed)
        self.assertEqual(r.returncode, 0, r.stdout)
        r = self.verify_fixture({}, "- Result: Maybe\n")
        self.assertEqual(r.returncode, 1)

    def test_verify_selects_medium_and_up_in_batches(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        low = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
        rows = [[f"T-SEC-{i:03d}", "High", score(v), v, "prod=-", "a", "c", 1, "yes"] for i in range(1, 5)]
        rows.append(["T-SEC-005", "Low", score(low), low, "prod=-", "b", "c", 1, "no"])
        self.master_fixture(rows)
        self.assertEqual(self.finalize()[0].returncode, 0)
        self.f.update(verify={"mode": "local", "targets": ["http://127.0.0.1:8080"], "deployedTargets": [], "authorisation": "",
                              "start": "make run", "accounts": "test user", "reset": "make reset"})
        r = run(S / "make_tasks.py", "--config", self.f.config, "verify")
        self.assertEqual(r.returncode, 0, r.stderr)
        batches = (self.f.review / "verify" / "batches.tsv").read_text().splitlines()[1:]
        self.assertEqual([len(b.split("\t")[1].split()) for b in batches], [2, 2])
        self.assertNotIn("T-SEC-005", "".join(batches))
        task = (self.f.review / "tasks" / "verify" / "ver-01.md").read_text()
        self.assertIn("http://127.0.0.1:8080", task)
        self.assertNotIn("{{", task)

    def test_markdown_report_shows_base_and_environmental_scores(self):
        from build_report import load, markdown_report
        data = self.f.root / "data"
        (data / "sections").mkdir(parents=True)
        (data / "sections" / "scope-and-method.md").write_text("## Method\n\nx\n")
        (data / "sections" / "roadmap.md").write_text("## Fix now {#now}\n\n1. Fix.\n")
        meta = {"title": "T", "system": "s", "organisation": "o", "date": "2026-12-03", "overallRisk": "High", "branches": [{"name": "main", "commit": "abc", "role": "r"}],
                "deployments": [{"key": "prod", "label": "Production", "requirements": "CR:M/IR:H/AR:L"}, {"key": "dev", "label": "Developer machines", "short": "Developer", "requirements": "CR:L/IR:L/AR:L"}],
                "sectionOrder": ["scope-and-method", "roadmap"]}
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        finding = {"id": "T-SEC-001", "title": "t", "severity": "High", "cvss": 7.5, "baseCvss": 7.5, "vector": v, "status": "Reproduced", "component": "c",
                   "summary": "s", "deployments": ["prod", "dev"], "environments": {"prod": {"modified": "", "note": ""}, "dev": {"modified": "MC:N/MI:N/MA:N", "note": "Off."}},
                   "reproducedOn": "local", "verification": None}
        (data / "meta.json").write_text(json.dumps(meta))
        info = {"id": "T-SEC-002", "title": "u", "severity": "Informational", "cvss": 0.0, "baseCvss": 0.0, "vector": "", "status": "Downgraded", "originalSeverity": "High",
                "component": "c", "summary": "s", "deployments": ["prod"], "environments": {"prod": {"modified": "", "note": ""}}, "verification": None}
        low = {"id": "T-SEC-003", "title": "w", "severity": "High", "cvss": 7.5, "baseCvss": 7.5, "vector": v, "status": "Confirmed", "component": "c",
               "summary": "s", "deployments": ["prod"], "environments": {"prod": {"modified": "", "note": ""}}, "verification": None}
        (data / "findings.json").write_text(json.dumps([low, info, finding]))
        md = markdown_report(load(data))
        self.assertIn("Base score 7.5", md)
        self.assertIn(f"| Production | High | 7.5 | `{v}/CR:M/IR:H/AR:L` |  |", md)
        self.assertNotIn("No modified metrics", md)
        self.assertIn(f"| Developer | Informational | 0.0 | `{v}/CR:L/IR:L/AR:L/MC:N/MI:N/MA:N` | Off. |", md)
        self.assertIn("Deployments: Developer: Developer machines.", md)
        self.assertIn("| T-SEC-002 | u | Informational | 0.0 | – | Not scored | Downgraded (was High) |", md)
        self.assertIn("## Fix now\n\n1. Fix.", md)
        self.assertNotIn("{#now}", md)
        self.assertLess(md.index("## T-SEC-001:"), md.index("## T-SEC-003:"), "ID order within a severity")
        self.assertLess(md.index("## T-SEC-003:"), md.index("## T-SEC-002:"), "severity groups first")
        self.assertIn("Reproduced on a local instance.", md)

    def test_data_rejects_javascript_links(self):
        r = self.data_fixture({"remediation": "[x](javascript:alert(1))"})
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
