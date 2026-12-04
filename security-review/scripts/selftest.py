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
from cvss31 import score  # noqa: E402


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
        for k, v in list(cfg.items()):
            if isinstance(v, str) and "TODO" in v:
                cfg[k] = "x"
        cfg["roles"] = ["visitor"]
        cfg["models"] = {k: "m" for k in cfg["models"]}
        cfg["scopeTarget"] = 2
        self.config.write_text(json.dumps(cfg))
        self.cfg = cfg

    def check(self, gate, *extra):
        return run(S / "check.py", "--config", self.config, gate, *extra)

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

    def test_finalize_reads_vector_with_trailing_text_and_refuted(self):
        v1 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        self.f.write_tsv(self.f.review / "findings" / "master-index.tsv", ["id", "severity", "cvss", "vector", "title", "component", "agents_count", "label_exception", "refute"],
                         [["T-SEC-001", "High", score(v1), v1, "a", "c", 1, "", "yes"], ["T-SEC-002", "High", score(v1), v1, "b", "c", 1, "", "yes"]])
        self.f.write_tsv(self.f.review / "refute" / "batches.tsv", ["batch", "ids"], [["ref-01", "T-SEC-001 T-SEC-002"]])
        (self.f.review / "refute" / "ref-01.md").write_text(
            "# r\n\n## T-SEC-001: a\n- Verdict: Downgraded\n- Final severity: Medium (CVSS 3.1 4.3, CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N); was High\n\n"
            "## T-SEC-002: b\n- Verdict: Refuted\n- Final severity: Informational (CVSS 3.1 0.0)\n")
        r = run(S / "finalize_index.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 0, r.stdout)
        with open(self.f.review / "findings" / "final-index.tsv") as fh:
            rows = {x["id"]: x for x in csv.DictReader(fh, delimiter="\t")}
        self.assertEqual((rows["T-SEC-001"]["severity"], rows["T-SEC-001"]["cvss"]), ("Medium", "4.3"))
        self.assertEqual((rows["T-SEC-002"]["severity"], rows["T-SEC-002"]["cvss"], rows["T-SEC-002"]["status"]), ("Informational", "0.0", "Refuted"))
        r = self.f.check("refute")
        self.assertEqual(r.returncode, 1, "a downgraded High needs a second refuter round")

    def test_empty_review_finalizes(self):
        self.f.write_tsv(self.f.review / "findings" / "master-index.tsv", ["id", "severity", "cvss", "vector", "title", "component", "agents_count", "label_exception", "refute"], [])
        r = run(S / "finalize_index.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def data_fixture(self, finding, final_severity="Medium"):
        v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
        self.f.write_tsv(self.f.review / "findings" / "final-index.tsv", ["id", "severity", "cvss", "vector", "status", "originalSeverity", "refutedBy", "latentVector", "labelException", "title"],
                         [["T-SEC-001", final_severity, 4.3, v, "Unverified", final_severity, "", "", "", "t"]])
        base = {"id": "T-SEC-001", "title": "t", "severity": "Medium", "cvss": 4.3, "vector": v, "status": "Unverified", "component": "c",
                "summary": "s", "impact": "i", "attack": "a", "affectedCode": "- `lib/server/a.js:1`", "remediation": "r", "verification": None,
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
        r = self.data_fixture({"vector": v, "cvss": score(v)})
        self.assertEqual(r.returncode, 1)
        self.assertIn("final-index", r.stdout)

    def test_data_rejects_missing_snippet_source(self):
        r = self.data_fixture({"evidence": {"snippets": [{"file": "nope.js", "ref": "", "startLine": 1, "code": "x"}]}})
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot find", r.stdout)

    def test_data_rejects_wrong_snippet_line(self):
        r = self.data_fixture({"evidence": {"snippets": [{"file": "lib/server/a.js", "ref": "", "startLine": 2, "code": "const a = 1;"}]}})
        self.assertEqual(r.returncode, 1)

    def test_data_rejects_label_outside_band_without_note(self):
        r = self.data_fixture({"severity": "Low"}, final_severity="Low")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not the band", r.stdout)
        r = self.data_fixture({"severity": "Low", "labelNote": "One band lower: own records only."}, final_severity="Low")
        self.assertEqual(r.returncode, 0, r.stdout)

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
        self.f.write_tsv(self.f.review / "findings" / "master-index.tsv", ["id", "severity", "cvss", "vector", "title", "component", "agents_count", "label_exception", "refute"],
                         [["T-SEC-001", "High", score(v1), v1, "a", "c", 1, "", "yes"]])
        self.f.write_tsv(self.f.review / "refute" / "batches.tsv", ["batch", "ids"], [["ref-01", "T-SEC-001"]])
        (self.f.review / "refute" / "ref-01.md").write_text(
            "## T-SEC-001: a\n- Verdict: Confirmed\n- Final severity: Low (CVSS 3.1 3.1, CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N)\n")
        r = run(S / "finalize_index.py", "--config", self.f.config)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Downgraded", r.stdout)

    def test_data_rejects_javascript_links(self):
        r = self.data_fixture({"remediation": "[x](javascript:alert(1))"})
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
