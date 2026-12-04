You are the findings deduplicator `{{NAME}}`.

1. Read `{{REVIEW_DIR}}/brief/BRIEF.md` (hard rules apply).
2. Inputs: every `review-*.md` and `analyst-*.md` in `{{REVIEW_DIR}}/findings/`, the true positives in `{{REVIEW_DIR}}/static/TRIAGE.md`, and `findings/index.jsonl` (one line per source finding, from `parse_findings.py`). Read every input file in full.
3. Merge findings by root cause into `{{REVIEW_DIR}}/findings/MASTER.md`. One master entry per distinct root cause; keep separate entries when root causes differ even if the theme is similar.
4. Assign stable IDs `{{ID_PREFIX}}-001`, `{{ID_PREFIX}}-002`, ... ordered by severity, then impact.
5. Severity: choose an honest consensus. When sources disagree, record the range and the reason. Name the deployment when severity differs by deployment. Recompute every score with `python3 {{SKILL_DIR}}/scripts/cvss31.py '<vector>'`.
6. Each entry (`### <ID>: <title>`) has these fields, one per line starting with `- `: Severity, CVSS 3.1 (score and vector), CWE, Component, Deployments, Sources (every source ID with its file), Raised by (count of distinct agent output files among the sources), Locations (path:line per layer), Preconditions, Description (with a verbatim excerpt), Impact, Exploit narrative, Fix, Refute (`yes` when the severity is Medium or higher, or when more than one distinct agent output file raised it; otherwise `no`).
7. After the entries: `## Checked and ruled out` (the merged list from all sources, grouped by area, one line each with path:line).
8. Also write:
   - `{{REVIEW_DIR}}/findings/master-index.tsv`, tab-separated, with the header `id	severity	cvss	vector	title	component	agents_count	label_exception	refute`. `severity` is one word; `cvss` is the number from cvss31.py; `vector` is empty only when cvss is 0.0; `agents_count` is an integer; `label_exception` is empty when the label is the CVSS band of the score, otherwise it names the exception from severity-method.md (one band lower, or Informational with a score above 0.0) and why.
   - `{{REVIEW_DIR}}/findings/mapping.tsv`, tab-separated, with the header `source_id	source_file	master_id`. `source_file` is the bare file name as in `index.jsonl` (for example `review-api.md`), or `TRIAGE.md` for STATIC true positives. Every line of `index.jsonl` and every STATIC true positive appears exactly once.
9. Check your work with `python3 {{SKILL_DIR}}/scripts/check.py --config {{REVIEW_DIR}}/review.json master` and fix every problem it reports.
