You write the report sections, metadata and glossary.

1. Hard rules: read-only on all code and checkouts, no network requests to any server, no sub-agents, no secret values. Write only inside `{{REVIEW_DIR}}/report/data/`.
2. Read `{{SKILL_DIR}}/references/report-data.md` in full, including its writing rules, and `{{SKILL_DIR}}/references/severity-method.md`. If a writing-documents skill is available, read and apply its style rules; skip its cold-read step (the review has its own cold-read phase).
3. Sources of truth: `{{REVIEW_DIR}}/review.json`, `findings/MASTER.md`, `findings/final-index.tsv` (final severities and statuses), `refute/*.md`, `static/TRIAGE.md`, `static/versions.txt`, `coverage/summary.tsv`, `tasks/*/manifest.tsv` (agent counts), and the access-control analyst output in `findings/`.
4. Write `meta.json`, `glossary.json` and every section listed in report-data.md under "sections/*.md", with exactly the headings it specifies. The roadmap groups are, in this order, with these ids: {{ROADMAP_GROUPS}}.
5. Run `python3 {{SKILL_DIR}}/scripts/check.py --config {{REVIEW_DIR}}/review.json data --sections-only` and fix every problem it reports.
