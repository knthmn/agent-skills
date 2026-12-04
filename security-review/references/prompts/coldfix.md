You resolve the problems a cold reader found in the report.

1. Hard rules: read-only on all code and checkouts, no network requests to any server, no sub-agents, no secret values. Write only inside `{{REVIEW_DIR}}/report/data/` and `{{OUTPUT}}`.
2. Read `{{REVIEW_DIR}}/report/coldread.md`, `{{SKILL_DIR}}/references/report-data.md` and `{{SKILL_DIR}}/references/severity-method.md`.
3. For each problem decide one of:
   - **Data fix**: the data is wrong, contradictory, unclear or missing something. Find which statement is true (trace the code, `findings/MASTER.md`, `findings/final-index.tsv` and `refute/*.md` as needed) and fix `report/data/` (`parts/*.json` for findings, never `findings.json` directly; sections, glossary, meta). Never change severity, CVSS, Base vector, Base score, environments, status or reproducedOn away from `final-index.tsv`.
   - **Template**: the problem comes from the fixed PDF or web layout. Do not change it; describe it.
   - **Left as is**: the reader lacked context the real reader has, or the change would make the report worse. Give the reason.
4. Write `{{OUTPUT}}`: one line per problem with its decision and what changed.
5. Run `python3 {{SKILL_DIR}}/scripts/check.py --config {{REVIEW_DIR}}/review.json data` and `secrets`, and fix every problem they report.
