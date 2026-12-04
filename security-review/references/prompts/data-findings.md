You write report data for findings `{{RANGE}}` (inclusive; every ID in that range in `{{REVIEW_DIR}}/findings/final-index.tsv`).

1. Hard rules: read-only on all code and checkouts, no network requests to any server, no sub-agents, no secret values. Write only `{{OUTPUT}}`.
2. Read `{{SKILL_DIR}}/references/report-data.md` in full, including its writing rules, and `{{SKILL_DIR}}/references/severity-method.md`. If a writing-documents skill is available, read and apply its style rules; skip its cold-read step (the review has its own cold-read phase).
3. Sources of truth:
   - `findings/final-index.tsv`: the only source for `severity`, `cvss`, `vector`, `baseCvss`, `status`, `originalSeverity` and `reproducedOn`. Copy them exactly. Its `environments` column (`key=<modified metrics or ->;...`) gives `deployments` (the keys, in the same order) and the `modified` value of each entry in `environments` (empty for `-`).
   - `refute/<refutedBy>.md` (file named in final-index.tsv), its `Deployment check`, or else `findings/MASTER.md`, its `Environmental` lines: the `note` of each deployment that has modified metrics, in one plain sentence. The note is empty when nothing is modified.
   - `findings/MASTER.md`: the content of each finding (locations, description, impact, narrative, fix).
   - `refute/<refutedBy>.md`: the `verification` object and corrections. Findings with an empty `refutedBy` have `verification: null`.
   - Never compute scores. `check.py` recomputes every score from these values. Never copy proof-of-concept scripts or verifier output into the data; `reproducedOn` is enough.
4. `roadmap` must be one of these group ids: {{ROADMAP_GROUPS}}.
5. Readers: non-technical stakeholders (title, summary, impact in plain language) and engineers (attack, affectedCode, evidence, remediation).
6. Evidence snippets: copy verbatim, contiguous lines from the file at the stated ref, with the true start line; read the file to copy them. `file` is relative to the repository root (or to the library or related repository root). Never use export paths in `file`; put the branch in `ref`.
7. Write a JSON array of finding objects to `{{OUTPUT}}`, then run `python3 {{SKILL_DIR}}/scripts/check.py --config {{REVIEW_DIR}}/review.json data --part {{OUTPUT}}` and fix every problem it reports.
