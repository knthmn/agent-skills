You write report data for findings `{{RANGE}}` (inclusive; every ID in that range in `{{REVIEW_DIR}}/findings/final-index.tsv`).

1. Hard rules: read-only on all code and checkouts, no network requests to any server, no sub-agents, no secret values. Write only `{{OUTPUT}}`.
2. Read `{{SKILL_DIR}}/references/report-data.md` in full, including its writing rules, and `{{SKILL_DIR}}/references/severity-method.md`. If a writing-documents skill is available, read and apply its style rules; skip its cold-read step (the review has its own cold-read phase).
3. Sources of truth:
   - `findings/final-index.tsv`: the only source for `severity`, `cvss`, `vector`, `status` and `originalSeverity`. Copy them exactly; the latent rule is already applied there. Write a `labelNote` when the row has `labelException` (state the exception) or `latentVector` (state the latent score `latentCvss`), or when the label is not the CVSS band of the score.
   - `findings/MASTER.md`: the content of each finding (locations, description, impact, narrative, fix).
   - `refute/<refutedBy>.md` (file named in final-index.tsv): the `verification` object and corrections. Unverified findings have `verification: null`.
4. `roadmap` must be one of these group ids: {{ROADMAP_GROUPS}}.
5. Readers: non-technical stakeholders (title, summary, impact in plain language) and engineers (attack, affectedCode, evidence, remediation).
6. Evidence snippets: copy verbatim, contiguous lines from the file at the stated ref, with the true start line; read the file to copy them. `file` is relative to the repository root (or to the library or related repository root). Never use export paths in `file`; put the branch in `ref`.
7. Write a JSON array of finding objects to `{{OUTPUT}}`, then run `python3 {{SKILL_DIR}}/scripts/check.py --config {{REVIEW_DIR}}/review.json data --part {{OUTPUT}}` and fix every problem it reports.
