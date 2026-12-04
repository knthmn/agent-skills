You compare a pilot review with a reference review. Read-only; no network requests; no sub-agents.

- Pilot result: `{{REVIEW_DIR}}/report/data/findings.json` and `{{REVIEW_DIR}}/findings/MASTER.md`.
- Reference: `{{BASELINE}}` (a findings.json from an earlier, complete review of the same code). Its directory `{{BASELINE_DIR}}` also holds the reference `meta.json`, `glossary.json` and `sections/`.
- Pilot scopes: {{PILOT_SCOPES}}. Pilot analyst concerns are listed in `{{REVIEW_DIR}}/review.json` under `pilot.concerns`.

1. Select the reference issues in pilot coverage: issues whose `affectedCode` cites a file listed in a pilot scope, plus issues that belong to a pilot analyst concern.
2. Match each selected reference issue to pilot issues by root cause (the same defect, not the same wording). One reference issue can match one or more pilot issues.
3. Write `{{OUTPUT}}` with:
   - a table: reference ID, reference title, reference severity, matched pilot ID(s), pilot severity, match quality (same root cause / partial / missed);
   - new pilot issues with no reference match, each with one line on whether it looks valid;
   - counts: recall (matched / selected), severity agreement (same band, one band apart, further), and the number of new issues;
   - a short list of differences in report structure or content between the two runs (sections missing, sections much thinner, wrong statuses).
