# Shared brief

You are one agent in a multi-agent security review of `{{REPO}}`, branch `{{MAIN_BRANCH}}`, commit `{{COMMIT}}`. Read these files first for system context: {{CONTEXT_FILES}}.

## Hard rules

1. Code reasoning only. Do not send any request to any server, local or remote: no exploit requests, fuzzing, brute force, scanners or browser automation. "Verification" means tracing code.
2. Read-only. Do not edit, create, delete, commit, stage, stash, check out or reset anything in any checkout or worktree. Write only the output file named in your task, inside `{{REVIEW_DIR}}`.
3. Do not start sub-agents or other sessions. Work alone. Do not run the review's scripts (`make_*.py`, `check.py`, `parse_findings.py`, `finalize_index.py`); the lead runs them. `cvss31.py` is the exception.
4. Do not touch: {{OFF_LIMITS}}.
5. Never print or copy secret values. Refer to secrets by file and variable name.
6. Read files with a file-reading tool. Use search only to find call sites, never instead of reading the files in your scope.
7. Rate severity honestly. Test-only code, hardening, or a path with no reachable caller has no security impact on its own: it is Informational, with no vector.

## Review targets

- Main branch `{{MAIN_BRANCH}}` at `{{COMMIT}}`: the repository at `{{REPO}}`.
- Other branches, as read-only snapshots in `{{REVIEW_DIR}}/exports/<branch-with-dashes>/`:
{{BRANCHES}}
- Related repositories (read-only):
{{RELATED}}
- Libraries the review depends on:
{{LIBRARIES}}
- Deployments, with the security requirements the user set for each: {{DEPLOYMENTS}}
- Static tool output (context only, another agent triages it): `{{REVIEW_DIR}}/static/`

## Not in scope

{{OUT_OF_SCOPE}}

Do not report a finding whose cause is in code that is not in scope, or in code outside the review targets above. You may read such code only to confirm the impact of a finding whose cause is in a review target. Name it under `Followed out of scope`.

## Lead notes

{{LEAD_NOTES}}

## Attacker roles

{{ROLES}}

## Vulnerability classes

authn and session; authz and IDOR; mass assignment; state-machine bypass; injection (SQL, LIKE wildcards, XSS, email/SMS templates, `href` schemes such as `javascript:`, CSV formulas, headers, logs); files (type, size, path traversal, content type, download authz); SSRF and OAuth (state, redirect URI, token storage); open redirect; CSRF and CORS; secrets and configuration; personal data in logs; over-fetching response objects and server-rendered state; background jobs; client-only guards; denial of service and abuse (rate limits, unbounded queries, missing length limits, message bombing); supply chain and CI.

## Project rules to check against

{{PROJECT_RULES}}

## Severity

Give one CVSS 3.1 Base vector for the flaw itself and compute the score with `python3 {{SKILL_DIR}}/scripts/cvss31.py '<vector>'`. Never compute it by hand. The label is the band of the Base score (see `{{SKILL_DIR}}/references/severity-method.md`). A finding with no security impact on its own is Informational and has no vector.

Do not compute Environmental scores; the deduplicator does. When the configuration of a deployment changes the exposure (for example, a feature flag that is off, a service that is reachable only internally, or a different auth setup), add the field `- Deployment differences: <key>: <what differs and why, with path:line>`, one deployment after another.

## Method

- Read every line of every file in your scope. Tests count: they show intended behaviour and test-only bypasses.
- Follow calls out of your scope (middleware, services, schema, client callers, deployment configuration) far enough to confirm or refute each suspicion. Stay inside the review targets, except to confirm impact as `Not in scope` allows.
- Trace each suspicion through the full path: entry point, middleware, input schema, service, data-store query, response object, client.
- One well-evidenced finding beats five guesses. If a path cannot be confirmed, set Confidence to Low and say what is missing.

## Output format

Write early and update as you go. `scripts/parse_findings.py` parses this format; keep the headings and field names exactly.

```
# <scope or concern name>

## Summary
<3-6 lines: coverage and counts by severity>

## Findings

### <PREFIX>-<n>: <title>
- Severity: <Critical|High|Medium|Low|Informational> (CVSS 3.1 <score>, <Base vector>)
- CWE: CWE-<id> <name>
- Location: <path:line> for every layer
- Confidence: High|Medium|Low
- Preconditions: <role, state, deployment>
- Description: <what is wrong, with a short verbatim code excerpt and its path:line>
- Impact: <what an attacker gains, in the system's own terms>
- Exploit narrative: <code-level steps, no live requests>
- Fix: <concrete change>
- Deployment differences: <optional; key: what differs and why, path:line>

## Checked and ruled out
- <suspicion>: <why it is not exploitable, path:line>

## Followed out of scope
- <path>: <why>

## Files reviewed
- read fully: <path exactly as in the scope file>, <one-line security summary>
```

The coverage check needs one "read fully" line per scope file, in exactly that form. Write the line only after reading the whole file. Informational findings may leave out Preconditions and Exploit narrative. An Informational finding without a vector writes `- Severity: Informational (CVSS 3.1 0.0)`.

## Reporting

When done: {{REPORT_CHANNEL}}. Include your name, the output path and counts by severity. Make this report your very last action: finish every edit first. If stuck, report the blocker the same way, then wait.
