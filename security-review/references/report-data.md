# Report data

One data set feeds the PDF, the web viewer and the Markdown copy. `scripts/check.py data` validates it; `scripts/build_report.py` converts Markdown fields with pandoc (raw HTML disabled; non-http link targets are neutralised) and renders the outputs. Prose fields are Markdown (CommonMark, pipe tables, fenced code).

```
<review>/report/data/
  meta.json
  parts/data-findings-<n>.json   written by the data agents; check.py data merges them into findings.json
                                 (edit the parts, never findings.json, once parts exist)
  findings.json
  glossary.json
  sections/<stem>.md
```

Final severity, CVSS, vector and status per issue come from `findings/final-index.tsv` (written by `finalize_index.py` from the refuter verdicts). `check.py data` fails when findings.json disagrees in any of these values; the latent rule is already applied in final-index.tsv. It also fails when `labelNote` is empty although the label is out of band or the final index records a `labelException` or `latentVector`.

## meta.json

```json
{
  "title": "Example security review",
  "system": "Example web application",
  "organisation": "Example team",
  "date": "2026-12-03",
  "overallRisk": "Medium",
  "locale": "en-AU",
  "generatedBy": "security-review skill, AI agents",
  "branches": [{"name": "main", "commit": "abc1234", "role": "Main branch"}],
  "alsoReviewed": [{"name": "some-library", "version": "1.2.3", "role": "SSO library, read in full"}],
  "deployments": [{"key": "prod", "label": "Production"}, {"key": "dev", "label": "Developer machines"}],
  "sectionOrder": ["executive-summary", "scope-and-method", "roadmap", "static-results", "dependencies", "no-findings", "access-matrix", "severity-method"],
  "appendices": ["access-matrix", "severity-method"],
  "sectionTitles": {"roadmap": "Remediation roadmap", "static-results": "Static analysis", "no-findings": "Areas with no issues"},
  "navGroups": [
    {"title": "Action", "sections": ["roadmap"]},
    {"title": "Supporting detail", "sections": ["scope-and-method", "static-results", "dependencies", "no-findings"]},
    {"title": "Reference", "sections": ["access-matrix", "severity-method"]}
  ]
}
```

- `sectionOrder` sets the order in both outputs. The PDF puts the issues summary and the issues in detail after `scope-and-method`, and the glossary last.
- `appendices` lists section stems that the PDF prints as lettered appendices.
- `sectionTitles` is optional. The default title is the stem with dashes as spaces. Titles apply to both outputs.
- `locale` (from review.json) sets date formatting and PDF hyphenation language. Default `en`.
- `navGroups` groups the web sidebar. Executive summary and All issues always sit at the top without a heading. Sections not listed go under "More"; without `navGroups`, all sections go under "Report details".

## sections/*.md

- Start at `##` level. The build adds the section title. `check.py data` enforces the headings below.
- `executive-summary.md` (one printed page; the build adds the severity counts): `## Key points`, `## Deployments`, `## Issues that matter most` (3-5 issues in plain language), `## What to do first`.
- `scope-and-method.md`: `## Branches reviewed` (table: branch, commit, role), `## Also reviewed` (table: item, version or commit, why), `## Method` (numbered phases), `## Agents, models and tools` (bullets: agent roles with counts and model; then one table: tool, version, what it scanned, configuration), `## Coverage` (one or two sentences with figures), `## Limitations` (bullets).
- `roadmap.md`: a total-effort line, then one `## Title {#id}` heading per group in `review.json` `roadmapGroups` (default ids `now`, `before-release`, `next`, `later`), each with a ranked numbered list: action, issue IDs, effort. Findings use the same ids in `roadmap`.
- `static-results.md`: per-tool counts table (raw, true positive, false positive, test-only) and notable points.
- `dependencies.md`: one reachability paragraph, then the advisory table (package, version, advisory, upstream severity, fixed in, where it runs, branches).
- `no-findings.md`: areas reviewed with no issues, grouped by area, at most two lines per item.
- `access-matrix.md`: a legend, then the matrix from the access-control analyst; keep every row.
- `severity-method.md`: the rules from `severity-method.md`, with this review's issue IDs filled in.

## findings.json

An array. One object per master finding:

```json
{
  "id": "EX-SEC-001",
  "title": "Any signed-in user can change their display name",
  "severity": "Medium",
  "severityByDeployment": {"prod": "Medium"},
  "cvss": 4.3,
  "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "labelNote": "",
  "cwe": [{"id": 915, "name": "Improperly Controlled Modification of Dynamically-Determined Object Attributes"}],
  "status": "Confirmed",
  "originalSeverity": "Medium",
  "component": "Authentication routes",
  "area": "authz",
  "deployments": ["prod"],
  "raisedBy": 3,
  "sources": [{"id": "SERVER-CORE-1", "file": "findings/review-server-core.md"}],
  "roadmap": "before-release",
  "effort": "S",
  "summary": "2-4 short plain-language sentences",
  "preconditions": "bullets",
  "impact": "bullets, in the system's own terms",
  "attack": "numbered steps, at most 6",
  "affectedCode": "bullets: `path:line` and a few words, at most 8",
  "evidence": {
    "snippets": [{"file": "src/server/auth.ts", "ref": "", "startLine": 47, "lang": "ts", "code": "verbatim lines"}],
    "notes": "1-3 bullets"
  },
  "remediation": "bullets",
  "verification": {"by": "ref-auth", "verdict": "Confirmed", "summary": "1-2 sentences", "corrections": ""},
  "references": [{"title": "OWASP Mass Assignment Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"}]
}
```

- Required for every finding: `id`, `title`, `severity`, `cvss`, `status`, `component`, `summary`, `affectedCode`, `remediation`. Findings above Informational also need `impact` and `attack`.
- `severity`: `Critical`, `High`, `Medium`, `Low`, `Informational`. `status`: `Confirmed`, `Downgraded`, `Upgraded`, `Refuted`, `Unverified`.
- `vector` is empty only when `cvss` is 0.0. `cvss31.py --check` must pass.
- `area`: `authn`, `authz`, `injection`, `files`, `integrations`, `logging`, `business-logic`, `dos`, `config`, `supply-chain`, `client`, `other`.
- `effort`: `S` (under 1 day), `M` (1-3 days), `L` (over 3 days).
- `verification` is `null` for unverified findings.
- Evidence snippets:
  - `code` is verbatim and contiguous, copied from the file at `ref`; `startLine` is the true line number of its first line. No `...` elisions; use a second snippet instead. At most 2 snippets of at most 14 lines.
  - `file` is relative to the repository root, or to the library or related-repository root. Never an export path.
  - `ref` is empty for the main branch; `<branch>@<shortcommit>` for another reviewed branch; `<library name>@<version>` for a library in review.json or an installed package; `<related repo name>@<commit>` for a related repository.
  - `check.py data` reads the file at that ref and fails on any mismatch or when it cannot find the file.
  - `evidence` is `null` when there is no excerpt.

## glossary.json

```json
[{"term": "CSRF", "aliases": ["cross-site request forgery"], "definition": "One plain-language sentence."}]
```

- Matching is case-sensitive and whole-word. Give the spelling used in the text and list variants in `aliases`.
- The viewer marks the first occurrence of each term per page with a dashed underline and shows the definition on hover, focus or tap. The PDF prints the glossary as its last appendix.

## Writing rules for all fields

- Apply the writing-documents skill if available. Otherwise: short sentences, plain words, active verbs, no em dashes, no first person, no hedging.
- Titles state who can do what, at most about 12 words.
- No review-process commentary in findings or sections ("the deduplicator chose", "the list merges all reviews", "before refutation the counts were"). Method facts appear once, in `scope-and-method` and `severity-method`.
- No secret values anywhere.
- Write advisory IDs as plain text (`GHSA-xxxx-xxxx-xxxx`, `CVE-YYYY-NNNN`, `PYSEC-`, `RUSTSEC-`, `GO-`, `OSV-`). The build links them in both outputs: GitHub Advisory Database for GHSA, cve.org for CVE, osv.dev for the rest. Issue IDs in any text link to the issue page (web) or the issue heading (PDF).
