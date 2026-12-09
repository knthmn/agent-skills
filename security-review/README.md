# security-review

A repeatable security review of a repository, run by many parallel agents. The agents read every tracked text file, analyse cross-cutting concerns, and verify each finding by independent code tracing. The result is a PDF report, a single-file HTML issue browser, and a Markdown copy.

Scripts generate every agent task from one config file, `review.json`, and check the output of each phase before the next starts. The agents make the security judgements; the scripts do everything else.

**[Try the sample issue browser](https://knthmn.github.io/agent-skills/security-review/demo/)** · **[Read the sample PDF report](https://knthmn.github.io/agent-skills/security-review/demo/REPORT.pdf)**

[![The HTML issue browser of a sample review, with issues sorted by severity](screenshots/issue-browser.png)](https://knthmn.github.io/agent-skills/security-review/demo/)

<sub>The sample review and the screenshots show a fictional ACME ordering portal.</sub>

## Ground rules

- **Code reasoning only.** No exploit requests, fuzzing, scanner traffic, or browser automation against any server, local ones included. The only exception is the opt-in verify phase, which sends proof requests only to the targets you list.
- **Read-only.** The review does not change the repository or its checkout. It reads other branches from `git` exports in the review directory.
- **Private output.** The review directory holds source exports, secret-scan results, and unfixed vulnerability details. Never commit it. Reports contain no secret values.
- **Code only.** The review covers what the code and configuration in the reviewed repositories show. It does not replace live testing of a running system.

## Requirements

- **Agent harness:** runs several agents in parallel, each reading files in full. Without this, the agent runs the tasks one after another, which takes much longer.
- **Core tools:** `git`, `python3`, `bash`, `curl`.
- **Report build:** `pandoc` and `typst` 0.15 or later.
- **Static tools:** `semgrep`, `gitleaks`, `trufflehog`, `osv-scanner`, `bearer`, plus `npm` or `pnpm` for Node projects. A missing tool fails the static-tools check.
- **Network:** to download semgrep rules, report fonts, and a Typst package on first use. No traffic goes to the reviewed system.

Before the first run on a machine, run the self-test from the skill directory. It needs only `git`:

```sh
python3 scripts/selftest.py
```

## Usage

1. Check out the branch to review at the exact commit, with no uncommitted changes to tracked files. Leave the checkout unchanged until the review reports that the refute phase is done.
2. Ask the agent for a review and name a directory for the output, for example:

   > Do a security review of this repository. Put the review in `../myapp-security-review`.

   If the request names no directory and no project or user instruction defines one, the agent asks.
3. The agent creates `review.json` and fills it from the project documentation. Check it when the agent asks, especially branches, deployments, attacker roles, and off-limits areas.
4. The agent runs the phases and reports at each boundary. The reports appear in `<review-dir>/report/out/`.

A full review runs many agents on strong models, so it costs a lot of tokens. Run a [pilot](#pilot-mode) first to test the setup and estimate the cost.

### Request options

State these in the request, or let the agent ask:

| Option | Effect |
|---|---|
| Review directory | Where all artifacts go. Required. Inside a git work tree it must be git-ignored; the agent adds a `.gitignore` for this. |
| Extra branches | Deployment or feature branches to review at their current commits, in addition to the checked-out branch. |
| ID prefix | Prefix for issue IDs, such as `ABC-SEC` for `ABC-SEC-001`. Default `SEC`. |
| Pilot mode | A cheaper run on a few areas. See [Pilot mode](#pilot-mode). |
| Models | The model for each agent kind. The defaults ask for a strong model with high reasoning. |

### `review.json`

The main fields the agent fills or confirms with you:

| Field | Content |
|---|---|
| `system`, `organisation` | One-line system description and the owning team. Shown on the report cover. |
| `branches` | Extra branches and their roles. List every branch that a deployment merges. |
| `relatedRepos`, `libraries` | Other code to review, such as a shared auth library or a bundled SSO package. Optional `files` limits review to the listed modules. Static tools do not scan these. |
| `deployments` | Each deployment with its full `label`, a `short` name for report tables, its branch and its security requirements (`CR:<L|M|H>/IR:<L|M|H>/AR:<L|M|H>`: how much confidentiality, integrity, and availability matter there). You decide the requirements. `dev` covers developer machines; add CI if it holds secrets. |
| `roles` | Every attacker role, including removed users, staff, and insiders. |
| `offLimits` | Paths, services, or containers the agents must not touch. |
| `outOfScope` | Branches, paths, or components the agents must not report on, such as infrastructure branches you exclude. Agents may read them only to confirm the impact of an in-scope finding. |
| `notes` | Assumptions and context. The agents' shared brief includes them. |
| `projectRules` | Documented controls to check the code against, such as a logging policy. |
| `extraConcerns` | Extra cross-cutting concerns for high-risk features, each as `{"id", "title", "text"}`. Each gets its own analyst. The built-in concerns are in `references/concerns.json`. |
| `reportChannel` | The instruction an agent follows to report back to the lead agent, such as a command that sends a message to the lead session. |
| `models` | One model per agent kind: `reviewer`, `analyst`, `triage`, `dedupe`, `refuter`, `verifier`, `data`, `coldread`, `compare`. |
| `verify` | The opt-in exploit-testing phase. Off by default (`"mode": "none"`). `local` mode tests loopback instances only; `deployed` mode also tests deployed servers that you authorise by name, date, and host. You give the start command, the test accounts, and how to reset state. |
| `scopeTarget` | Lines of code per reviewer. Default 6000. |
| `locale` | Date format and PDF language. Default `en`. |
| `roadmapGroups` | Remediation roadmap groups in the report. Has defaults. |

## Phases

| Phase | Work |
|---|---|
| 0 Prepare | Create the review directory and `review.json`. |
| 1 Scopes | Split the code into reviewer scopes. |
| 2 Static tools | Run the fixed static tool set, in parallel with phase 3. |
| 3 Review | Reviewers read every line of their scope; analysts cover cross-cutting concerns. |
| 4 Triage | Sort the static tool results into findings or noise. |
| 5 Deduplicate | Merge all findings into one index. |
| 6 Refute | Independent agents try to disprove each finding. A second round rechecks lowered High and Critical findings. |
| 7 Verify | Opt-in only: agents try to reproduce findings on the targets you list. A failed attempt never refutes a finding. |
| 8 Report data | Agents write the report content. Scripts compute every CVSS 3.1 Base and Environmental score and check every evidence snippet against the source. |
| 9 Build | Build the PDF, HTML, and Markdown reports. |
| 10 Cold read | An agent without context reads the report; another fixes the report data and templates for the problems it raises. |
| 11 Compare | Pilot mode only: compare with an earlier full review. |

## Pilot mode

Pilot mode runs every phase on a small part of the code, to test the pipeline or estimate the cost of a full review. Ask for a pilot review. After phase 1 names the scopes, the agent sets these fields under `pilot` in `review.json`:

- **`scopes`:** 2 to 4 reviewer scopes from phase 1. Choose areas with known or likely issues.
- **`concerns`:** 1 to 3 concern IDs. Default `01-access-control` and `10-dos-abuse`.
- **`maxRefuteBatches`:** refute batches to run, highest severity first. Default 2.
- **`baseline`:** optional `findings.json` from an earlier full review of the same code. Phase 11 compares the pilot with it.

The report states the pilot coverage.

## Severity

Each issue has one CVSS 3.1 Base score for the flaw itself, and one CVSS 3.1 Environmental score for each deployment it affects. The Environmental score uses your security requirements for that deployment and any metric that differs there, such as a feature that the deployment turns off. The severity of an issue is the band of its highest Environmental score. See `references/severity-method.md`.

## Output

In `<review-dir>/report/out/`:

- **`REPORT.pdf`:** executive summary, scope and method, issues in detail by severity, remediation roadmap, access matrix, severity method, glossary.
- **`REPORT.html`:** one offline file to browse issues, with search, sort, and filters kept in the URL.
- **`REPORT.md`:** the same content as plain Markdown.

To change the report layout for all future reviews, edit the files in `templates/`.

## Screenshots

The executive summary in the HTML report:

![Executive summary with the overall risk, severity counts, key points and deployments](screenshots/executive-summary.png)

The detail page of one issue, with the Environmental score for each deployment:

![Issue detail with severity, status, CWE, Base vector and scores per deployment](screenshots/issue-detail.png)
