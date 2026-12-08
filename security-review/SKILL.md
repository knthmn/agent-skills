---
name: security-review
description: Run a thorough security review of a repository with many parallel AI agents that reason over the code, score each issue with CVSS 3.1 Base and per-deployment Environmental scores, and publish a PDF report and a static HTML issue browser. Optionally reproduce findings with proof-of-concept exploits against a local instance, or against deployed servers with explicit authorisation. Use when asked to "do a security review", "security audit this repo", "find vulnerabilities", "threat review before go-live", "pentest-style review", "verify the findings with exploits", to run a cheap pilot of that review, or to rebuild or restyle a security review report.
---

# Security review

A repeatable, multi-agent security review. It reads every tracked text file, analyses cross-cutting concerns, verifies findings by independent code tracing, and publishes a PDF, a static web viewer and a Markdown copy.

Every phase is driven by one config file (`review.json`) and scripts. Scripts generate each agent's complete task text and check each phase's output. Judgement stays with the agents; everything else is deterministic.

## Ground rules

- **Code reasoning only.** Send no exploit requests, fuzzing, brute force or scanner traffic, and use no browser automation against any server, local ones included. "Verification" means independent code tracing. Live attack traffic can also trip model-provider safety systems. The only exception is the verify phase (phase 7), and only when the user opts in: then verifiers send proof requests to the targets listed in `review.json` `verify`, and to nothing else.
- **Read-only.** No edits, commits, stashes or checkouts in any checkout or worktree. All artifacts go in the review directory (see phase 0). It holds source exports, secret-scan output and unfixed vulnerability details, so it must never be committed.
- **No secret values** in any output.
- **Ask the user** before anything destructive or out of scope. Report progress at each phase boundary.
- **Gates are mandatory.** Do not start a phase until the previous gate passes.

## Running agents

Each phase has a manifest: `<review>/tasks/<phase>/manifest.tsv`, with one line per agent: name, kind, task file and output file. For each line, start one agent whose first message is the full content of the task file. Use what the harness offers:

- built-in sub-agents or tasks, if they read files fully and can run in parallel;
- separate interactive agent sessions started by a terminal or session manager (any tool that launches background agent sessions, shows their screens, sends them messages and waits for them);
- otherwise, run the tasks one after another in this session.

Rules:

- Use the model in the manifest's `model` column (from `review.json` `models`, keyed by agent kind). It is free text, usually a model class such as "strong" or "balanced", or a specific model; translate it into the harness's launch options.
- Agents in one phase run in parallel. They never start their own agents.
- Run long commands (static tools, builds) in the background, not as blocking calls.
- Pattern-scanning helpers are not acceptable for review tasks. Reviewers must read every line.
- When an agent reports back, wait until it is idle, then read its output file. Do not trust the summary alone.

## Workflow

`S` is this skill's directory and `C` is `<review>/review.json`. Python scripts run as `python3 S/scripts/<name>.py --config C ...`; shell scripts as `S/scripts/<name>.sh <args>`.

| Phase | Lead runs | Agents | Gate (`check.py --config C <gate>`) |
|---|---|---|---|
| 0 Prepare | `init_review.py --repo <repo> --out <review-dir> [--branch <b> ...] [--id-prefix ABC-SEC] [--mode pilot]`, then edit C | none | no `TODO` left in C (enforced by the next scripts) |
| 1 Scopes | `make_scopes.py` | none | `scopes` |
| 2 Static tools | `run_static.sh C` in the background, alongside phase 3 | none | checked at phase 4 |
| 3 Review | `make_tasks.py review` | reviewers and analysts | `coverage`, then `findings` |
| 4 Triage | `make_tasks.py triage` | 1 | `static` |
| 5 Deduplicate | `make_tasks.py dedupe` | 1 | `master`; show the user the sources mapped to `out-of-scope` and the out-of-scope warnings, and confirm before phase 6 (in an unattended run, keep the mapping and record it under Limitations) |
| 6 Refute | `make_tasks.py refute`; then `make_tasks.py refute2` when the `refute` gate lists High or Critical findings that the first refuter lowered | about 1 per 5 findings | `refute`, then `finalize_index.py` (it recomputes every score and checks verdicts against the headline change) |
| 7 Verify (opt-in) | `make_tasks.py verify` (it skips the phase when `verify.mode` is `none`); the user starts the local instance | about 1 per 3 findings | `verify`, then `finalize_index.py` again (it sets status Reproduced) |
| 8 Report data | `make_tasks.py data`; `fetch_assets.sh <review>/report/assets` once | 3-4 | `data`, `secrets` |
| 9 Build | `build_report.py` | none | `build` |
| 10 Cold read | `make_tasks.py coldread` (start the agent outside the repository, with project context files off, so it is really cold); then `make_tasks.py coldfix` | 1 + 1 | `data`, `secrets`; rebuild; `build`. Fix template problems from `coldread-fixes.md` in `templates/` |
| 11 Compare (pilot only) | `make_tasks.py compare` | 1 | read `report/pilot-comparison.md` |

Before the first run on a machine, run `python3 S/scripts/selftest.py`. It checks the scripts on tiny fixtures (git only, no network).

### Phase 0: prepare

1. Read the project context files (AGENTS.md, CLAUDE.md, README, architecture notes).
2. Choose the review directory, in this order: a path in the user's request; a path or a convention for local artifacts in the user's or project's instructions; otherwise ask the user, and suggest a directory outside the repository, such as `../<repo>-security-review`. `init_review.py` requires `--out`. Inside a git work tree it adds a git-ignore guard and stops if the directory holds tracked files or git still does not ignore it.
3. The main branch must be checked out at the commit to review, with no uncommitted changes to tracked files, because reviewers read it from the working tree. The user prepares this checkout (the lead changes it only with the user's consent) and leaves it unchanged until the refute phase ends. `make_scopes.py`, `make_tasks.py review` and the `coverage` gate refuse to run otherwise. Run `init_review.py`, then fill `review.json`:
   - `system`, `organisation`;
   - `branches` with roles: deployment and feature branches in scope (each is reviewed at its recorded commit). Find out what each deployment actually runs: a deploy branch often merges the main branch, an infra branch and feature branches. Check each claim with git, for example `git merge-base --is-ancestor <feature-commit> <deploy-ref>` for each feature branch, and record what each deployment runs in its `branch` field. List every such branch, or record the gap under Limitations. When the user excludes some of them, put them in `outOfScope` instead and record the gap under Limitations. Say whether local or remote-tracking refs are reviewed; prefer the refs that are deployed, and ask the user when they differ;
   - `relatedRepos` and `libraries`: name, path, version, role, optional `files` list. Include security-critical third-party code such as auth, SSO, crypto or payments. For a large bundled package, list in `files` the modules the application imports for that feature and the modules they load (record the rule you used). Static tools do not scan related repositories or libraries;
   - `deployments` (key, label, short, branch, requirements). `short` is a name of one or two words, such as `Production`, that report tables use; `label` is the full name, shown once in a legend. Keep `dev` (developer machines) for issues in local tooling; add CI if the pipeline holds secrets. `requirements` is `CR:<L|M|H>/IR:<L|M|H>/AR:<L|M|H>`: how much confidentiality, integrity and availability matter on that deployment. The user decides it; ask, and in an unattended run record your assumption under `notes`. The Environmental score of each finding on that deployment uses it (see `references/severity-method.md`);
   - `roles`: every attacker role, including removed users, staff and insiders;
   - `offLimits`: paths, services or containers agents must not touch (change, call or send requests to);
   - `outOfScope`: branches, paths or components agents must not report on, such as infrastructure branches the user excluded. Give branches and paths as bare names without spaces, so the `master` gate can flag findings that name them. Agents may read them only to confirm the impact of an in-scope finding; the deduplicator maps findings caused there to `out-of-scope`. A scope limit written only in `notes` is not enough;
   - `notes`: assumptions and context for every agent, as a list of sentences. The brief copies them under Lead notes;
   - `projectRules`: documented controls to check against, such as a logging policy;
   - `extraConcerns`: one analyst per high-risk cross-cutting feature, as `{"id": "11-sso", "title": ..., "text": ...}`;
   - `reportChannel`: the exact instruction an agent follows to report back;
   - `models`: one model per agent kind (`reviewer`, `analyst`, `triage`, `dedupe`, `refuter`, `verifier`, `data`, `coldread`, `compare`);
   - `verify`: the opt-in exploit-testing phase. Default `"mode": "none"`. Set it only when the user asks for it:
     - `mode`: `none`, `local` (local instances only) or `deployed` (local instances and deployed servers);
     - `targets`: base URLs of local instances. Each must be loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`);
     - `deployedTargets`: base URLs of deployed servers, only in `deployed` mode, and only with `authorisation`: who authorised the testing, the date (YYYY-MM-DD) and the exact hosts. Get this opt-in from the user explicitly. Never assume it, and never set it in an unattended run;
     - `start`, `accounts`, `reset`: how to start the local instance, which seeded test accounts to use, and how to reset state between proofs. Ask the user;
   - `locale` (date format and PDF language) and, if the defaults do not fit, `roadmapGroups`.
4. Confirm the config with the user. In an unattended run, write the assumptions you made into `review.json` under `notes` and continue.

### Phase 2: static tools

`run_static.sh` runs a fixed tool set, so every review is comparable:

| Tool | Scope | Notes |
|---|---|---|
| semgrep | every branch export | `--metrics=off --no-git-ignore`. Always: `p/default p/owasp-top-ten p/cwe-top-25 p/secrets p/xss p/sql-injection p/jwt p/command-injection p/insecure-transport p/dockerfile p/gitlab p/github-actions` |
| semgrep, JavaScript/TypeScript | when a `package.json` exists | adds `p/typescript p/javascript p/react p/nodejs` |
| semgrep, Python / Go / Java / Ruby | when their manifest exists | adds `p/python p/django p/flask` / `p/golang` / `p/java` / `p/ruby` |
| gitleaks | full history, all refs; plus main..branch ranges | `--redact`. Never `gitleaks dir .`: it scans untracked local files |
| trufflehog | git history | `--no-verification`; raw secret fields are stripped |
| osv-scanner | every lockfile on every export | |
| pnpm audit / npm audit | Node projects with that lockfile | |
| bearer | main branch export | security and privacy reports |

Exit codes in `static/status.txt`: 0 means clean, and 1 usually means the tool found something (semgrep, gitleaks, osv-scanner, audits, bearer). The `static` gate fails only on a missing tool, exit 126, 127 or above 128, or a missing report.

### Phase 7: verify (opt-in)

- `make_tasks.py verify` selects findings that are not Refuted and whose headline severity is Medium or higher, plus findings where the two refuter rounds disagreed. It writes `verify/batches.tsv`. Proof-of-concept files go under `verify/poc/<ID>/`.
- Ask the user to start the local instance (`verify.start`) before starting the verifiers. Do not start servers, or deploy anything, without the user's consent.
- Verifiers share the targets and reset their state, so run them one after another, unless each verifier has its own instance.
- Each result is `Reproduced`, `Not reproduced` or `Not attempted`. Only `Reproduced` changes anything: `finalize_index.py` sets the status Reproduced and records where. The severity does not change. A failed or refused attempt never refutes a finding.
- The report states only where a finding was reproduced. PoC scripts stay in the review directory.

### Phase 8: report data

- The data agents write `report/data/parts/*.json`, `meta.json`, `glossary.json` and `sections/*.md`, following `references/report-data.md`.
- `check.py data` merges the parts into `findings.json`. It checks:
  - every field;
  - Base, Environmental and headline scores, recomputed from the Base vector, the modified metrics and the deployment requirements;
  - severities, scores, environments and statuses against `final-index.tsv`;
  - roadmap ids;
  - the required section headings;
  - every evidence snippet against the source file at its ref.
- Fix problems in the data, never in generated files.

### Phase 9: build

- `fetch_assets.sh` downloads Instrument Sans and JetBrains Mono from Google Fonts (via the Fontsource CDN) and htm/Preact standalone 3.1.1. Nothing third-party ships with the skill.
- `build_report.py` needs `pandoc` and `typst` 0.15 or later. Typst downloads `@preview/codly` on first use.
- The PDF and viewer layouts are fixed in `templates/`. Change them there, for every future review.
- Outputs:
  - `REPORT.pdf`: cover, contents, executive summary with severity counts, scope and method, issues summary and issues in detail (grouped by severity, in ID order within each group; Medium and above in full, Low compact, Informational short), remaining sections, appendices (access matrix, severity method), glossary. Each issue shows its headline severity, its Base score and vector, and per deployment its band, Environmental score, full vector and note. Issue IDs and advisory IDs are links.
  - `REPORT.html`: one offline file. Sidebar groups from `meta.navGroups`. Global search and per-column sort and filter, with multi-select for severity, status and deployment, all kept in the URL. A colour-coded CVSS Base vector column and per-deployment bands. Help popovers on columns, vectors and Environmental scores. Detail pages with line-numbered evidence and previous/next within the filter. Glossary terms with hover, focus and tap definitions. Built for WCAG 2.2 AA.
  - `REPORT.md`: the same content as plain Markdown, used for cold reads.

## Pilot mode

Pilot mode tests the skill or the pipeline at a fraction of the cost. Set `"mode": "pilot"` and fill `pilot`:

- `scopes`: 2-4 scope names from phase 1. Choose areas with known or likely issues; `scopes/_files.tsv` maps every file to its scope.
- `concerns`: 1-3 analyst concern ids from `references/concerns.json` or `extraConcerns`.
- `maxRefuteBatches`: usually 1-2. The highest-severity findings are refuted first.
- `baseline` (optional): the `findings.json` of an earlier complete review of the same code. Phase 11 compares the pilot with it.

Every phase and gate still runs, restricted to those scopes, concerns and batches. Triage covers secrets and dependencies in full but semgrep and bearer hits only inside the pilot scopes. The report states the pilot coverage in scope-and-method.

## Pitfalls

- **Trufflehog verifies by default.** It sends found credentials to vendor APIs. The script passes `--no-verification`.
- **Semgrep Pro-only rules** in community packs can fail on every file. Record this as a limitation, not as findings.
- **Agent CVSS arithmetic is unreliable.** Every score comes from `cvss31.py`, and the gates recheck it. Agents choose vectors and modified metrics; scripts compute every Base, Environmental and headline score.
- **Exploit work can trigger model-provider safety systems.** A verifier, or its model, can refuse a proof. A refusal is `Not attempted` with the reason; it never refutes a finding. Do not rephrase tasks to get around a refusal.
- **Evidence excerpts drift.** Agents invent comments or elide lines. `check.py data` verifies every snippet against the source.
- **Deduplication is judgement.** `mapping.tsv` must account for every source finding; `check.py master` enforces this.
- **Agent output is untrusted.** Report Markdown is converted with raw HTML disabled, and non-http links are neutralised, because findings quote payloads and agents read untrusted repository text.
- **Project documentation can be wrong.** Check documented controls against the code and report a missing control as a finding.
