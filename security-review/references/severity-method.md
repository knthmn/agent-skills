# Severity and CVSS method

Use these rules in every review. Copy them, with the project's IDs and deployments filled in, into `sections/severity-method.md`. The report prints it as an appendix.

## Scores

- **Base.** Each finding has one CVSS 3.1 Base vector and score. The Base metrics describe the flaw itself, and they are the same on every deployment.
- **Environmental.** Each finding has one CVSS 3.1 Environmental score for each deployment it affects. The Environmental vector is the Base vector plus two kinds of metrics:
  - **Security requirements** (`CR`, `IR`, `AR`: Low, Medium or High). They state how much confidentiality, integrity and availability matter on that deployment. The user decides them once per deployment in `review.json`. Agents do not change them.
  - **Modified metrics** (`MAV`, `MAC`, `MPR`, `MUI`, `MS`, `MC`, `MI`, `MA`). Use one only when the deployment differs from the Base vector, for example a deployment that is reachable only on an internal network (`MAV:A`), or a deployment that turns the feature off (`MC:N/MI:N/MA:N`, which gives an Environmental score of 0.0 there). Give a reason for each modified metric, with the configuration that shows it.
- Compute every score with `scripts/cvss31.py`. Never compute a score by hand. `cvss31.py --deployments <review.json> '<base vector>' '<key>=<modified or ->;...'` prints the score of each deployment and the headline.
- No Temporal metrics (`E`, `RL`, `RC`). A private review has no public exploit and no patch timeline to measure, and the confidence in a finding is its status, not Report Confidence. `cvss31.py` rejects vectors with Temporal metrics.
- Business impact goes into the impact text, not into the score.

## Label

Each score has the label of its CVSS 3.1 band:

| Score | Label |
|---|---|
| 0.0 | Informational |
| 0.1 to 3.9 | Low |
| 4.0 to 6.9 | Medium |
| 7.0 to 8.9 | High |
| 9.0 to 10.0 | Critical |

- Each deployment has the label of its Environmental score.
- The **headline** severity of a finding is the label of its highest Environmental score, and its headline CVSS is that score. Counts, sorting, the roadmap and the selection for refutation and verification use the headline.
- A finding with a vector always takes its labels from the computed scores. There are no exceptions.
- Two cases have no vector, because CVSS scores vulnerabilities only. Both are Informational with CVSS 0.0:
  - a **Refuted** finding;
  - a finding with **no security impact on its own**: hardening, defence in depth, test-only code, or code with no reachable path.

## Status

- **Reproduced**: a verifier reproduced the finding on a local instance or on an authorised deployment (opt-in verify phase). The severity does not change.
- **Confirmed**: an independent refuter traced the code and the headline severity stands. The scores can be corrected.
- **Downgraded**: the refuter lowered the headline severity.
- **Upgraded**: the refuter raised the headline severity.
- **Refuted**: the refuter found it not exploitable. It stays in the data with status Refuted, severity Informational and CVSS 0.0, so the report shows what was checked.
- **Unverified**: not independently checked: one source below Medium, a static-tool result with triage only, or, in pilot mode, a finding outside the refuted batches.

## Refutation and verification

- An independent refuter checks every finding whose headline or Base label is Medium or higher, and every finding raised in more than one agent output file.
- The refuter confirms or corrects the Base vector and the modified metrics of each deployment, each with a reason. The verdict follows the change of the headline severity.
- A second refuter round (`make_tasks.py refute2`) reviews every finding whose Base label or headline is High or Critical and that the first refuter lowered or refuted. The second verdict wins.
- The refuter's final Base vector and modified metrics are binding. `finalize_index.py` recomputes every score and writes them to `findings/final-index.tsv`, and the data must copy them exactly.
- When the user opts in, verifiers try to reproduce findings whose headline is Medium or higher, and findings where the two refuter rounds disagreed. A failed or refused attempt never refutes a finding.
