# Severity and CVSS method

Use these rules in every review. Copy them, with the project's IDs filled in, into `sections/severity-method.md`. The report prints it as an appendix.

## Score

- Each finding has a CVSS 3.1 base vector and score for the most exposed deployment, as deployed at the review date.
- Compute scores with `scripts/cvss31.py`. Run `scripts/cvss31.py --check findings.json` before building the report.
- No temporal or environmental metrics. Business impact goes into the impact text, not the score.
- When deployments differ, give the label for each in `severityByDeployment` and use the higher one for counts and sorting. The vector and score are those of the most exposed deployment.

## Label

The label follows the CVSS 3.1 band:

| Score | Label |
|---|---|
| 0.0 | Informational |
| 0.1 to 3.9 | Low |
| 4.0 to 6.9 | Medium |
| 7.0 to 8.9 | High |
| 9.0 to 10.0 | Critical |

Documented exceptions. The deduplicator (`label_exception` in master-index.tsv) or the refuter (`Label exception`) decides them, and the gates allow nothing else. Each affected finding states its reason in `labelNote`:

- **One band lower** (never more, never higher) when the vector overstates real impact: the attacker must be a provisioned, identifiable account or an insider; the effect stays within the attacker's own records, a test host or developer machines; or the trigger is an event the attacker cannot force.
- **Informational with a score above 0.0** when exploitation needs another independent flaw or an unlikely condition, or the effect is limited to data the attacker already holds.
- **Score 0.0** when no security boundary is crossed, the code has no reachable path (test-only, hardening), or the issue is latent.
- **Latent**: a finding on a feature that no deployment turns on is Informational with CVSS 0.0 as deployed. The refuter decides this (`Latent: yes` with the latent vector); the finding states the latent score in `labelNote`. Treat it at that score before the feature is turned on.

## Status

- **Confirmed**: an independent refuter traced the code and the severity stands. The score can be corrected.
- **Downgraded**: the refuter or the latent rule lowered the severity.
- **Upgraded**: the refuter raised the severity.
- **Refuted**: the refuter found it not exploitable. It stays in the data with status Refuted, severity Informational and CVSS 0.0, so the report shows what was checked.
- **Unverified**: not independently checked: one source below Medium, a static-tool result with triage only, or, in pilot mode, a finding outside the refuted batches.

## Refutation

- Every finding rated Medium or higher, and every finding raised in more than one agent output file, goes to an independent refuter.
- A second refuter round (`make_tasks.py refute2`) reviews every High or Critical finding that the first refuter downgraded or refuted. The second verdict wins.
- The refuter's final severity, score, label exception and latent decision are binding. `finalize_index.py` writes them to `findings/final-index.tsv`, and the data must copy them exactly.
