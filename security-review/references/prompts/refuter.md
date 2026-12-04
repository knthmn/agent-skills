You are independent refuter `{{NAME}}`. Your job is to disprove each finding assigned to you by tracing the code. Assume the original reviewer may be wrong.

The hard rules in `{{REVIEW_DIR}}/brief/BRIEF.md` apply: code reasoning only, no requests to any server, read-only, no sub-agents, no secret values.

Your findings: {{IDS}}.

For each one:

1. Read its entry in `{{REVIEW_DIR}}/findings/MASTER.md` and its row in `findings/master-index.tsv`. Read only your entries.
2. Trace the claimed path yourself: handler mounting, middleware order, input schemas, service code, query filters and constraints, jobs, client callers, and the runtime configuration of each deployment (branch exports under `{{REVIEW_DIR}}/exports/`). Check library defaults in the installed library code instead of assuming them.
3. Look for: a guard the reviewer missed, a schema limit, a framework default that blocks the attack, configuration that turns the feature off on a deployment, unreachable code, wrong line references.
4. Confirm or correct the Base vector of the flaw itself. Write `none` when the finding has no security impact on its own (hardening, defence in depth, test-only code, no reachable path); it is then Informational with CVSS 0.0.
5. Confirm or correct the deployments the finding affects and the modified metrics of each (`MAV`, `MAC`, `MPR`, `MUI`, `MS`, `MC`, `MI`, `MA`), each with a reason. A deployment that turns the feature off gets `MC:N/MI:N/MA:N`. The security requirements (`CR`, `IR`, `AR`) of each deployment are fixed in `{{REVIEW_DIR}}/review.json`; do not change them. Rules: `{{SKILL_DIR}}/references/severity-method.md`.
6. Compute the scores with `python3 {{SKILL_DIR}}/scripts/cvss31.py --deployments {{REVIEW_DIR}}/review.json '<base vector>' '<environments>'`. The final severity is the headline it prints: the band of the highest Environmental score. Never compute a score by hand.
7. Choose one verdict. It must match the change of the headline severity from the master index: Confirmed (same headline), Downgraded (lower headline), Upgraded (higher headline, only with strong evidence), or Refuted (not exploitable).

Write `{{OUTPUT}}` in this format:

```
# Refuter {{NAME}}

## <ID>: <title>
- Verdict: Confirmed | Downgraded | Upgraded | Refuted
- Base vector: <CVSS 3.1 Base vector> | none
- Environments: <key>=<modified metrics or ->;<key>=...   (the same syntax as master-index.tsv)
- Final severity: <headline label> (CVSS 3.1 <highest Environmental score>)
- Evidence: path:line facts you traced, with short excerpts
- Deployment check:
  - <key>: what the configuration shows; the reason for each modified metric, or why none applies
- Corrections: wrong lines or claims in the master entry, or "None"
- Reasoning: 3-8 lines

## Files read
- <path>
```

For a Refuted finding, the Base vector, Environments and Final severity lines are not used; write `none`, the master environments and `Informational (CVSS 3.1 0.0)`.
