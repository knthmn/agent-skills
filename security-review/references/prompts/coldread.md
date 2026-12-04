Cold read. Read only `{{REVIEW_DIR}}/report/out/REPORT.md`. Do not open any other file, start agents or send network requests.

Answer as two readers would, and write the answers to `{{OUTPUT}}`:

- A non-technical stakeholder: (1) Is it safe to go live, and on which deployment? (2) What is the worst realistic outcome for users and their data? (3) What must be fixed first, and how much work is it? (4) How much can I trust these results, and what was not tested?
- An engineer: (5) Which three fixes come first, and where in the code? (6) For the two highest-rated issues, what exactly is the attack and the fix? (7) Which issues affect only one deployment? (8) Does anything contradict the project's own documentation? (9) Which issues are unverified?

Then list problems, each with the section heading where it occurs: contradictions (counts, severities, statuses that disagree), ambiguity, repetition, unexplained jargon, and anything hard to find.
