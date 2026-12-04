# Report format

Write the report in this format. Keep the checklist in sync with Issues Found.

```markdown
# Code Review

**Scope**: [what was reviewed]
**Date**: [current date]

## Summary

[Brief summary of changes]

[The following is a checklist used for tracking which issues are fixed. It should be synchronized with the Issues Found section]
Issues

- [ ] #1 Issue one
- [ ] #2 Issue two

## Issues Found

[If issues are found, list each with the following, make sure to have a blank line between issues]

**Issue 1**: One sentence description

- **File**: `path/to/file.ext:line`
- **Severity**: [Low / Medium / High / Critical]
- **Category**: [One category from references/reviewers.md]
- **Explanation**: [Brief explanation]
- **Suggested Fix**: [How to fix it]
- **Reported by**: [The reviewer(s) that reported this issue]

[If no issues:]
No issues found. [The dimensions checked, from the reviewers launched.]

## Notes

[Any additional observations or context]

Reviewers launched
[Plain list of the reviewer agents launched. Exclude summarizer and validators.]
```

Rules:

- If the issue is a violation of a certain guideline in the codebase, include a reference to it.
- When linking to code files, use the format: `path/to/file.ext:line` for easy navigation.
- Do not include findings discarded during merge or validation.
