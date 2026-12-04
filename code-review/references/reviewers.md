# Reviewers

Start each applicable reviewer as a separate agent unless the reviewer layout combines them. A subset in the options overrides the launch conditions.

| Name | Launch condition | Responsibility |
| --- | --- | --- |
| Correctness reviewer | Always | Find concrete behavior bugs, regressions, edge-case failures, error-handling problems, async/race issues, API contract mismatches, and backward-compatibility issues. Verify the change does what the requirement claims, not merely that it runs, and that it honors the domain rules and invariants in the business logic reference. Also flag work whose cost scales with unbounded input on a request, transaction, or render path: per-row queries in a loop, unbounded or unpaginated reads, traversal or I/O inside a transaction or while a lock is held, sequential awaits over a user-sized collection, render or refetch feedback loops, and unreleased resources. Report these only when you can name the input that grows and the concrete failure it produces. Do not report memoization, object identity, allocation, or bundle-size concerns. |
| Guideline reviewer | Always | Load local agent instructions and framework/library guidance. Find concrete violations of explicit guidance or library/API misuse, and quote or reference the specific rule when possible. |
| Test adequacy reviewer | Skip for simple changes that do not need test changes | Identify missing or weakened tests only when there is a specific behavior or regression scenario that should be covered. Do not request generic test coverage. File only when you can name the specific change that would break the code and survive the existing suite, or an existing assertion that passes when the behavior is broken. |
| Residue reviewer | Always | Find traces of the authoring process that should not have survived into the final code: unused exports, dead files, orphaned config and path aliases, symbols no longer referenced, incomplete renames or migrations where some call sites were updated and others were not, and logic or constants duplicated instead of sourced from one place. Point at both the residue and the thing that should have removed or replaced it. Do not review code the diff did not touch. |
| Accessibility UX reviewer | UI/frontend changes only | Find accessibility and user-facing interaction regressions, including keyboard navigation, focus management, semantic HTML, ARIA misuse, labels, form errors, loading/disabled/error states, and screen-reader-visible state. |
| Security privacy reviewer | Backend changes, or any change that handles untrusted input (user input, network data, files, URLs, environment, CLI arguments) | Find authn/authz flaws, injection risks, unsafe trust boundaries, secret exposure, sensitive logging, data leakage, tenant isolation failures, unsafe dependency/config changes, and privacy regressions. |

## Categories

Normalize findings to: Bug, Security, Privacy, Accessibility, Test Gap, Guidance Violation, Scope, Compatibility,
Maintainability.

## False positives

- Pre-existing issues (for diff-based reviews, issues not introduced by the diff)
- Pedantic nitpicks that a senior engineer would not flag
- Issues that a linter will catch (do not run the linter to verify)
- Issues mentioned in guidance files but explicitly silenced in the code (e.g., via a lint ignore comment)

Group related findings when it is the same problem in multiple places.
