# code-review

Code review by independent reviewer agents. Each reviewer covers one dimension, such as correctness, guidelines, tests, leftover code, accessibility, or security, and starts with no knowledge of how the change was made. Every finding is validated before it reaches the user.

## Modes

- **`report`:** reviews a branch, commit range, working changes, or existing code. Writes a Markdown report with a fix checklist, then fixes the issues the user selects.
- **`inline`:** after the agent implements a change, reviewers check it. The agent fixes or rejects each finding, and the reviewers check again, for up to three rounds.

## Requirements

- An agent harness that can start agents with a fresh context. Parallel agents make the review faster; resumable agents make `inline` rounds cheaper.
- `git`.

## Usage

> Review feat/login against origin/main and write the report to `review.md`.

> Review your implementation, split the reviewers, at most 2 rounds.

### Options

State these in the request. The agent uses the default for anything absent.

| Option | Default | Example |
|---|---|---|
| Mode | `inline` for the agent's own change in this session, `report` otherwise | "inline review" |
| Scope | Uncommitted changes (`report`), the session's change (`inline`) | `main..feat/x`, `feat/x`, "last 3 commits", a commit hash, "staged changes", "all code" |
| Instructions | none | "focus on the migration" |
| Reviewer layout | One agent per reviewer (`report`), one combined agent (`inline`) | "split", "correctness+residue, rest together", "only security", "skip accessibility" |
| Models | A strong model for reviewers, a balanced model for summarizer and validators | "use a balanced model for reviewers" |
| Rounds | 3 | "1 round" (`inline` only) |
| Report path | The agent asks | `.reviews/feat-x.md` (`report` only) |

When the branch to review is not checked out, the agent reviews it in a separate git worktree.

## Report

The report has a summary, a checklist, and for each issue the file and line, severity, category, explanation, suggested fix, and the reporting reviewer. During the fix session the agent ticks fixed items and strikes through false positives and items that need no fix.

The reviewers, their launch conditions, and the reviewer prompt are in [`references/`](references/).
