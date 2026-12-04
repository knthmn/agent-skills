---
name: code-review
description: Review code changes with independent reviewer agents, validate every finding, and either write a review report with a fix checklist or iterate on your own change until the reviewers find nothing. Use when asked to "review this branch", "code review", "review my changes", "review uncommitted changes", "review the last N commits", "review feat/x against main", "review your implementation", "get an independent review", or to run an inline or self review after implementing something.
---

# Code review

Independent reviewer agents look for defects in a change they did not write. The lead agent gives them the requirement and the scope, but never its own reasoning about the implementation. The skill requires `git`.

## Modes

- **`report`:** review a scope, validate each finding, write a report file with a fix checklist, then fix issues with the user. Use for a branch, a commit range, working changes, or existing code.
- **`inline`:** the lead agent has implemented a change in this session. Reviewers check it, the lead fixes or rejects each finding, and the reviewers check again, for several rounds.

Without an explicit mode, use `inline` when asked to review the implementation just made in this session, and `report` otherwise.

## Options

The user or a calling prompt passes options in free text. Use the default when an option is absent or ambiguous.

| Option | Modes | Default | Values |
|---|---|---|---|
| Scope | both | `report`: uncommitted changes. `inline`: the change made in this session | See [Scope](#scope) |
| Instructions | both | none | Extra context, focus areas, or constraints. Pass them to every reviewer |
| Reviewer layout | both | `report`: split. `inline`: combined | `split`: one agent per reviewer. `combined`: one agent covers every reviewer. Groups: `correctness+residue, rest together`. Subsets: `only security`, `skip accessibility`. A subset ignores launch conditions |
| Models | both | Reviewers: the strongest available model. Summarizer and validators: a faster model | A model or effort level per agent kind |
| Rounds | `inline` | 3 | Maximum review rounds |
| Report path | `report` | Ask the user | File path for the report |
| Workspace | `report` | See [Workspace](#workspace) | A directory or worktree to review in |

## Ground rules

- **Reviewers are read-only.** They do not create, modify, or delete repository files, and do not run formatters or anything that rewrites code.
- **`report` mode is read-only until the fix session.** The lead creates only the report file and temporary files outside the repository. Nobody runs linters, formatters, type checkers, or tests. Scripts that only observe behavior are allowed.
- **`inline` mode allows tests.** Reviewers may run tests or scripts that do not modify the repository.
- **No leading the witness.** Give reviewers the requirement, the business logic reference, and the scope. Do not tell them how the change was implemented, what was considered or rejected, or where the risk is.
- **Ask the user** when the scope is unclear, and before overwriting a file.

## Running agents

- Start each reviewer, summarizer, and validator as a separate agent with a fresh context. Run reviewers in parallel when the harness allows; otherwise run them one after another.
- Fill every bracket of the reviewer prompt in [`references/reviewer-prompt.md`](references/reviewer-prompt.md). The reviewers and their launch conditions are in [`references/reviewers.md`](references/reviewers.md).
- For the `combined` layout or a group, adapt the prompt: list each reviewer name with its responsibility, ask the agent to review each dimension in turn, and to tag each finding with its dimension.
- Collect every result before continuing. Read each agent's full output, not only its summary.

## Report mode

### Scope

| Request | Scope |
|---|---|
| `a..b` | Changes from branch or commit `a` to `b` |
| A single branch `b` | Changes on `b` since it branched from the trunk (`main`, `dev`, or their remote-tracking branches) |
| `HEAD~N..HEAD`, "last N commits" | The last N commits |
| A single commit hash | That commit |
| "staged changes", "uncommitted changes" | The index, or the working tree |
| "all code", "without considering diffs" | The code as it is, not a diff |

The *tip branch* is the later side of a range, such as `b` in `a..b`. Announce the scope before starting, for example "Reviewing changes on feat/foo since origin/main".

For a range between two branches, check for branches in between:

- Stacked branch, `main → feat/bar → feat/foo`: ask whether to review from `feat/bar` instead.
- More recent remote-tracking branch, `main → origin/main → feat/foo`: ask whether to review from `origin/main` instead.
- When the request names only the tip branch, review from the nearest branching point without asking.

### Workspace

- When the tip branch is not checked out, review it in a separate worktree so reviewers see the files in the context of that branch. Use the location that the user's or project's instructions define for worktrees; otherwise ask. Give reviewers the worktree path.
- Otherwise, review in the current workspace.

### Steps

1. **Summarize.** Start one summarizer agent with only the scope. It returns a summary of what changed and the list of changed files. Stop early when there are no changes or they are trivial, such as whitespace or formatting only.
2. **Review.** Start the reviewers. Add these fields to the reviewer prompt:
   - Diff range: the exact git range or working-tree scope.
   - Base and tip branch, or "N/A".
   - Current branch.
   - Explicit user constraints.

   Use the summarizer output as the change summary. Infer the requirement from the request, branch name, commit messages, or pull request description, and say that it is inferred. When nothing states the requirement, ask the user. Test policy: "Do not run linters, formatters, type checkers, or tests."
3. **Merge.** Deduplicate overlapping findings. Group one root cause across several files. Move design-only suggestions without concrete risk to Notes. Map categories to those in [`references/reviewers.md`](references/reviewers.md). Discard false positives as defined there.
4. **Validate.** Start one validator agent per remaining finding. Give it the fields of the reviewer prompt, the finding, its file and line evidence, and the reviewer's reasoning. It answers:
   - Is the issue real? Check external sources, such as library documentation or specifications, when the detail is not obvious.
   - Is it introduced by, or directly relevant to, the reviewed change?
   - Is the file and line correct?
   - Is the severity justified?
   - Is the suggested fix appropriate?
   - Keep, downgrade, move to Notes, or discard?

   Keep only validated findings.
5. **Write the report** in the format of [`references/report-format.md`](references/report-format.md) at the report path.

### Fix session

1. Tell the user the report path, the issue count by severity, and where fixes will be applied: the original workspace, or the review worktree. Keep the worktree when fixes go there; otherwise remove it.
2. Fix issues the user selects. The read-only rules end here: running tests and linters to check a fix is allowed. Keep the report checklist in sync:
   - Fixed: tick the box.
   - The user fixed it: check the fix, then tick the box.
   - False positive: strike the item through and append `(false positive)`.
   - No fix needed: strike the item through and append `(no fix)`.
3. Commit only when the user asks.

## Inline mode

1. **Summarize.** Start one summarizer agent with only the scope of the change. It reads the diff and returns a summary and the list of changed files. Give it no requirement and no reasoning. Use its output unchanged in the reviewer prompt.
2. **Review.** Start the reviewers in the current workspace, with the reviewer layout from the options. Test policy: "Running tests or scripts to observe behavior is fine as long as they do not modify the repository."
3. **Rounds**, up to the maximum:
   1. Merge the findings, deduplicate, group one root cause across files, and discard false positives.
   2. Triage. Fix real defects. Reject the others in writing, with the reason. Not every finding needs a fix.
   3. Send each reviewer whose findings you fixed or rejected what you fixed and what you rejected. Ask it to re-review those areas and anything it deferred. Resume the same agent. When the harness cannot resume agents, start a new one with the original prompt, its previous findings, and your response. When a resume fails, stop and report to the user.
   4. Repeat until no findings remain or the maximum is reached.
4. **Report** to the user: what was fixed, and each unresolved disagreement with both positions.
5. When the work is already committed, fold the fixes into the commits that introduced the code.
