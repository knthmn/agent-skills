---
name: writing-documents
description: MUST be read in full before drafting or revising any document, including reports, design documents, ADRs, investigations, tasks, issues, and merge request descriptions.
---

# Writing Documents

Read this file before producing any draft. Project-specific guidelines supersede it.

## Process

Never publish a first draft. Work through the passes below in order. Structure before content, content before wording.

1. **Scope.** Name the document type, the reader, and the single question the document answers. Pick the matching template below.
2. **Check for overlap.** List the documents that already cover part of this material. If two documents would restate the same facts, propose a shared facts document plus short linking documents, and get agreement before writing.
3. **Outline.** Write section headings and one line per section. Confirm each section answers a question the reader asked. Delete sections that exist only for symmetry.
4. **Draft to scratch.** Write to a local scratch file such as `/tmp/<name>.md`. Do not draft in the destination page or repository file.
5. **Pass 1, structure.** Put the answer first. Group related points into one place. Move any point that belongs to a different document out. Order sections by reader need, not by the order the work happened.
6. **Pass 2, content.** State each fact and its reason once. Remove restatement across bullets, prose, and tables. Remove background the reader already has. Remove any claim that carries no consequence.
7. **Pass 3, wording.** Tighten every sentence against the shared style rules below. Repeat this pass until a full read produces no further cuts. One pass is never enough; the first wording that comes out is a draft, not the result.
8. **Pass 4, cold read.** Give a subagent the draft alone, with no other context, and ask it the five to ten questions a real reader would ask. Fix what it answers wrong or calls ambiguous. Ignore what it raises only because it lacks context the real reader has. Not everything raised by the reader 
9. **Publish last.** Copy the settled draft to the destination.

## Shared style

- Prefer concise, dry bullets over prose. Avoid filler, hedging, superlatives, intensifiers, and em dashes used to split sentences.
- Keep sentences short. State the action as a verb rather than a noun phrase, and cut chained prepositions.
- Use bold only for list-item lead-ins and genuine warnings. Use inline code for identifiers, tables, and columns; use fenced blocks for schemas and snippets.
- State each point and its reasoning once. Do not repeat short content across bullets, prose summaries, and tables. Use tables only when they make a substantial comparison easier to scan.
- Write for a reader with no session context. Avoid first-person narration and temporal wording such as "currently" or "recently". Use a concrete version or date when timing matters.
- Refer to stable components and symbols, not file paths or line numbers. Link named work items and documents instead of citing them as plain text.
- Describe outcomes and constraints, not routine code organization or good practice. "Modules exclude cards and buttons" is useful; "centralize the logic in a helper" usually is not.
- Begin the document with a callout stating "This document was AI generated, information in it should be verified." when most of the content originates from the agent and the individual claims have not been verified. Steering, questions, and corrections from the user during drafting do not count as verification. Omit the callout when the user defined or checked the content, when the document only records decisions the user made, and when the change is a focused edit to an existing document. Judge by where the content came from, not by the document type or format.
- When creating or updating a database row rather than a document, skip the callout. Instead add an `AI generated` tag to the row's tag property, but only where that option already exists. Do not add the option to the database.

## Task

A task defines an outcome to achieve. Implementation detail belongs only when it is itself a requirement.

```md
### Context
<What is needed and why. Link relevant decisions or designs.>

### Task
- [ ] <Outcome to achieve>

### Acceptance Criteria
- [ ] <Observable condition demonstrating the outcome>
```

Add `### Out of Scope` when adjacent work could reasonably be mistaken for part of the task.

- Keep one coherent, reviewable outcome per task; split unrelated outcomes.
- If there are pending decisions in an implementation task, put them at the end of `### Context` as a bold **TBD** line with a bullet list under it. Do not put the decisions themselves as tasks. This is different from a task that is a decision task.
- State intended behavior and constraints, not dependency installation or code mechanics.
- Make tasks and acceptance criteria observable and goal-level: "An author can apply and clear text color", not "Add extension X to config Y".
- Keep tasks to the few outcomes to deliver. Put the conditions that prove an outcome, such as what a page shows or how it behaves, in acceptance criteria. Leave out UI detail that a linked design or prototype already specifies.
- For UI work, attach a screenshot of the design or prototype when one is available.

## Merge request

- For UI changes, attach screenshots of the result when possible.
- Put alternatives, technical designs, and architecture decisions in linked design documents or ADRs.

## ADR

An ADR records a decision, its rationale, and the alternatives considered.

```md
# Scope
# Context
# Decisions
# Alternatives considered
# Open / out of scope
```

- **Scope:** Bullets defining what the ADR covers.
- **Context:** Prior state, precedent, and framing needed to understand the decision.
- **Decisions:** Dense bullets grouped under `##` headings such as data model or value storage. Keep one decision per bullet and include a terse reason when it is not obvious.
- **Alternatives considered:** Bold lead-in, verdict, and one-line reason. Distinguish rejected from deferred options.
  - `**Single JSON bag per participant.** Rejected. Whole-blob rewrites cause lost-update races.`
  - `**Typed value columns.** Deferred. Better aggregation does not yet justify the schema complexity.`
- **Open / out of scope:** Deferred decisions and exclusions, each with a reason.

## Design document

A design document defines a proposed technical approach before or during implementation. Use an ADR for durable architecture decisions that should stand independently of the proposal.

```md
# Scope
# Context
# Goals and non-goals
# Design
# Trade-offs and risks
# Open questions
```

- State the problem, constraints, and success conditions before the design.
- Describe interfaces, data flow, ownership, failure behavior, and compatibility where relevant. Include code structure only when it communicates a meaningful boundary or constraint.
- Separate requirements from chosen mechanics so reviewers can challenge the design without disputing the goal.
- Include migration, rollout, observability, security, and validation only when they materially affect the proposal.
- Link applicable ADRs and identify decisions that still require one.

## Investigation

An investigation answers a bounded question with evidence. It does not need to produce a design.

```md
# Question
# Scope
# Findings
# Conclusion
# Follow-up
```

- Define the question and exclusions before presenting findings.
- Separate observed facts from inference. Link durable evidence and name relevant components or symbols without relying on line numbers.
- Record negative findings when they rule out plausible causes or approaches.
- State uncertainty and evidence gaps precisely; do not turn guesses into conclusions.
- Make the conclusion answer the original question. Put proposed implementation in follow-up tasks, a design document, or an ADR.

## Publishing

Apply the rules above to the content. For the mechanics of a specific platform, read the matching skill before publishing.
