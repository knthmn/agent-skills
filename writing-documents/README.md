# writing-documents

Process and style rules for documents that an agent drafts or revises: reports, design documents, ADRs, investigations, tasks, issues, and merge request descriptions.

## What it does

- **Process:** the agent scopes the document, checks for overlap with existing documents, outlines, and drafts to a scratch file. It then revises in separate passes for structure, content, and wording, and has an agent with no context read the draft before publishing.
- **Style:** concise bullets, each point stated once, no filler, and no session-specific wording. A document with mostly unverified AI-generated content starts with the callout "This document was AI generated, information in it should be verified."
- **Templates:** section layouts for tasks, ADRs, design documents, and investigations, plus rules for merge requests.

## Usage

The skill's description tells the agent to read it before writing any document, so no explicit request is needed. To be sure, name it:

> Use the writing-documents skill to draft an ADR for the session storage change.

Project guidelines take precedence over this skill. The full rules and templates are in [`SKILL.md`](SKILL.md).
