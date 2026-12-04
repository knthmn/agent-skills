# agent-skills

 A collection of portable [agent skills](https://agentskills.io) for myself and others.

## Skills

- **`code-review`:** Reviews code changes with independent reviewer agents and validates every finding. Writes a report with a fix checklist, or iterates on the agent's own change until the reviewers find nothing.
- **`security-review`:** Runs a code-reasoning-only security review of a repository with many parallel agents, then publishes a PDF report and a static HTML issue browser.
- **`writing-documents`:** Process and style rules for drafting reports, design documents, ADRs, investigations, tasks, and merge request descriptions.

## Install

### With the `skills` CLI

```sh
npx skills add knthmn/agent-skills
```

See the [`skills` documentation](https://github.com/vercel-labs/skills) for options and updates.

### Manually

Download or clone the repository, then copy or link the skill directories into the skills directory of your agent harness:

```sh
git clone https://github.com/knthmn/agent-skills.git
```

## Branches

- **`main`:** Released versions. A release merges `dev` into `main`. There are no version tags.
- **`dev`:** Work in progress. It can change or break without notice. Install it with `npx skills add 'knthmn/agent-skills#dev'`. Later `npx skills update` runs stay on `dev`.

## Portability

The skills do not depend on a specific agent harness, model, or machine setup. They describe what the agent must do, not which tool, model, or local convention to use. Each `SKILL.md` lists the external tools it needs.
