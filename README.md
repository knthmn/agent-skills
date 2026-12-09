# agent-skills

 A collection of portable [agent skills](https://agentskills.io) for myself and others.

## Setup instructions

The skills do not depend on a specific agent harness, model, or machine setup. They describe what the agent must do, not which tool, model, or local convention to use. Each `SKILL.md` lists the external tools it needs.

Skills that start other agents name a model class, not a model:

- **strong:** the most capable model you use for hard reasoning.
- **balanced:** a cheaper, faster model for simpler work, such as summarizing or checking a single result.

Settings that depend on your setup are left to you:

- **Locations:** where working files are kept, where final reports are written, and where git worktrees are created.
- **Models:** which model each class uses.
- **Agents:** how other agents are started and how they report back.

Give these in the request when you invoke a skill, or once in your system prompt or `AGENTS.md`. Without them, the agent asks or uses the skill's default. For example:

```md
- Keep agent working files and reports in `.agent-output/`.
- Create git worktrees in `../worktrees/<branch>/`.
- Use Claude Opus for strong models and Claude Sonnet for balanced models.
```

## Skills

- **[`code-review`](code-review/README.md):** Reviews code changes with independent reviewer agents and validates every finding. Writes a report with a fix checklist, or iterates on the agent's own change until the reviewers find nothing.
- **[`security-review`](security-review/README.md):** Runs a code-reasoning security review of a repository with many parallel agents, scores issues with CVSS 3.1 Base and per-deployment Environmental scores, and publishes a PDF report and a static HTML issue browser. Optional phase: reproduce findings with proof-of-concept exploits against targets you authorise.
- **[`writing-documents`](writing-documents/README.md):** Process and style rules for drafting reports, design documents, ADRs, investigations, tasks, and merge request descriptions.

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
- **`dev`:** Work in progress. It can change or break without notice.
