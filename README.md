# Treecreeper check

A GitHub Action that checks the agent skills and MCP servers in a repository against the
[Treecreeper](https://treecreeper.dev) record. The job fails when one of them is flagged, has changed since you
approved it, or is new.

There is no account to create and no token to store.

## Add it

Save this as `.github/workflows/agent-components.yml`:

```yaml
name: Agent components
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * *"
  workflow_dispatch:
    inputs:
      approve:
        description: Print a lock file for what is in the repository now
        type: boolean
        default: false
permissions:
  contents: read
  id-token: write
jobs:
  treecreeper:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: treecreeper-dev/check@v1
        with:
          approve: ${{ inputs.approve }}
```

`id-token: write` lets the run prove to the Treecreeper API which repository it is. That is the only identification
the check needs. The daily schedule is there because a remote MCP server can change without any commit in your
repository.

## What it looks at

- Skill folders in `.claude/skills`, `.agents/skills`, `.cursor/skills`, `.codex/skills`, `.github/skills`,
  `.opencode/skills`, `.gemini/skills` and `skills`.
- Remote MCP servers named in `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.gemini/settings.json`, `.claude/settings.json` and `.claude/settings.local.json`.

For each one the run prints a line: whether the record has seen it, whether it changed, and what a review of the
change said. A skill you have edited is not in the record, so it is searched on the runner with the same pattern
rules instead.

## Approving

Without a lock file the check is mostly a report. It fails only when something is flagged.

To pin what you have, run the workflow by hand (Actions, Agent components, Run workflow) with `approve` ticked.
The run summary prints a `treecreeper.lock.json`. Commit it to the root of the repository. From then on the check
also fails when a component differs from the lock file or a new one appears. Repeat this after you accept a change.

Flagged components are left out of the lock file, so they keep failing until you remove or replace them.

## Inputs

| Name | Default | What it does |
| --- | --- | --- |
| `path` | `.` | Folder to check, relative to the repository. |
| `approve` | `false` | Print a lock file in the run summary and skip the check. Nothing in the repository is changed. |
| `strict` | `false` | Also fail on components that are unknown, modified, behind or not yet reviewed. |
| `lock-file` | `treecreeper.lock.json` in `path` | Where the lock file is. |
| `token` | none | An API token, if you were given one. Not needed with `id-token: write`. |
| `api-url` | `https://api.treecreeper.dev` | Address of the lookup API. |

## Outputs

| Name | What it holds |
| --- | --- |
| `result` | `pass` or `fail` |
| `failing` | Number of components that failed |
| `components` | Number of components found |
| `lock-file` | With `approve`, the path of the proposed lock file on the runner |

## What is sent

- The path of each file inside a skill folder, and a hash of each of those files.
- MCP server addresses, with query strings and credentials removed.
- GitHub's identity token for the run, which names the repository. We keep the name of a public repository. For a
  private one we keep only GitHub's number for it.

File contents, tokens, headers, environment variables and prompts are never sent. The whole check is the two Python
files in this repository, and they use the standard library only.

## Limits

- Pull requests from forks get no identity token from GitHub, so the check stops with a message. Keep the push or
  schedule trigger so the main branch is still checked.
- One repository can run 30 checks a minute.
- A flag means someone should read the change. It is not proof of an attack. Pattern rules give false alarms and a
  model can be wrong, which is why the run prints the text it is talking about.
- Servers that run on your own machine are listed but their code is not examined.

## On your own machine

`treecreeper.py` also runs locally (`python3 treecreeper.py check`), but a laptop has no GitHub identity, so it needs
a token. Write to hello@treecreeper.dev for one.
