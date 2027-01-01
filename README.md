# Treecreeper check

A GitHub Action that checks the agent skills and MCP servers in a repository against the
[Treecreeper](https://treecreeper.dev) record. The job fails when one of them is flagged, has changed since you
approved it, or is new.

There is no account to create and no token to store.

## What runs where

**On your computer or the runner:** the two Python files in this repository find the skills, plugins and MCP servers, and
search skill files with pattern rules. On your own computer this part works without signing in, and sends nothing.

**On our server:** the change history, the comparison with the record and the model review of changes. The check sends the
list under [What is sent](#what-is-sent) and gets the answer back. This part needs a sign-in on your computer, or GitHub's
identity token in CI.

A run in CI always uses both. With no identity token and no API token, it stops with an error.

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

- Skill folders in `.claude/skills`, `.agents/skills`, `.agent/skills`, `.cursor/skills`, `.codex/skills`,
  `.github/skills`, `.opencode/skills`, `.gemini/skills`, `.kiro/skills` and `skills`.
- Remote MCP servers named in `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.agents/mcp_config.json`, `.gemini/settings.json`, `.kiro/settings/mcp.json`, `.claude/settings.json` and `.claude/settings.local.json`.
- MCP servers in Codex's `.codex/config.toml`, and in OpenCode's `opencode.json` or `opencode.jsonc`, at the root or in
  `.opencode`. If any of these files cannot be read, the run lists it as `not read`.
- That covers Claude Code, Cursor, VS Code, Codex, OpenCode, Gemini CLI, Antigravity and Kiro. On your own computer,
  `--user` adds what is set up for your account, such as `~/.codex/config.toml`, `~/.config/opencode/opencode.json`,
  Antigravity's `~/.gemini/config/mcp_config.json`, its `~/.gemini/config/skills` and its installed plugins.
- Servers started with `npx`, `uvx`, `pipx run` and the like. The check works out which npm or PyPI package the
  command runs and looks that up: new versions, a new install script, a changed publisher, a known-malicious
  listing.
- Claude Code plugins enabled in `.claude/settings.json`, with their hooks, commands and bundled servers.

A server that is turned off in its file is checked like the others.

For each one the run prints a line: whether the record has seen it, whether it changed, and what a review of the
change said. A skill you have edited is not in the record, so it is searched on the runner with the same pattern
rules instead.

## Approving

Without a lock file the check is mostly a report. It fails only when something is flagged: a second, closer model
review judged it suspicious or malicious, or a package is on the OSV malicious list. A concern from the first automated
pass alone shows as unreviewed.

To pin what you have, run the workflow by hand (Actions, Agent components, Run workflow) with `approve` ticked.
The run summary prints a `treecreeper.lock.json`. Commit it to the root of the repository. From then on the check
also fails when a component differs from the lock file or a new one appears. Repeat this after you accept a change.

Flagged components are left out of the lock file, so they keep failing until you remove or replace them.

Deleting the lock file turns pattern failures into warnings, so review its removal like any other change to the check.
A lock file that is damaged stops the check with an error.

## Inputs

| Name | Default | What it does |
| --- | --- | --- |
| `path` | `.` | Folder to check, relative to the repository. |
| `approve` | `false` | Print a lock file in the run summary and skip the check. Nothing in the repository is changed. |
| `strict` | `false` | Also fail on components that are unknown, modified, behind, not yet reviewed or not read. |
| `lock-file` | `treecreeper.lock.json` in `path` | Where the lock file is. |
| `sarif-file` | none | Also write what fails or warns to this file, for [code scanning](#github-code-scanning). |
| `token` | none | An API token, if you were given one. Not needed with `id-token: write`. |
| `api-url` | `https://api.treecreeper.dev` | Address of the lookup API. |

## Outputs

| Name | What it holds |
| --- | --- |
| `result` | `pass` or `fail` |
| `failing` | Number of components that failed |
| `components` | Number of components found |
| `lock-file` | With `approve`, the path of the proposed lock file on the runner |

## GitHub code scanning

With `sarif-file` set, the check also writes what fails or warns as a SARIF 2.1.0 file. Upload it and each finding becomes
a code scanning alert. In the workflow above, add `security-events: write` to `permissions` and replace the last step with
these two:

```yaml
      - uses: treecreeper-dev/check@v1
        with:
          approve: ${{ inputs.approve }}
          sarif-file: treecreeper.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && hashFiles('treecreeper.sarif') != '' }}
        with:
          sarif_file: treecreeper.sarif
          category: treecreeper
```

The `if` line uploads the file when the check fails, and skips the upload when there is no file because the check could not
run. The job passes or fails as it did before.

Code scanning is free for public repositories. A private repository needs GitHub Code Security, and `actions: read` in
`permissions`.

Each result is one component. The rules are `flagged`, `changed`, `new`, `pattern` and, with `strict`, `strict`. A risky
pattern points at its line. Anything else points at the top of the skill's `SKILL.md` or of the file that names the server.
Paths start at the top of the repository, also when `path` names a folder inside it. The file holds the text
the run prints for each component, without the matched lines.

`treecreeper check --sarif FILE` writes the same file on your computer. Anything outside the folder checked, which `--user`
adds, is in it without a location.

## What is sent

- The name of each skill, its folder, the path of each file inside it, and a hash of each of those files.
- MCP server addresses. Usernames, passwords and query strings are removed, and so are parts of the path that look
  like a key: a UUID, a known key prefix such as `sk-` or `ghp_`, or 20 or more letters, digits, `-` and `_` with at
  least one letter and one digit. A long name made of ordinary words is kept. A key in another form would be sent.
- The name and version of an npm or PyPI package that a server runs. Not the rest of the command.
- The names of enabled plugins and the marketplaces they come from.
- GitHub's identity token for the run, which names the repository. We keep the name of a public repository. For a
  private one we keep only GitHub's number for it.

If the account that owns the repository has its view on, we also keep the repository's name and
the list above, so the view can show what the organisation runs. A scheduled job deletes a list that has not arrived
for 30 days, and the lists and history in a view 30 days after we end the view. Otherwise nothing about a run is kept
beyond a daily count of checks, components and flagged components.

File contents, headers, environment variables and prompts are never sent. The whole check is the two Python
files in this repository, and they use the standard library only.

## Limits

- Pull requests from forks get no identity token from GitHub, so the check stops with a message. Keep the push or
  schedule trigger so the main branch is still checked.
- One repository can run 30 checks a minute.
- A flag means someone should read the change. It is not proof of an attack. Pattern rules give false alarms and a
  model can be wrong, which is why the run prints the text it is talking about.
- A local server that is not a public npm or PyPI package is listed but its code is not examined.

## On your own computer

CI sees what a repository declares. Skills, plugins and servers set up for your own account are in no repository,
so check them where they run. With [uv](https://docs.astral.sh/uv/) installed there is nothing to download:

```bash
uvx treecreeper check --user
```

Before you sign in, this lists what it finds and searches your skill files for risky patterns. Nothing is sent. To compare
the list with the record, sign in once and run the check again:

```bash
uvx treecreeper login
```

`pipx run treecreeper` works the same way. Without either, download the two files and use `python3`:

```bash
curl -fsSLO "https://raw.githubusercontent.com/treecreeper-dev/check/v1/{treecreeper,treecreeper_rules}.py"
```

```bash
python3 treecreeper.py check --user
```

Wherever this page says `treecreeper`, type it the way you started it: `uvx treecreeper`, `pipx run treecreeper` or
`python3 treecreeper.py`.

`login` shows a code to enter in your browser, where you sign in with GitHub, Google or your email address. GitHub is
asked for nothing beyond your public profile. What `login` saves is a Treecreeper token for looking things up and managing
your account. We keep your GitHub username and account number, or your email address and Google's identifier for your
account if you use one of those. For each day you use it we keep a count of checks, components and flagged components. A
folder in your home folder is named from `~`, so your computer's username is not sent.

To delete your account and those counts, run `treecreeper logout --delete-account`.

A company that would rather not use GitHub accounts can ask for a company key by writing to hello@treecreeper.dev. Each
computer then runs `treecreeper login --key` once, and we keep the daily counts for the key and nothing about the
person or the computer.

## With pre-commit

The check can run before a commit with [pre-commit](https://pre-commit.com). Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/treecreeper-dev/check
    rev: ""  # `pre-commit autoupdate` fills in the newest release
    hooks:
      - id: treecreeper
```

```bash
pre-commit autoupdate --repo https://github.com/treecreeper-dev/check
```

It runs when a commit touches a skill, one of the files listed under [What it looks at](#what-it-looks-at) or the lock file.
It then checks the whole repository and stops the commit for the same reasons the check fails in CI. A damaged lock file
stops it too.

It does not stop a commit because you are offline, the record does not answer or you are not signed in. It says that
nothing was compared, and the commit goes ahead. Not signed in, it still lists the components and searches skill files for
risky patterns, as warnings. So keep the check in CI as well. To compare with the record, sign in once with
`uvx treecreeper login`. For the stricter check, add `args: [--strict]` under the hook.

## In Claude Code

The plugin in [`plugin/`](https://github.com/treecreeper-dev/check/tree/main/plugin) runs the same check
when a session starts and stays quiet unless something is flagged.

```text
/plugin marketplace add treecreeper-dev/check
/plugin install treecreeper@treecreeper
/treecreeper:login
```

It also has a skill that tells Claude to look a component up in the record before installing it, and it includes the local
MCP server described below.

## In Gemini CLI

This repository is also a Gemini CLI extension. It needs `python3` on the path. Install it, then sign in once:

```bash
gemini extensions install https://github.com/treecreeper-dev/check
python3 ~/.gemini/extensions/treecreeper/treecreeper.py login
```

It adds the local MCP server described below, and `/treecreeper:check`, which checks the open project and what is set up
for your own account.

## In Codex

The plugin in [`codex/`](https://github.com/treecreeper-dev/check/tree/main/codex) has the local MCP server and a skill
that tells Codex to look a component up in the record before installing it.

```bash
codex plugin marketplace add treecreeper-dev/check
codex plugin add treecreeper@treecreeper
```

It needs `python3` on the path. Sign in once with `uvx treecreeper login`.

## MCP server

`treecreeper mcp` runs the check as an MCP server on your own computer, so an agent can call it as a tool. It speaks MCP
over standard input and output.

The [Claude Code plugin](#in-claude-code) includes this server. Install the plugin and run `/treecreeper:login`, and there is
nothing else to set up. If you added the server by hand before, remove that copy with `claude mcp remove treecreeper`.

The [Gemini CLI extension](#in-gemini-cli) and the [Codex plugin](#in-codex) include it too.

For other clients, or Claude Code without the plugin, set it up by hand.
[uv](https://docs.astral.sh/uv/) needs to be installed for the commands below. Sign in once first:

```bash
uvx treecreeper login
```

In Claude Code without the plugin:

```bash
claude mcp add treecreeper -- uvx treecreeper mcp
```

Or in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "treecreeper": {
      "type": "stdio",
      "command": "uvx",
      "args": ["treecreeper", "mcp"]
    }
  }
}
```

Cursor, VS Code, Antigravity, Kiro and other clients that read an `mcpServers` block take this:

```json
{
  "mcpServers": {
    "treecreeper": {
      "command": "uvx",
      "args": ["treecreeper", "mcp"]
    }
  }
}
```

That block goes in the file for your tool. VS Code also needs `"type": "stdio"`, as in the block for Claude Code above.

| Tool | For every project | For one project |
| --- | --- | --- |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code | `~/.copilot/mcp-config.json` | `.mcp.json` |
| Antigravity | `~/.gemini/config/mcp_config.json` | `.agents/mcp_config.json` |
| Kiro | `~/.kiro/settings/mcp.json` | `.kiro/settings/mcp.json` |

It has two tools:

| Tool | What it does |
| --- | --- |
| `check_project` | Checks a project folder, like `treecreeper check`. It lists what is flagged, what changed since it was approved and what is new. With `include_user_setup` it also covers what is set up for your account, like `--user`. |
| `lookup_component` | Shows what the record holds on one skill, remote MCP server, npm package or PyPI package. A skill or server comes with its dated history. |

Both tools only read. They cannot approve a change, write the lock file or sign in. They send what the check sends, listed
under [What is sent](#what-is-sent), and never report to an organisation's view. They do not wait for a component the
record is reading for the first time. The answer says so, and you can ask again in a minute.

A component with no flag is not proven safe. The record can miss things.

### Hosted endpoint

The change history on the [public lookup pages](https://treecreeper.dev/lookup) is also an MCP server at
`https://api.treecreeper.dev/mcp`. It needs no sign-in and nothing installed, and it reads no files on your computer.

In Claude Code:

```bash
claude mcp add --transport http treecreeper-record https://api.treecreeper.dev/mcp
```

In Kiro, press the button:

[![Add to Kiro](https://kiro.dev/images/add-to-kiro.svg)](https://kiro.dev/launch/mcp/add?name=treecreeper-record&config=%7B%22url%22%3A%22https%3A%2F%2Fapi.treecreeper.dev%2Fmcp%22%7D)

Other clients take the address as a Streamable HTTP server.

| Tool | What it does |
| --- | --- |
| `search_record` | Finds skills and MCP servers in the record by part of a name, a repository or an address. |
| `skill_history` | Shows when a skill in a public GitHub repository was first recorded and which files changed on which date. |
| `server_history` | Shows when a server in the official MCP registry was checked, the tool names it returned and what changed. |

It shows what the public pages show: dates, file names, tool names and what changed. It does not check your project and
has no security review in it. For those, use `treecreeper mcp` above.

<!-- mcp-name: dev.treecreeper/treecreeper -->

## Submit your own

You can add a skill or a remote MCP server to the public record by its address. Sign in first, then give one address:

```bash
uvx treecreeper submit https://github.com/owner/repo
```

```bash
uvx treecreeper submit https://mcp.example.com/mcp
```

A GitHub address can also be a folder, such as `https://github.com/owner/repo/tree/main/skills/pdf`. Either way the whole
repository is read, from its default branch, and every folder with a `SKILL.md` is recorded. After the first read we go
back to the same address at least once a day.

The component and its change history become public on the [lookup pages](https://treecreeper.dev/lookup), and we do not remove
components on request. Our reviews are not published, and `submit` does not show them. We keep your GitHub account number
with the address and do not show it publicly. It is free, and one account can submit 20 addresses in 24 hours. The
[submit page](https://treecreeper.dev/submit) does the same in a browser.

## Badge

Every component in the record has a badge for its README. It shows the date we first recorded it, or how often it has changed
and when it last did. It links to the component's lookup page, which has the exact text to paste:

```markdown
[![Treecreeper record](https://treecreeper.dev/badge/skills/OWNER/REPO.svg)](https://treecreeper.dev/skills/OWNER/REPO)
```

For one skill, add its folder to both addresses. For a server, use `servers/` and its name in place of `skills/OWNER/REPO`.
The badge reports change. It doesn't show that a component is safe.

If you publish a skill or a server, you can claim it on your [account page](https://treecreeper.dev/account). Claims are not
public.

## Help and privacy

For help, write to hello@treecreeper.dev or [open an issue](https://github.com/treecreeper-dev/check/issues). To report a
security problem, see [SECURITY.md](SECURITY.md). What we store, and for how long, is in the
[privacy policy](https://treecreeper.dev/privacy).

## For an organisation

Organisation views are by request for now. A GitHub admin of the organisation signs in and asks for one:

```bash
uvx treecreeper login --org <name>
```

```bash
uvx treecreeper org <name> --enable --note "About 40 people. Reply to ann@example.com"
```

The note is optional. You can also write to hello@treecreeper.dev. We turn each view on by hand, and
`uvx treecreeper org <name>` shows whether it is on. We keep the organisation's name and GitHub number, who
asked, when, and the note. Until the view is on, no lists are kept for it.

Once it is on, checks from its repositories, and from computers that set `TREECREEPER_REPORT_TO=<name>`, are gathered into one
list of what the organisation's agents run, with a webhook alert when something in it is flagged or changes.
`uvx treecreeper org <name> --open` shows it.

A computer that reports also sends its name, which is kept with the person's GitHub username. To use the view or report
from a computer, sign in with `uvx treecreeper login --org <name>`. GitHub's answer that you belong counts for 30
days, then you run it again. Checks from repositories do not need this.

An admin can turn the view off, or withdraw a request, with `uvx treecreeper org <name> --disable`. That deletes
its lists, history, webhook and the request, and nothing about the view is kept. A request that is still waiting is also
deleted when the person who made it deletes their account. Copies in backups are deleted after about a month.
