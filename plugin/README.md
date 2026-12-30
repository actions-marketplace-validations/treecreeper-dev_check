# Treecreeper for Claude Code

CI checks what a repository declares. This checks what a session can reach: the project's skills and MCP servers,
plus the skills, plugins and servers set up for your own account, which no repository lists.

## Install

```text
/plugin marketplace add treecreeper-dev/check
/plugin install treecreeper@treecreeper
/treecreeper:login
```

It needs `python3` on the path. Sign-in is with GitHub: you confirm a short code in the browser, and what is saved
on your machine is a Treecreeper token that can only look things up.

## What it does

When a session starts, it hashes the skill and plugin files it finds, reads which MCP servers and packages are
configured, and asks the record about them. It says nothing when all is well. When a component is flagged, you see
a warning and the model is told not to rely on it until you have looked. Tool calls to a flagged MCP server are
refused; set `TREECREEPER_BLOCK=0` to turn that off.

If the record cannot be reached, the session starts as normal. The check never stops a session.

`/treecreeper:check` runs the full check on demand and prints every component, not only the flagged ones.

## What is sent

File paths inside each skill or plugin folder with a hash of each file, MCP server addresses with any credentials
removed, and the names and versions of npm or PyPI packages that servers run. File contents, arguments,
environment values and your prompts are not sent. Nothing is kept unless you report to an organisation.

## For a team

Set `TREECREEPER_REPORT_TO=<your GitHub organisation>` and each session's component list is kept for the
organisation's view, so you can see what your people's agents run across laptops as well as repositories. An
admin turns the organisation on once with `python3 treecreeper.py org <name> --enable`.

To roll the plugin out to every machine, put this in Claude Code's managed settings:

```json
{
  "extraKnownMarketplaces": {
    "treecreeper": {"source": {"source": "github", "repo": "treecreeper-dev/check"}, "autoUpdate": true}
  },
  "enabledPlugins": {"treecreeper@treecreeper": true},
  "env": {"TREECREEPER_REPORT_TO": "your-org"}
}
```
