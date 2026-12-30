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
on your machine is a Treecreeper token for looking things up and managing your account.

## What it does

When a session starts, it hashes the skill and plugin files it finds, reads which MCP servers and packages are
configured, and asks the record about them. It says nothing when all is well. A component is flagged when a second, closer
model review judged it suspicious or malicious, or a package is on the OSV malicious list. When a component is flagged, you see
a warning and the model is told not to rely on it until you have looked. Tool calls to a flagged MCP server are
refused; set `TREECREEPER_BLOCK=0` to turn that off.

If the record cannot be reached, the session starts as normal. The check never stops a session.

`/treecreeper:check` runs the full check on demand and prints every component, not only the flagged ones.

Everything it runs is in two Python files in this folder, `treecreeper.py` and `treecreeper_rules.py`. They use the
standard library only and install nothing. One hook runs when a session starts or resumes, the other before each MCP
tool call. The second reads a file saved by the first and sends nothing.

## Examples

- `/treecreeper:login` signs you in. Do this once.
- `/treecreeper:check` lists what this project and your own account have set up, flagged components first.
- "Has any skill or MCP server here changed since we approved it?" runs the same check and compares the result with
  the project's `treecreeper.lock.json`, if it has one.

## What is sent

Each check goes to `https://api.treecreeper.dev`, which Treecreeper runs. It holds:

- the name and folder of each skill or plugin, and the path of each file inside it with a hash
- MCP server addresses. Usernames, passwords and query strings are removed, and so are parts of the path that look like
  a key: a UUID, a known key prefix such as `sk-` or `ghp_`, or 20 or more letters, digits, `-` and `_` with at least one
  letter and one digit. A long name made of ordinary words is kept. A key in another form would be sent
- the names and versions of npm or PyPI packages that servers run
- the names of enabled plugins and the marketplaces they come from
- your Treecreeper token, which says who is asking
- this machine's name, only when it reports to an organisation

A folder in your home folder is named from `~`, so your computer's username is not sent.

File contents, arguments, environment values and your prompts are not sent.

Signing in keeps your GitHub username and account number, and any organisation you asked it to confirm. For each day
you use it we keep how many checks ran, how many components they covered and how many were flagged. The component list
itself is not kept unless you report to an organisation. Then the list and this machine's name are kept for the
organisation's view with your GitHub username. A scheduled job deletes a list that has not arrived for 30 days, and
the lists and history in a view 30 days after its trial or plan ends.

To delete your account, run `python3 treecreeper.py logout --delete-account` in this folder. Your sign-ins, memberships and
daily counts go with it. Lists you sent to an organisation stay in its view until 30 days after the last one. Copies in
backups are deleted after about a month.

What Treecreeper collects is described at <https://treecreeper.dev/#privacy>. Questions and security reports go to
hello@treecreeper.dev.

## For a team

Set `TREECREEPER_REPORT_TO=<your GitHub organisation>` and each session's component list is kept for the
organisation's view, so you can see what your people's agents run across laptops as well as repositories. An
admin turns the organisation on once with `python3 treecreeper.py org <name> --enable`, and can turn it off and delete
what it holds with `--disable`.

Each person signs in with `/treecreeper:login <organisation>`. GitHub's answer that they belong counts for 30 days. After
that their lists are not kept until they sign in that way again, and the session says so once a day.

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
