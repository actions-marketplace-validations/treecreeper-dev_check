# Treecreeper for Claude Code

CI checks what a repository declares. This checks what a session can reach: the project's skills and MCP servers,
plus the skills, plugins and servers set up for your own account, which no repository lists.

## Install

```text
/plugin marketplace add treecreeper-dev/check
/plugin install treecreeper@treecreeper
/treecreeper:login
```

It needs `python3` on the path. To sign in, enter the short code in your browser with GitHub, Google or your email address. What is saved
on your computer is a Treecreeper token for looking things up and managing your account.

## What it does

When a session starts, it hashes the skill and plugin files it finds, reads which MCP servers and packages are
configured, and asks the record about them. It says nothing when all is well. A component is flagged when a second, closer
model review judged it suspicious or malicious, or a package is on the OSV malicious list. When a component is flagged, you see
a warning and the model is told not to rely on it until you have looked. Tool calls to a flagged MCP server are
refused; set `TREECREEPER_BLOCK=0` to turn that off.

If the record cannot be reached, the session starts as normal. The check never stops a session.

`/treecreeper:check` runs the full check on demand and prints every component, not only the flagged ones.

The `check-before-install` skill tells Claude to look up an MCP server, skill, plugin or package in the record before it
is installed, and to report what the record says. A component with no history is unknown, not safe.

The plugin also starts a local MCP server, `treecreeper mcp`, and Claude Code connects to it by itself. It gives Claude two
tools. `check_project` checks a project folder. `lookup_component` shows what the record holds on one skill, MCP server or
package. Both only read. They cannot approve a change, write the lock file or report to an organisation. Until you sign
in, a call to either returns an error that says to run `/treecreeper:login`.

If you added the same server by hand before, remove that copy with `claude mcp remove treecreeper`, or Claude sees the
tools twice.

Everything it runs is in two Python files in this folder, `treecreeper.py` and `treecreeper_rules.py`. They use the
standard library only and install nothing. One hook runs when a session starts or resumes, the other before each MCP
tool call. The second reads a file saved by the first and sends nothing. The MCP server runs for as long as the session does and
sends something only when one of its tools is called.

## Examples

- `/treecreeper:login` signs you in. Do this once.
- `/treecreeper:check` lists what this project and your own account have set up, flagged components first.
- "Has any skill or MCP server here changed since we approved it?" runs the same check and compares the result with
  the project's `treecreeper.lock.json`, if it has one.
- "Look up this MCP server before we add it" uses the skill.

## What is sent

Each check goes to `https://api.treecreeper.dev`, which Treecreeper runs. A lookup of one component goes there too, with
only that component's name or address, its version and your token. A check holds:

- the name and folder of each skill or plugin, and the path of each file inside it with a hash
- MCP server addresses. Usernames, passwords and query strings are removed, and so are parts of the path that look like
  a key: a UUID, a known key prefix such as `sk-` or `ghp_`, or 20 or more letters, digits, `-` and `_` with at least one
  letter and one digit. A long name made of ordinary words is kept. A key in another form would be sent
- the names and versions of npm or PyPI packages that servers run
- the names of enabled plugins and the marketplaces they come from
- your Treecreeper token, which says who is asking
- this machine's name, only when it reports to an organisation. The MCP tools never do

A folder in your home folder is named from `~`, so your computer's username is not sent.

File contents, arguments, environment values and your prompts are not sent.

Signing in keeps your GitHub username and account number, or your email address and Google's identifier for your account if
you use one of those, and any organisation you asked GitHub to confirm. For each day
you use it we keep how many checks ran, how many components they covered and how many were flagged. The component list
itself is not kept unless you report to an organisation. Then the list and this machine's name are kept for the
organisation's view with your GitHub username. A scheduled job deletes a list that has not arrived for 30 days, and
the lists and history in a view 30 days after we end the view.

To delete your account, run `python3 treecreeper.py logout --delete-account` in this folder. Your sign-ins, memberships,
daily counts and any request for an organisation's view that is not on yet go with it. Lists you sent to an organisation
stay in its view until 30 days after the last one. Copies in backups are deleted after about a month.

What Treecreeper collects is described at <https://treecreeper.dev/privacy>. Questions and security reports go to
hello@treecreeper.dev.

## With a company key

A company that would rather not use GitHub accounts can write to hello@treecreeper.dev and ask for a company key. Every
machine in the company uses the same key. Run this in this folder and paste the key when it asks:

```bash
python3 treecreeper.py login --key
```

Your company's device management can set `TREECREEPER_TOKEN` to the key instead, and then nobody has to run anything.
Sessions are checked the same way as with a GitHub sign-in.

We keep the company's name, when the key was last used, and for each day how many checks ran under the key, how many
components they covered and how many were flagged. We keep nothing about the person or the machine. An organisation's
view needs a GitHub sign-in, so lists from a machine with a company key are not kept for one.

`python3 treecreeper.py logout` removes the key from a machine. If a key gets out, write to us and we will revoke it.

## For a team

An organisation's view shows what your people's agents run across laptops as well as repositories. Views are by request
for now. An admin of the GitHub organisation signs in with `/treecreeper:login <organisation>` and runs
`python3 treecreeper.py org <name> --enable` in this folder, or writes to hello@treecreeper.dev. We turn each view on by
hand. With the request we keep the organisation's name and GitHub number, who asked, when, and the note if you add one
with `--note`. `--disable` withdraws the request, or turns the view off, and deletes what it holds.

Once the view is on, set `TREECREEPER_REPORT_TO=<your GitHub organisation>` and each session's component list is kept
for it.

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
