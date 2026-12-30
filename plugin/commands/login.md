---
description: Sign in to Treecreeper with GitHub so sessions can be checked
argument-hint: "[organisation]"
allowed-tools: Bash(python3:*)
---

Sign the user in to Treecreeper. GitHub shows them a short code to confirm; no password or GitHub token passes through you.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/treecreeper.py" login --begin`. If the user gave an organisation name in `$ARGUMENTS`, add `--org <that name>` so GitHub also confirms they belong to it.
2. Show the user the address and the code exactly as printed, and ask them to confirm the code on GitHub. Their browser may already have opened.
3. Run `python3 "${CLAUDE_PLUGIN_ROOT}/treecreeper.py" login --complete`. It waits up to two minutes. If it says it is still waiting, run it again. Stop after the code expires (fifteen minutes) and say so.
4. When it prints who is signed in, tell the user, and say that new sessions are checked from now on. Do not print or read the saved token.
