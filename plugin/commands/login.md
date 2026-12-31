---
description: Sign in to Treecreeper with GitHub, Google or email so sessions can be checked
argument-hint: "[organisation]"
allowed-tools: Bash(python3:*)
---

Sign the user in to Treecreeper. They enter a short code in their browser and sign in there with GitHub, Google or an email address; no password, emailed code or token passes through you.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/treecreeper.py" login --begin`. If the user gave an organisation name in `$ARGUMENTS`, add `--org <that name>`. That one takes GitHub, which confirms they belong to it.
2. Show the user the address and the code exactly as printed, and ask them to open the address and enter the code there. Their browser may already have opened.
3. Run `python3 "${CLAUDE_PLUGIN_ROOT}/treecreeper.py" login --complete`. It waits up to two minutes. If it says it is still waiting, run it again. Stop after the code expires (fifteen minutes) and say so.
4. When it prints who is signed in, tell the user, and say that new sessions are checked from now on. Do not print or read the saved token.
