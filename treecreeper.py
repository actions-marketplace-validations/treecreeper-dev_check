#!/usr/bin/env python3
"""Check the agent components in a project against the Treecreeper record.

  treecreeper.py check [PATH]            skills and MCP servers found in PATH (default: current folder)
  treecreeper.py approve [PATH]          write treecreeper.lock.json with what is there now
  treecreeper.py lookup <address>        history of one MCP server address, or of owner/repo:skill-directory

In a GitHub Actions job with `permissions: id-token: write` no token is needed: the run proves which repository
it is. Anywhere else the token is read from TREECREEPER_TOKEN, or from the file ~/.config/treecreeper/token.

Options: --api URL (or TREECREEPER_API; default https://api.treecreeper.dev), --json, --strict, --user, --lock FILE,
--github (annotations, summary and outputs for a GitHub Actions run)

What leaves this machine: file paths inside each skill folder with their git-style content hashes, and
server addresses with sign-in details, query strings and fragments removed. File contents, environment
values, headers and local commands are never sent.

A skill that is not identical to a recorded version is also searched here, on this machine, with the same
pattern rules the record uses (treecreeper_rules.py beside this script). Risky patterns fail the check until
an approval in the lock file names them.

Exit code: 0 nothing to act on; 1 something is flagged, changed since approval, not approved (with a lock
file) or has unapproved risky patterns; 2 the check could not run. --strict also fails on unknown, modified, behind and unreviewed items.
Standard library only; Python 3.9 or later.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

SKILL_ROOTS = [".claude/skills", ".agents/skills", ".cursor/skills", ".codex/skills", ".github/skills",
               ".opencode/skills", ".gemini/skills", "skills"]
MCP_FILES = [".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json",
             ".claude/settings.json", ".claude/settings.local.json"]
USER_SKILL_ROOTS = ["~/.claude/skills", "~/.agents/skills", "~/.codex/skills", "~/.cursor/skills"]
USER_MCP_FILES = ["~/.claude.json", "~/.cursor/mcp.json", "~/.gemini/settings.json",
                  "~/Library/Application Support/Claude/claude_desktop_config.json"]
IGNORED = {".DS_Store", "Thumbs.db", ".git", "__pycache__", "node_modules", ".venv"}
MAX_FILES = 3000
LOCK_NAME = "treecreeper.lock.json"
FAIL = {"flagged", "changed_since_approval", "not_approved", "local_patterns"}
STRICT = {"unknown", "modified", "behind", "unreviewed", "removed_from_registry", "not_watched", "no_tool_list"}
WORDS = {
    "ok": "ok", "flagged": "FLAGGED", "changed_since_approval": "CHANGED", "not_approved": "NEW",
    "behind": "behind", "modified": "modified", "unknown": "unknown", "unreviewed": "unreviewed",
    "removed_from_registry": "removed", "not_watched": "not watched", "no_tool_list": "no tool list",
    "local": "local", "local_patterns": "PATTERNS",
}


# ---------------------------------------------------------------- finding components

def git_hash(path: str) -> str:
    """The hash git gives a file's contents, so a local copy can be matched to the recorded repository."""
    if os.path.islink(path):
        data = os.readlink(path).encode()
    else:
        with open(path, "rb") as f:
            data = f.read()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def skill_files(root: str) -> dict:
    files = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(names):
            if name in IGNORED or name.endswith(".pyc"):
                continue
            full = os.path.join(folder, name)
            files[os.path.relpath(full, root).replace(os.sep, "/")] = git_hash(full)
            if len(files) >= MAX_FILES:
                return files
    return files


def fingerprint(files: dict) -> str:
    return hashlib.sha256("\n".join("%s\t%s" % (p, files[p]) for p in sorted(files)).encode()).hexdigest()


def find_skills(base: str, roots) -> list:
    found, seen = [], set()
    for root in roots:
        top = os.path.expanduser(root) if root.startswith("~") else os.path.join(base, root)
        if not os.path.isdir(top):
            continue
        stack = [(top, 0)]
        while stack:
            folder, depth = stack.pop()
            real = os.path.realpath(folder)
            if os.path.isfile(os.path.join(folder, "SKILL.md")):
                if real not in seen:  # the same skill is often linked into several tool folders
                    seen.add(real)
                    shown = folder if root.startswith("~") else os.path.relpath(folder, base)
                    found.append({"id": "skill:" + shown.replace(os.sep, "/"), "name": os.path.basename(real),
                                  "path": folder})
                continue
            if depth >= 4:
                continue
            try:
                for name in sorted(os.listdir(folder)):
                    child = os.path.join(folder, name)
                    if name not in IGNORED and os.path.isdir(child):
                        stack.append((child, depth + 1))
            except OSError:
                pass
    return sorted(found, key=lambda s: s["id"])


def clean_url(url: str):
    parts = urllib.parse.urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    if parts.port:
        host += ":%d" % parts.port
    clean = urllib.parse.urlunsplit((parts.scheme.lower(), host, parts.path, "", ""))
    return clean, bool(parts.query or parts.username or parts.fragment)


def find_servers(base: str, files) -> list:
    found = {}
    for name in files:
        path = os.path.expanduser(name) if name.startswith("~") else os.path.join(base, name)
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        servers = {}
        for key in ("mcpServers", "servers"):
            if isinstance(data.get(key), dict):
                servers.update(data[key])
        if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
            servers.update(data["mcp"]["servers"])
        for label, conf in servers.items():
            if not isinstance(conf, dict):
                continue
            url = next((conf[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(conf.get(k), str)), None)
            args = [a for a in conf.get("args") or [] if isinstance(a, str)]
            if not url and "mcp-remote" in " ".join([str(conf.get("command"))] + args):
                url = next((a for a in args if a.startswith(("http://", "https://"))), None)
            if url and url.startswith(("http://", "https://")):
                clean, stripped = clean_url(url)
                found.setdefault("server:" + clean, {"id": "server:" + clean, "label": label, "url": clean,
                                                    "from": name, "path": path, "stripped": stripped})
            elif conf.get("command"):
                # Only the program and the first plain argument are kept, for display. Nothing here is sent.
                first = next((a for a in args if not a.startswith("-")), "")
                found.setdefault("local:" + label, {"id": "local:" + label, "label": label, "from": name, "path": path,
                                                    "local": ("%s %s" % (os.path.basename(str(conf["command"])), first)).strip()})
    return sorted(found.values(), key=lambda s: s["id"])


# ---------------------------------------------------------------- talking to the record

IN_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"
NO_IDENTITY = (" (add `permissions: id-token: write` to the job so the run can identify itself, or pass a token; "
               "pull requests from forks cannot get an identity)")


def ci_identity(api: str):
    """The identity token GitHub issues to this run, made out to this API and no other. None outside a job that
    was given `id-token: write`."""
    url, bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        return None
    request = urllib.request.Request(
        url + ("&" if "?" in url else "?") + "audience=" + urllib.parse.quote(api.rstrip("/"), safe=""),
        headers={"Authorization": "bearer " + bearer, "Accept": "application/json; api-version=2.0"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            value = json.loads(response.read()).get("value")
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if value:
        print("::add-mask::%s" % value, flush=True)   # keep it out of the job log
    return value


def call(api: str, path: str, body=None):
    request = urllib.request.Request(api.rstrip("/") + path, method="POST" if body is not None else "GET")
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    token = os.environ.get("TREECREEPER_TOKEN")
    if not token:
        try:
            with open(os.path.expanduser("~/.config/treecreeper/token"), encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = None
    if not token and IN_ACTIONS and path == "/v1/check":
        token = ci_identity(api)
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, data, timeout=60) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        hint = {401: NO_IDENTITY if IN_ACTIONS and not token else
                " (set TREECREEPER_TOKEN, or put the token in ~/.config/treecreeper/token)",
                429: " (too many requests; wait a minute)"}.get(e.code, "")
        if e.code == 401 and token:
            try:
                hint = " (%s)" % plain(str(json.loads(e.read(2000)).get("error"))[:120])
            except Exception:
                pass
        print("treecreeper: the record answered %d for %s%s" % (e.code, path.split("?")[0], hint), file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print("::error title=Treecreeper::The check could not run: the record answered %d.%s" % (e.code, hint))
        sys.exit(2)
    except (urllib.error.URLError, OSError) as e:
        print("treecreeper: cannot reach the record at %s (%s)" % (api, getattr(e, "reason", e)), file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print("::error title=Treecreeper::The check could not run: the record could not be reached.")
        sys.exit(2)


def gather(base: str, user: bool):
    skills = find_skills(base, SKILL_ROOTS + (USER_SKILL_ROOTS if user else []))
    for s in skills:
        s["files"] = skill_files(s["path"])
        s["fingerprint"] = fingerprint(s["files"])
    servers = find_servers(base, MCP_FILES + (USER_MCP_FILES if user else []))
    return skills, servers


def load_rules():
    """The server's pattern rules, as a file beside this script (or in the source tree during development)."""
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "treecreeper_rules.py"), os.path.join(here, "..", "collector", "rules.py")):
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("treecreeper_rules", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    return None


def local_scan(rules, folder: str, names) -> list:
    """Search skill files on this machine with the server's rules. Nothing read here is sent anywhere."""
    found = []
    for rel in sorted(names):
        base = rel.rsplit("/", 1)[-1]
        ext = base.rsplit(".", 1)[1].lower() if "." in base else ""
        full = os.path.join(folder, rel)
        if (ext and ext not in rules.TEXT_EXT) or os.path.islink(full):
            continue
        try:
            if os.path.getsize(full) > rules.MAX_SCAN_BYTES:
                continue
            with open(full, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue
        for hit in rules.scan_text(data.decode("utf-8", "replace"), "file")["hits"]:
            if hit["sev"] >= 2:
                found.append({"rule": hit["rule"], "severity": hit["sev"], "file": rel, "line": hit["line"],
                              "excerpt": hit["excerpt"]})
    found.sort(key=lambda f: (-f["severity"], f["file"], f["line"]))
    return found[:20]


def add_local_findings(rules, skills, rows):
    """A skill that is not identical to a recorded version has no flags or review on record for what differs,
    so search it here: only the files that differ when a close version is on record, otherwise all of it."""
    by_id = {s["id"]: s for s in skills}
    for row in rows:
        if row["kind"] != "skill" or row.get("match") == "exact":
            continue
        skill = by_id[row["id"]]
        names = skill["files"]
        if row.get("match") == "partial":
            names = row["difference"]["changed"] + row["difference"]["only_local"]
        on_record = set((row.get("nearest_flags") or {}).get("rules") or [])
        # Every match in a differing file counts, even where the recorded version has the same rule: the record
        # cannot tell an old match from one the edit added, and a risky file that changed deserves a second read.
        row["local_new"] = [dict(f, also_on_record=f["rule"] in on_record) for f in local_scan(rules, skill["path"], names)]


def apply_local(rows, approved):
    """Risky patterns in local files fail the check until an approval in the lock file names them."""
    for row in rows:
        new = {f["rule"] for f in row.get("local_new") or []}
        if not new or row["status"] in FAIL:
            continue
        accepted = set(((approved or {}).get(row["id"]) or {}).get("patterns") or [])
        if new <= accepted:
            row["accepted_patterns"] = sorted(new)
        else:
            row["was"], row["status"], row["unaccepted"] = row["status"], "local_patterns", sorted(new - accepted)


def ask(api: str, skills, servers):
    remote = [s for s in servers if "url" in s]
    body = {"skills": [{"id": s["id"], "name": s["name"], "files": s["files"]} for s in skills],
            "servers": [{"id": s["id"], "url": s["url"]} for s in remote]}
    answer = call(api, "/v1/check", body) or {}
    by_id = {r["id"]: r for r in (answer.get("skills") or []) + (answer.get("servers") or [])}
    rows = []
    for s in skills:
        rows.append(dict(by_id.get(s["id"], {"status": "unknown"}), id=s["id"], kind="skill", label=s["name"],
                         fingerprint=s["fingerprint"], path=os.path.join(s["path"], "SKILL.md")))
    for s in servers:
        if "url" in s:
            rows.append(dict(by_id.get(s["id"], {"status": "unknown"}), id=s["id"], kind="server", label=s["label"],
                             stripped=s["stripped"], path=s["path"]))
        else:
            rows.append({"id": s["id"], "kind": "local", "label": s["label"], "status": "local", "path": s["path"],
                         "note": "runs a local command (%s); local servers are not covered yet" % s["local"]})
    return rows, answer.get("record") or {}


# ---------------------------------------------------------------- lock file

def read_lock(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data.get("approved") if isinstance(data.get("approved"), dict) else {}
    except (OSError, ValueError):
        return None


def lock_entry(row):
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()  # the record's dates are UTC
    if row["kind"] == "skill":
        match = (row.get("matches") or row.get("nearest") or [{}])[0].get("subject")
        entry = {"fingerprint": row["fingerprint"], "matched": match, "status": row["status"], "at": today}
        patterns = sorted({f["rule"] for f in row.get("local_new") or []})
        if patterns:  # in the lock file's diff, so a reviewer sees what the approval accepted
            entry["patterns"] = patterns
        return entry
    if row["kind"] == "server":
        return {"tools": row.get("tools_sha"), "status": row["status"], "at": today}
    return None


def apply_lock(rows, approved):
    for row in rows:
        if row["kind"] == "local" or row["status"] == "flagged":
            continue
        entry = approved.get(row["id"])
        if entry is None:
            row["was"], row["status"] = row["status"], "not_approved"
        elif row["kind"] == "skill" and entry.get("fingerprint") != row["fingerprint"]:
            row["was"], row["status"] = row["status"], "changed_since_approval"
            row["approved_at"] = entry.get("at")
        elif row["kind"] == "server" and entry.get("tools") and row.get("tools_sha") and entry["tools"] != row["tools_sha"]:
            row["was"], row["status"] = row["status"], "changed_since_approval"
            row["approved_at"] = entry.get("at")
    present = {r["id"] for r in rows}
    return sorted(k for k in approved if k not in present)


# ---------------------------------------------------------------- output

def plain(text) -> str:
    """Recorded text can come from a hostile component: keep it to one line of printable characters."""
    return "".join(ch if ch.isprintable() else " " for ch in str(text))


def one_line(row) -> str:
    text = _line(row)
    new = sorted({f["rule"] for f in row.get("local_new") or []})
    if row["status"] == "local_patterns":
        text = "risky pattern(s) in local files that no approval covers: %s; read them, then run `approve` to accept (%s)" % (
            ", ".join(row["unaccepted"]), text)
    elif new and row["status"] in ("changed_since_approval", "not_approved"):
        text += "; the local files match: " + ", ".join(new)
    elif row.get("accepted_patterns"):
        text += "; approved with patterns: " + ", ".join(row["accepted_patterns"])
    return plain(text)


def history_notes(row) -> list:
    """What the record remembers beyond this version. Notes only: they never change the result."""
    h = row.get("history") or {}
    notes = []
    versions = h.get("flagged_versions") or []
    for v in versions[:2]:
        notes.append("another version (seen %s) was judged %s%s%s" % (
            (v.get("seen_at") or "")[:10], v.get("verdict"), "" if v.get("stage") == "deep" else " on a first pass",
            ": " + v["summary"][:160] if v.get("summary") else ""))
    if h.get("flagged_version_count", 0) > 2:
        notes.append("%d more version(s) were judged suspicious or malicious" % (h["flagged_version_count"] - 2))
    for p in h.get("publishers") or []:
        notes.append("%d other component(s) from %s were judged suspicious or malicious on a closer read, of %s on record (%s)" % (
            p.get("flagged_components"), p.get("name"), p.get("components"), ", ".join(p.get("examples") or [])))
    return [plain(n) for n in notes]


def _line(row) -> str:
    s = row["status"]
    v = row.get("verdict") or row.get("nearest_verdict")
    if s == "flagged":
        return "%s (%s confidence): %s" % (v["verdict"], v.get("confidence"), (v.get("summary") or "")[:220])
    if s == "changed_since_approval":
        if row["kind"] == "skill":
            return "the files differ from what was approved on %s (the record now says: %s)" % (
                row.get("approved_at"), WORDS.get(row.get("was"), row.get("was")))
        return "the tool list changed since it was approved on %s (last change seen %s)" % (
            row.get("approved_at"), row.get("last_change"))
    if s == "not_approved":
        return "not in the lock file (the record says: %s)" % WORDS.get(row.get("was"), row.get("was"))
    if row["kind"] == "skill":
        if row.get("match") == "exact":
            m = row["matches"][0]
            text = "identical to %s, first recorded %s" % (m["subject"], m["first_seen"][:10])
            if row.get("publishers_with_identical_content", 1) > 1:
                text += "; same content under %d publishers" % row["publishers_with_identical_content"]
            if s == "behind":
                text += "; the source has since changed (%s)" % (m.get("changed_at") or "")[:10]
            elif s == "unreviewed":
                text += "; has pattern flags (%s), not yet reviewed" % ", ".join(row["flags"]["rules"][:3])
            elif v:
                text += "; reviewed %s" % v["verdict"]
            return text
        if row.get("match") == "partial":
            d = row["difference"]
            return "closest record is %s, but %d file(s) differ, %d only here, %d only on record" % (
                row["nearest"][0]["subject"], len(d["changed"]), len(d["only_local"]), len(d["only_on_record"]))
        same = row.get("same_name_on_record")
        return "no matching skill on record" + (" (%d with this folder name, none with these files)" % same if same else "")
    if row["kind"] == "server":
        if row.get("note"):
            return row["note"]
        text = "%s, %s tools, checked %s time(s) since %s" % (
            row.get("registry_name"), row.get("tool_count"), row.get("observations"), (row.get("first_checked") or "")[:10])
        if row.get("changes"):
            text += "; %d change(s), last %s" % (row["changes"], (row.get("last_change") or "")[:10])
        if s == "unreviewed":
            text += "; has pattern flags (%s), not yet reviewed" % ", ".join(row["flags"]["rules"][:3])
        elif v:
            text += "; reviewed %s%s" % (v["verdict"], " (an earlier version)" if v.get("of_earlier_version") else "")
        return text
    return row.get("note") or ""


def show(rows, missing, record, lock_used):
    if not rows:
        print("No skills or MCP servers found here.")
        return
    width = max(len(r["label"]) for r in rows)
    for r in sorted(rows, key=_order):
        print("%-12s %-6s %-*s  %s" % (WORDS.get(r["status"], r["status"]), r["kind"], width, plain(r["label"]), one_line(r)))
        v = r.get("verdict") or r.get("nearest_verdict")
        if r["status"] == "flagged" and v:
            for quote in (v.get("evidence") or [])[:3]:
                print("%-12s        > %s" % ("", plain(quote)[:200]))
        for change in (r.get("recent_changes") or [])[:1] if r["status"] in ("changed_since_approval", "flagged") else []:
            for f in change["findings"][:3]:
                print("%-12s        - %s (severity %s) %s" % ("", f["rule"], f["severity"], plain(f.get("after") or f.get("excerpt") or "")[:140]))
        for f in (r.get("local_new") or [])[:4] if r["status"] in FAIL else []:
            print("%-12s        - %s (severity %s) %s:%s  %s%s" % (
                "", f["rule"], f["severity"], plain(f["file"]), f["line"], plain(f["excerpt"])[:140],
                "  [this rule also matched the recorded version]" if f.get("also_on_record") else ""))
        for note in history_notes(r):
            print("%-12s        history: %s" % ("", note))
        if r.get("stripped"):
            print("%-12s        note: the sign-in or query part of this address was left out of the lookup" % "")
    for item in missing:
        print("%-12s %s is in the lock file but no longer in the project" % ("gone", item))
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("\n%d component(s): %s%s" % (len(rows), ", ".join("%d %s" % (n, WORDS.get(k, k)) for k, n in sorted(counts.items())),
                                      "" if lock_used else "  (no lock file: run `approve` to pin what is here)"))
    if record:
        print("Record: %s skill versions, %s servers checked, %s model reviews." % (
            record.get("skill_versions"), record.get("servers_checked"), record.get("reviews")))


def _order(r):
    return (r["status"] not in FAIL, r["status"] == "ok", r["kind"], r["label"])


def _esc(text, prop=False) -> str:
    text = plain(text).replace("%", "%25")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def _md(text) -> str:
    return re.sub(r"([\\`*_{}\[\]()#+!|<>~])", r"\\\1", plain(text))


def github_report(rows, missing, record, failing, lock_used):
    """For a GitHub Actions run: a note on each file concerned, a table on the run page, outputs for later steps."""
    workspace = os.environ.get("GITHUB_WORKSPACE") or os.getcwd()
    bad = [r for r in rows if r["status"] in failing]
    for r in sorted(rows, key=_order):
        if r["status"] not in failing and r["status"] not in STRICT and not history_notes(r):
            continue
        phrase = {"local_patterns": "has risky patterns that no approval covers", "not_approved": "is not approved yet",
                  "changed_since_approval": "changed since it was approved"}.get(
            r["status"], "is " + WORDS.get(r["status"], r["status"]).lower())
        props = "title=" + _esc("Treecreeper: %s %s %s" % (r["kind"], r["label"], phrase), True)
        where = os.path.relpath(r["path"], workspace).replace(os.sep, "/") if r.get("path") else ".."
        if not where.startswith(".."):
            props = "file=%s,%s" % (_esc(where, True), props)
        print("::%s %s::%s" % ("error" if r in bad else "notice", props, _esc(
            "; ".join([one_line(r)] + ["history: " + n for n in history_notes(r)]))))
    local = [(r, f) for r in bad for f in r.get("local_new") or []]
    for r, f in local[:8]:  # GitHub shows ten errors a step; the summary table has the rest
        where = os.path.relpath(os.path.join(os.path.dirname(r["path"]), f["file"]), workspace).replace(os.sep, "/")
        props = "title=" + _esc("Treecreeper: %s in skill %s" % (f["rule"], r["label"]), True)
        if not where.startswith(".."):
            props = "file=%s,line=%d,%s" % (_esc(where, True), f["line"], props)
        print("::error %s::%s" % (props, _esc(f["excerpt"])))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        lines = ["### Treecreeper: %s" % ("%d component(s) need attention" % len(bad) if bad else "nothing to act on"), "",
                 "| Status | Kind | Component | Detail |", "|---|---|---|---|"]
        for r in sorted(rows, key=_order):
            word = WORDS.get(r["status"], r["status"])
            lines.append("| %s | %s | %s | %s |" % ("**%s**" % word if r in bad else word, r["kind"], _md(r["label"]),
                                                    "<br>".join(_md(x) for x in [one_line(r)] + [
                                                        "History: " + n for n in history_notes(r)])))
        for item in missing:
            lines.append("| gone | | %s | in the lock file but no longer in the repository |" % _md(item))
        if local:
            lines += ["", "Patterns found in local files (searched on the runner; file contents were not sent anywhere):", "",
                      "| Skill | Pattern | Severity | Where | Text |", "|---|---|---|---|---|"]
            lines += ["| %s | %s | %s | %s:%s | %s |" % (_md(r["label"]), f["rule"], f["severity"], _md(f["file"]), f["line"],
                                                      _md(f["excerpt"][:200])) for r, f in local[:30]]
        if bad:
            lines += ["", "To accept a change, run `treecreeper approve` locally, read the difference in "
                          "`%s`, and commit it." % LOCK_NAME]
        elif not lock_used:
            lines += ["", "No lock file found. Run `treecreeper approve` and commit `%s` to pin what is here." % LOCK_NAME]
        if record:
            lines += ["", "Record: %s skill versions, %s servers checked, %s model reviews." % (
                record.get("skill_versions"), record.get("servers_checked"), record.get("reviews"))]
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("result=%s\nfailing=%d\ncomponents=%d\n" % ("fail" if bad else "pass", len(bad), len(rows)))


def github_approval(lock_path, approved, flagged):
    """After `approve` in a GitHub Actions run: the lock file goes into the run summary to be committed by hand,
    because the job has read-only access to the repository."""
    with open(lock_path, encoding="utf-8") as f:
        text = f.read()
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("### Treecreeper lock file\n\nSave this as `%s` in the repository and commit it. It approves %d "
                    "component(s). From then on the check fails when one of them changes or a new one appears.\n\n"
                    % (LOCK_NAME, approved))
            if flagged:
                f.write("Left out because flagged: %s\n\n" % ", ".join(_md(r["label"]) for r in flagged))
            f.write("%sjson\n%s%s\n" % (fence, text if text.endswith("\n") else text + "\n", fence))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("lock-file=%s\nresult=%s\nfailing=%d\ncomponents=%d\n" % (
                lock_path.replace("\n", " "), "fail" if flagged else "pass", len(flagged), approved + len(flagged)))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="treecreeper", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["check", "approve", "lookup"])
    parser.add_argument("target", nargs="?", default=".")
    parser.add_argument("--api", default=os.environ.get("TREECREEPER_API", "https://api.treecreeper.dev"))
    parser.add_argument("--json", action="store_true", help="print the full answer as JSON")
    parser.add_argument("--strict", action="store_true", help="also fail on unknown, modified, behind and unreviewed")
    parser.add_argument("--user", action="store_true", help="include skills and servers set up for your user account")
    parser.add_argument("--github", action="store_true", help="add GitHub Actions annotations, summary and outputs")
    parser.add_argument("--lock", help="lock file path (default: %s in the target folder)" % LOCK_NAME)
    args = parser.parse_args(argv)

    if args.command == "lookup":
        if args.target.startswith(("http://", "https://")):
            found = call(args.api, "/v1/server?" + urllib.parse.urlencode({"url": clean_url(args.target)[0]}))
        else:
            found = call(args.api, "/v1/skill?" + urllib.parse.urlencode({"subject": args.target}))
        if found is None:
            print("Not in the record.")
            return 1
        print(json.dumps(found, indent=1, ensure_ascii=False))
        return 0

    base = os.path.abspath(args.target)
    if not os.path.isdir(base):
        print("treecreeper: %s is not a folder" % args.target, file=sys.stderr)
        return 2
    lock_path = args.lock or os.path.join(base, LOCK_NAME)
    skills, servers = gather(base, args.user)
    rows, record = ask(args.api, skills, servers)
    rules = load_rules()
    if rules:
        add_local_findings(rules, skills, rows)
    else:
        print("treecreeper: the rules file is missing, so local files were NOT searched for risky patterns", file=sys.stderr)
        if args.github:
            print("::warning title=Treecreeper::The rules file is missing, so local files were not searched for risky patterns.")

    if args.command == "approve":
        flagged = [r for r in rows if r["status"] == "flagged"]
        approved = {r["id"]: lock_entry(r) for r in rows if r["kind"] != "local" and r["status"] != "flagged"}
        with open(lock_path, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "approved": approved}, f, indent=1, sort_keys=True)
            f.write("\n")
        accepted = [r for r in rows if r.get("local_new") and r["id"] in approved]
        for r in accepted:
            r["accepted_patterns"] = sorted({f["rule"] for f in r["local_new"]})
        stop = secrets.token_hex(16)
        if args.github:
            print("::stop-commands::%s" % stop)
        show(rows, [], record, True)
        print("\nApproved %d component(s) in %s." % (len(approved), lock_path))
        for r in accepted:
            print("Approved WITH risky patterns: skill %s: %s" % (plain(r["label"]), ", ".join(
                "%s (%s:%s)" % (f["rule"], plain(f["file"]), f["line"]) for f in r["local_new"][:6])))
        if flagged:
            print("Not approved because flagged: %s" % ", ".join(plain(r["label"]) for r in flagged))
        if args.github:
            print("::%s::" % stop, flush=True)
            github_approval(lock_path, len(approved), flagged)
        return 1 if flagged else 0

    approved = read_lock(lock_path)
    missing = apply_lock(rows, approved) if approved is not None else []
    apply_local(rows, approved)
    failing = FAIL | (STRICT if args.strict else set())
    if args.json:
        print(json.dumps({"components": rows, "no_longer_present": missing, "record": record}, indent=1, ensure_ascii=False))
    elif args.github:
        stop = secrets.token_hex(16)  # nothing printed in between can be read by the runner as a command
        print("::stop-commands::%s" % stop)
        show(rows, missing, record, approved is not None)
        print("::%s::" % stop, flush=True)
        github_report(rows, missing, record, failing, approved is not None)
    else:
        show(rows, missing, record, approved is not None)
    return 1 if any(r["status"] in failing for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
