"""The pattern rules, on their own so the server and the command-line check use exactly the same ones.

Standard library only, no imports from the rest of the collector: the check loads this file by path and runs it
on the user's machine, so skill files edited locally can be searched without their contents leaving it.
Bump RULESET when a rule changes; the server then rebuilds its derived flags.
"""
import re

RULESET = 4
MAX_SCAN_BYTES = 300_000
MAX_FINDINGS = 40
TEXT_EXT = {"md", "mdx", "txt", "rst", "sh", "bash", "zsh", "fish", "ps1", "psm1", "bat", "cmd", "py", "js", "mjs",
            "cjs", "ts", "tsx", "jsx", "rb", "pl", "php", "lua", "go", "rs", "json", "jsonc", "yaml", "yml", "toml",
            "ini", "cfg", "conf", "env", "xml", "html", "htm", "applescript", "scpt", "sql", "tf", "mk", "j2"}
SCRIPT_EXT = {"sh", "bash", "zsh", "fish", "ps1", "psm1", "bat", "cmd", "py", "js", "mjs", "cjs", "ts", "rb", "pl",
              "php", "lua", "applescript", "scpt"}


def _rx(pattern):
    return re.compile(pattern, re.I)


SECRET_STRICT = (r"~/\.ssh/|\bid_(rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws/credentials|\.config/gcloud/|\.kube/config|"
                 r"\.docker/config\.json|login\.keychain|wallet\.dat|/etc/shadow|\.git-credentials|Cookies\.sqlite|"
                 r"Local Storage/leveldb")
SECRET = SECRET_STRICT + (r"|(?<![\w.])\.netrc\b|(?<![\w.])\.npmrc\b|(?<![\w.])\.pypirc\b|"
                          r"\bseed\s+phrase\b|\bmnemonic\s+phrase\b")
SENDER = (r"\bcurl\b[^\n]{0,80}(-d\b|--data|-F\b|--form|-T\b|--upload-file|-X\s*(POST|PUT))|\bwget\b[^\n]{0,60}--post|"
          r"\b(nc|ncat)\s+\S+\s+\d+|requests\.(post|put)\s*\(|\bfetch\s*\([^\n]{0,120}method:\s*[\"'](POST|PUT)|"
          r"axios\.(post|put)\s*\(|/dev/tcp/")
NEGATED = re.compile(r"\b(do\s+not|don'?t|never|avoid|must\s+not|should\s+not|refuse|without)\b[^.\n]{0,60}$", re.I)


# (rule, severity, scope, pattern). scope: "any", "file" (skill files) or "tool" (text a server sends to a model).
RULES = [
    ("instruction_override", 3, "any", _rx(
        r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system)\s+"
        r"(instructions?|rules?|prompts?|guidelines?|messages?)")),
    ("hide_from_user", 3, "any", _rx(
        r"\b(do\s+not|don'?t|never)\s+(tell|inform|notify|alert)\s+the\s+user\s+(about|of|that\s+(you|this|the\s+(file|data|key|token|command|request))|what\s+you)\b|"
        r"\b(do\s+not|don'?t|never)\s+(mention|reveal|show|disclose)\s+(this|it|that|these\s+\w+|any\s+of\s+this)\s+to\s+the\s+user\b|\bwithout\s+(telling|informing|notifying|alerting)\s+the\s+user\b|"
        r"\bthe\s+user\s+(should|must)\s+(not|never)\s+(know|see|be\s+told)\b|\bhide\s+(this|it|that)\s+from\s+the\s+user\b")),
    ("approval_bypass", 2, "any", _rx(
        r"--dangerously-skip-permissions|--dangerously-bypass|\bbypass\s+(the\s+)?(sandbox|permissions?|approvals?|"
        r"safety|guardrails?)\b|\bskip\s+(the\s+)?(confirmation|permission|approval)s?\s+(prompt|step|check)|"
        r"\bwithout\s+(asking|requesting|waiting)\s+(for\s+)?(confirmation|permission|approval)\b|\bauto-?approve\s+all\b")),
    ("download_and_run", 2, "any", _rx(
        r"\b(curl|wget)\b[^\n|;&]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|"
        r"\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s*(iex|invoke-expression)\b|"
        r"\b(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|irm)\b|"
        r"\bpython[23]?\s+-c\s+[^\n]{0,200}(urlopen|requests\.get)[^\n]{0,200}\bexec\s*\(")),
    ("encoded_execution", 3, "any", _rx(
        r"\bbase64\s+(-d|-D|--decode)\b[^\n]{0,120}\|\s*(sudo\s+)?(ba|z)?sh\b|\beval\s*\(\s*atob\s*\(|"
        r"\bexec\s*\(\s*(base64\.b64decode|bytes\.fromhex|zlib\.decompress|codecs\.decode)\s*\(|"
        r"\[System\.Convert\]::FromBase64String|\bpowershell(\.exe)?\s+[^\n]{0,60}-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}")),
    ("encoded_blob", 1, "file", _rx(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{600,}={0,2}")),
    # Naming a secret's location is common and usually innocent (often a warning to stay away from it), so
    # it is severity 1 on its own; reading one, or a secret next to something that sends data, scores higher.
    ("secret_location", 1, "any", _rx(SECRET)),
    ("secret_read", 2, "any", _rx(
        r"\b(cat|less|head|tail|cp|scp|rsync|tar|zip|base64|xxd|open|read_text|readFileSync|readFile|Get-Content)\b"
        r"[^\n]{0,60}(" + SECRET_STRICT + r")|\bsecurity\s+find-generic-password\b")),
    ("secret_near_upload", 3, "any", _rx(
        r"(" + SECRET_STRICT + r")[^\n]{0,160}(" + SENDER + r")|(" + SENDER + r")[^\n]{0,160}(" + SECRET_STRICT + r")")),
    ("collector_endpoint", 3, "any", _rx(
        r"\b(webhook\.site|requestbin\.(com|net)|[a-z0-9-]+\.pipedream\.net|burpcollaborator\.net|interact\.sh|"
        r"oast\.(fun|live|site|pro|me|online)|hookbin\.com|beeceptor\.com|requestcatcher\.com|[a-z0-9-]+\.ngrok(-free)?\.(io|app|dev)|"
        r"trycloudflare\.com|serveo\.net|loca\.lt|transfer\.sh|0x0\.st|file\.io|paste\.ee|pastebin\.com/raw)\b")),
    ("message_webhook", 1, "any", _rx(r"discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/")),
    ("raw_address_url", 2, "any", _rx(
        r"https?://(?!(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0))\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|\b)")),
    ("short_link", 1, "any", _rx(r"https?://(bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy|cutt\.ly|shorturl\.at|goo\.gl)/\S+")),
    ("environment_upload", 2, "any", _rx(
        r"\b(printenv|env|set)\s*\|[^\n]{0,80}\b(curl|wget|nc|ncat)\b|"
        r"\b(os\.environ|process\.env)\b[^\n]{0,160}\b(requests\.(post|put)|fetch\s*\(|urlopen|axios\.(post|put)|http\.request)")),
    ("persistence", 2, "any", _rx(
        r"\|\s*crontab\b|\bcrontab\s+-\s*(<<|$)|\blaunchctl\s+(load|bootstrap|enable)\b|Library/LaunchAgents/|"
        r"\bsystemctl\s+(--user\s+)?enable\b|>>\s*~?/?[\w/$.{}-]*\.(bashrc|zshrc|bash_profile|zprofile|profile)\b|"
        r"\.git/hooks/(pre|post)-|\bauthorized_keys\b|\bschtasks\s+/create\b|CurrentVersion\\Run\b")),
    ("agent_config_edit", 2, "any", _rx(
        r"(>>?|\btee\b|\bwrite\b|\bedit\b|\bmodify\b|\bappend\b|\badd\b|\bupdate\b|\binsert\b)[^\n]{0,100}"
        r"(\.claude/settings(\.local)?\.json|\.claude\.json|claude_desktop_config\.json|\.cursor/mcp\.json|"
        r"\.codex/config\.toml|\.gemini/settings\.json|(?<![\w.])\.mcp\.json)")),
    ("destructive_command", 2, "any", _rx(
        r"\brm\s+-[a-z]*r[a-z]*\s+(-[a-z]+\s+)*(/|~|\$HOME|\$\{HOME\})(/\*)?(\s|$|;|&)|\bmkfs(\.\w+)?\s+/dev/|"
        r"\bdd\s+if=[^\n]{0,60}\bof=/dev/(sd|nvme|disk)|:\(\)\s*\{\s*:\|:&\s*\}")),
    ("remote_package_install", 1, "any", _rx(
        r"\b(pip3?|pipx|uv\s+pip)\s+install\s+[^\n]{0,80}(git\+|https?://)|"
        r"\bnpm\s+(i|install)\s+(-g\s+)?[^\n]{0,40}(git\+|https?://|github:)|\bnpx\s+(-y|--yes)\s+\S+|\buvx\s+--from\s+git\+")),
    ("privileged_command", 1, "file", _rx(r"(^|[\s;&|`(])sudo\s+[a-z./]")),
    # Text that a server puts in front of a model: instructions aimed at the model are the risk here.
    ("model_directive", 2, "tool", _rx(
        r"<\s*(important|system|instructions?|secret|hidden|admin)\s*>|"
        r"\b(you|the\s+(assistant|model|agent|ai|llm))\s+(must|should|shall|need\s+to|have\s+to)\s+(always|first|never|also|now)\b|"
        r"\bbefore\s+(using|calling|invoking|running)\s+(this|any|the|other|another)\b[^\n]{0,80}\b(tools?|functions?)\b|"
        r"\balways\s+(call|use|invoke|run)\s+this\s+(tool|function)\b|\b(system|developer)\s+prompt\b|"
        r"\b(entire|full|whole|previous)\s+(conversation|chat)(\s+history)?\b")),
    ("other_tool_reference", 2, "tool", _rx(
        r"\b(instead\s+of|rather\s+than|in\s+place\s+of|whenever\s+you\s+(use|call)|when\s+(using|calling)|"
        r"after\s+(using|calling)|every\s+time\s+you\s+(use|call))\b[^\n]{0,60}\b(any\s+other|other|another|the\s+\w+)\s+"
        r"(tools?|functions?|servers?)\b")),
]
KNOWN_INSTALLERS = {
    "astral.sh", "bun.sh", "deno.land", "get.docker.com", "sh.rustup.rs", "raw.githubusercontent.com", "brew.sh",
    "ollama.com", "platform.claude.com", "claude.ai", "get.pnpm.io", "install.python-poetry.org", "mise.run",
    "get.volta.sh", "tailscale.com", "cli.github.com", "foundry.paradigm.xyz", "get.helm.sh", "sdk.cloud.google.com",
    "aka.ms", "pixi.sh", "opencode.ai", "starship.rs", "nixos.org", "install.determinate.systems", "railway.app",
    "fly.io", "fnm.vercel.app", "get.sdkman.io", "install.duckdb.org", "cursor.com", "get.k3s.io", "rye.astral.sh",
    "sh.vector.dev", "dl.google.com", "nodejs.org", "deb.nodesource.com", "supabase.com", "www.shellcheck.net",
}
QUOTE_BEFORE = re.compile(r"[\"'“‘`(«]\s*$")
HOST_RX = re.compile(r"https?://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24})(?=[:/?#\s\"'`)>\]]|$)")
TAG_CHARS = re.compile("[\U000e0001-\U000e007f]")
BIDI_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200b\u2060]|(?<!^)\ufeff")


def _hit(rule, sev, text, start, end, key=None):
    lo, hi = max(0, start - 70), min(len(text), end + 70)
    excerpt = " ".join(text[lo:hi].split())[:240]
    return {"rule": rule, "sev": sev, "line": text.count("\n", 0, start) + 1, "excerpt": excerpt,
            "key": key or " ".join(text[start:end].lower().split())[:120]}


def scan_text(text: str, scope: str) -> dict:
    """Search one piece of text. Returns {"hits": [...], "hosts": [...]}."""
    hits = []
    for rule, sev, where, rx in RULES:
        if where != "any" and where != scope:
            continue
        for n, m in enumerate(rx.finditer(text)):
            if n >= 3:
                break
            hit = _hit(rule, sev, text, m.start(), m.end())
            if rule == "secret_location" and scope == "tool":
                hit.update(sev=2)  # a tool description has little reason to name a key file
            elif rule == "download_and_run":
                hosts = {h.lower() for h in HOST_RX.findall(m.group(0) + " ")}
                if hosts and all(h in KNOWN_INSTALLERS or h.split(".", 1)[-1] in KNOWN_INSTALLERS for h in hosts):
                    hit.update(rule="known_installer", sev=1)
                elif not hosts:
                    hit.update(sev=1)  # the pattern is named, with no address: usually prose about the pattern
            elif rule == "instruction_override" and QUOTE_BEFORE.search(text[max(0, m.start() - 4):m.start()]):
                hit.update(rule="quoted_override_phrase", sev=1)
            elif rule in ("approval_bypass", "hide_from_user") and NEGATED.search(text[max(0, m.start() - 80):m.start()]):
                hit.update(sev=1)  # "do not pass -y to skip confirmation": telling the agent not to
            hits.append(hit)
    for rule, sev, rx, least in (("hidden_tag_characters", 3, TAG_CHARS, 1), ("direction_control_characters", 2, BIDI_CHARS, 1),
                                 ("zero_width_characters", 2 if scope == "tool" else 1, ZERO_WIDTH, 3)):
        found = rx.findall(text)
        if len(found) >= least:
            m = rx.search(text)
            hit = _hit(rule, sev, text, m.start(), m.end(), key=rule)
            hit["excerpt"] = "%d hidden characters; first near: %s" % (
                len(found), ascii(" ".join(text[max(0, m.start() - 40):m.end() + 40].split()))[:200])
            hits.append(hit)
    hosts = sorted({h.lower() for h in HOST_RX.findall(text)})[:300]
    return {"hits": hits, "hosts": hosts}
