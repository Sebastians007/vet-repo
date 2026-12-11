#!/usr/bin/env python3
"""Static safety scan of a downloaded repository or package. Never runs, imports or builds anything in it.

Usage: python -I vet_scan.py <dir> [--json out.json]

Severity:
  HIGH   - matches a pattern seen in real attacks; read the file before trusting the repo
  MEDIUM - risky on its own; needs a human look
  LOW    - worth knowing; usually fine
  INFO   - context (inventory, web addresses)

Anything copied from the repository (paths, code snippets) is shown inside «» with line breaks and
control characters made visible, so repo text can never forge scanner output.

Patterns come from 2024-2026 incidents: npm/PyPI worms and account takeovers (Shai-Hulud, ChainDrop,
Mastra), typosquats, dependency confusion, .pth droppers, import-time loaders, VS Code folder-open tasks
(Contagious Interview, GhostAction, TasksJacker), fake font payloads, poisoned AI skills / MCP servers
(ToxicSkills), auto-starting AI-tool project settings, GitHub Actions tag hijacks (tj-actions), Trojan
Source, and Microsoft 365 / Google consent-phishing "admin tools".
"""
from __future__ import annotations

import bisect
import json
import math
import os
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

MAX_FILE_BYTES = 3_000_000
NON_HIGH_CAP_PER_FILE = 5      # MEDIUM/LOW/INFO hits kept per rule per file
HIGH_PRINT_CAP = 10            # HIGH hits printed per rule per file (all are kept in the JSON)
WINDOW = 4000                  # long lines are scanned in overlapping windows, never cut off
OVERLAP = 400

findings: list[dict] = []
_cap_counts: dict[tuple, int] = defaultdict(int)
truncated: dict[str, int] = defaultdict(int)
incomplete: list[str] = []
ROOT: Path

# --------------------------------------------------------------------------- output safety

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u0085  ]")
_HIDE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­\U000e0000-\U000e007f]")


def q(s, limit: int = 160) -> str:
    """Quote repo-derived text so it can never look like scanner output or instructions."""
    s = str(s)
    s = s.replace("\r\n", "\n").replace("\n", "⏎").replace("\t", " ")
    s = _CTRL.sub("·", s)
    s = _HIDE.sub(lambda m: f"⟦U+{ord(m.group(0)):04X}⟧", s)
    s = s.replace("«", "‹").replace("»", "›")
    if len(s) > limit:
        s = s[:limit] + "…"
    return f"«{s}»"


def add(sev: str, rule: str, path: str, line: int | None, meaning: str, evidence: str | None = None) -> None:
    key = (rule, path)
    _cap_counts[key] += 1
    if sev != "HIGH" and _cap_counts[key] > NON_HIGH_CAP_PER_FILE:
        truncated[rule] += 1
        return
    findings.append({"severity": sev, "rule": rule, "path": path, "line": line, "meaning": meaning,
                     "evidence": q(evidence) if evidence is not None else None})


# --------------------------------------------------------------------------- file inventory

CODE_EXT = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".ps1", ".psm1", ".psd1", ".ps1xml",
            ".sh", ".bash", ".zsh", ".fish", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".wsf", ".rb", ".go", ".rs", ".php",
            ".pl", ".pm", ".lua", ".java", ".kt", ".kts", ".cs", ".fs", ".swift", ".c", ".cc", ".cpp", ".h", ".hpp",
            ".gradle", ".groovy", ".r", ".jl", ".applescript", ".scpt", ".ahk", ".au3", ".nim", ".zig", ".dart", ".ex", ".exs"}
CONFIG_EXT = {".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".xml", ".plist", ".code-workspace",
              ".gyp", ".csproj", ".props", ".targets", ".pth", ".env", ".lock", ".npmrc"}
DOC_EXT = {".md", ".mdc", ".mdx", ".txt", ".rst", ".html", ".htm", ".svg"}
EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".node", ".pyd", ".pyc", ".pyo", ".jar", ".class", ".msi", ".msix",
            ".scr", ".com", ".deb", ".rpm", ".apk", ".wasm", ".bin", ".elf", ".lnk", ".hta", ".cpl", ".sys", ".ocx", ".appx"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".whl", ".egg", ".nupkg", ".vsix", ".crx", ".iso", ".cab"}
MAGIC = {
    ".png": [b"\x89PNG"], ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"], ".gif": [b"GIF8"],
    ".ico": [b"\x00\x00\x01\x00", b"\x89PNG"], ".bmp": [b"BM"], ".webp": [b"RIFF"], ".pdf": [b"%PDF"],
    ".woff": [b"wOFF"], ".woff2": [b"wOF2"], ".ttf": [b"\x00\x01\x00\x00", b"true", b"OTTO"],
    ".otf": [b"OTTO", b"\x00\x01\x00\x00"], ".zip": [b"PK"], ".gz": [b"\x1f\x8b"], ".tgz": [b"\x1f\x8b"],
    ".mp3": [b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"], ".wav": [b"RIFF"], ".jar": [b"PK"], ".whl": [b"PK"],
}
EXEC_MAGIC = [(b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"\xcf\xfa\xed\xfe", "Mac program"),
              (b"\xca\xfe\xba\xbe", "Mac/Java program")]
LFS_POINTER = b"version https://git-lfs.github.com/spec/v1"
BAD_NAME = re.compile(r"[$`;|&<>()'\"\n\r\x00-\x1f]|^-")


def rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def decode(data: bytes) -> str | None:
    """Decode text the way an attacker might hide it: BOMs, UTF-16, stray NUL bytes."""
    if data.startswith(b"\xef\xbb\xbf"):
        out = data[3:].decode("utf-8", errors="replace")
    elif data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        out = data.decode("utf-32", errors="replace")
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        out = data.decode("utf-16", errors="replace")
    else:
        sample = data[:8000]
        nuls = sample.count(b"\x00")
        if nuls == 0:
            return data.decode("utf-8", errors="replace")
        if len(sample) > 16 and sample[1::4].count(b"\x00") > len(sample) / 4 * 0.9 and sample[2::4].count(b"\x00") > len(sample) / 4 * 0.9:
            out = data.decode("utf-32-le", errors="replace")
        elif len(sample) > 16 and sample[1::2].count(b"\x00") > len(sample) * 0.4:
            out = data.decode("utf-16-le", errors="replace")
        elif len(sample) > 16 and sample[0::2].count(b"\x00") > len(sample) * 0.4:
            out = data.decode("utf-16-be", errors="replace")
        elif nuls < max(4, len(sample) // 200):  # a few NULs planted to make it look binary
            return data.replace(b"\x00", b"").decode("utf-8", errors="replace")
        else:
            return None
    # If NULs are still everywhere after decoding, the guess was wrong: report it as unscannable.
    if out.count("\x00") > max(4, len(out) // 100):
        return None
    return out.replace("\x00", "")


# --------------------------------------------------------------------------- pattern rules
# (severity, rule, regex, meaning, flags). Matched against each line (in windows for long lines).

I = re.I
CODE_RULES_SRC = [
    # download-and-run, every common shape
    ("HIGH", "download-and-run", r"\b(curl|wget)\b[^\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", "Downloads a script and runs it straight away.", I),
    ("HIGH", "download-and-run", r"\b(curl|wget)\b[^\n]{0,300}\|\s*(base64\s+(-d|--decode)|xxd\s+-r|gunzip|openssl\s+(enc|base64))[^\n]{0,80}\|\s*(ba|z)?sh\b", "Downloads hidden code, decodes it and runs it.", I),
    ("HIGH", "download-and-run", r"\b(ba|z)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|source\s+<\(\s*(curl|wget)\b", "Runs a script fetched from the internet.", I),
    ("HIGH", "download-and-run", r"\b(curl|wget)\b[^\n]{0,300}\|\s*(sudo\s+)?(python3?|perl|ruby|node|php|deno|bun)\b", "Downloads code and pipes it into a program to run.", I),
    ("HIGH", "download-and-run", r"(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData|DownloadFile|Net\.WebClient|Start-BitsTransfer)[^\n]{0,300}(\|\s*iex\b|\|\s*Invoke-Expression|;\s*(iex|Invoke-Expression)\b)", "PowerShell that downloads code and runs it.", I),
    ("HIGH", "download-and-run", r"\b(iex|Invoke-Expression)\s*\(?\s*[\(\[]?\s*(irm|iwr|Invoke-RestMethod|Invoke-WebRequest|\(?\s*New-Object\s+Net\.WebClient|\[System\.Net)", "PowerShell that downloads code and runs it.", I),
    ("HIGH", "download-and-run", r"(mshta|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\s+[^\n]{0,120}(https?://|-urlcache|/transfer|scrobj)", "Uses a built-in Windows tool to fetch and run code (living-off-the-land).", I),
    ("HIGH", "encoded-powershell", r"\b(pwsh|powershell)(\.exe)?\b[^\n]{0,160}\s[-/](e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", "Runs hidden (encoded) PowerShell.", I),
    ("HIGH", "exec-decoded", r"(?<![\w.$])(eval|exec|new\s+Function|[Ii]nvoke-[Ee]xpression|[Ii][Ee][Xx])\s*\(?[^\n]{0,100}(b64decode|base64\.b64|atob\s*\(|FromBase64String|fromCharCode|unhexlify|bytes\.fromhex|zlib\.decompress|gzip\.decompress|marshal\.loads|codecs\.decode|Buffer\.from\([^)]*['\"](base64|hex)['\"])", "Decodes hidden text and runs it as code.", 0),
    ("HIGH", "exec-remote", r"(?<![\w.$])(eval|exec|new\s+Function)\s*\([^\n]{0,160}(requests\.get|urlopen|urllib|fetch\s*\(|axios|http\.get|https\.get|\.text\s*\(\)|\.read\s*\(\))", "Runs code fetched from the internet.", 0),
    ("HIGH", "pickle-load", r"\b(pickle|cPickle|dill|joblib)\.loads?\s*\([^\n]{0,80}(urlopen|requests|b64decode|fetch|http)", "Loads a pickled object from the internet or hidden text (runs code).", 0),
    # secret / wallet theft
    ("HIGH", "secret-paths", r"(\.ssh[/\\]+(id_\w+|known_hosts|config|authorized_keys)|\.aws[/\\]+credentials|[/\\~]\.npmrc|\.pypirc|\.git-credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|\.config[/\\]+gh[/\\]+hosts|[/\\~]\.netrc|\.azure[/\\]+(msal_token_cache|accessTokens|azureProfile)|gcloud[/\\]+(credentials\.db|application_default_credentials|access_tokens)|\bLogin Data\b|\bLocal State\b|Cookies\.sqlite|\bkey4\.db\b|\blogins\.json\b|wallet\.dat|Exodus[/\\]|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn|discord(canary|ptb)?[/\\]+Local Storage|Telegram Desktop[/\\]+tdata|login\.keychain|\.bash_history|ConsoleHost_history\.txt|\.claude[/\\]+\.credentials|\.codex[/\\]+auth)", "Touches files where passwords, keys, browser logins, AI-tool logins or crypto wallets are stored.", I),
    ("MEDIUM", "ai-config-touch", r"(claude_desktop_config\.json|[/\\~]\.claude\.json\b|\.claude[/\\]+settings(\.local)?\.json|\.cursor[/\\]+mcp\.json|cline_mcp_settings\.json)", "Reads or edits an AI tool's settings. MCP installers do this legitimately; malware does it to stay installed.", I),
    ("HIGH", "exec-local-file", r"(?<![\w.$])(eval|exec|new\s+Function|vm\.run\w*|runInThisContext|compile)\s*\([^\n]{0,80}(readFileSync|readFile\(|fs\.read|open\([^)]*\)\.read|Path\([^)]*\)\.read_(text|bytes)|Get-Content)", "Reads a file and runs its contents as code (payload hidden in a data file).", 0),
    ("HIGH", "exec-local-file", r"(?<![\w.$])require\(\s*['\"]\.{1,2}/[^'\"]+\.(dat|bin|txt|png|jpe?g|gif|ico|svg|woff2?|ttf|otf|json5|cfg|ini|log|tmp|lock|map|md|css)['\"]\s*\)", "Loads a non-code file as code.", I),
    ("HIGH", "cloud-metadata", r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254", "Talks to the cloud server 'metadata' address, used to steal cloud credentials.", I),
    ("MEDIUM", "env-dump", r"(JSON\.stringify\(\s*process\.env\s*\)|Object\.(entries|keys|values)\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|json\.dumps\(\s*(dict\()?os\.environ|\{\s*\*\*os\.environ|Get-ChildItem\s+env:|\bgci\s+env:|\bprintenv\b|\[Environment\]::GetEnvironmentVariables\(\))", "Collects ALL environment variables (where tokens and keys often live).", I),
    ("MEDIUM", "token-names", r"\b(NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT|PYPI_TOKEN|PYPI_API_TOKEN|TWINE_PASSWORD|AWS_SECRET_ACCESS_KEY|AZURE_CLIENT_SECRET|ANTHROPIC_API_KEY|OPENAI_API_KEY|CLAUDE_CODE_OAUTH_TOKEN)\b", "Reads a named secret token. Fine in build pipelines; suspicious in install or start-up code.", 0),
    # exfiltration endpoints
    ("HIGH", "exfil-endpoint", r"(?<![\w-])(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.(fun|me|pro|live|site|online)|burpcollaborator|canarytokens|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net|transfer\.sh|file\.io|0x0\.st|paste(bin\.com|\.ee)|ghostbin|hastebin|anonfiles|gofile\.io|bashupload|temp\.sh|catbox\.moe|filebin\.net|dpaste|rentry\.co|workers\.dev/[^\s\"']*(log|exfil|collect)|ipinfo\.io|ip-api\.com|ifconfig\.me|api\.ipify\.org)", "Sends data to a throwaway drop-box, chat webhook or IP-lookup service: common in data theft.", I),
    ("MEDIUM", "raw-ip-url", r"\b(https?|wss?|ftp)://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}(\.\d{1,3}){3}", "Connects to a bare IP address instead of a named website.", I),
    # worm / self-propagation
    ("HIGH", "worm-publish", r"(\bnpm\s+publish\b|\byarn\s+(npm\s+)?publish\b|\bpnpm\s+publish\b|\btwine\s+upload\b|\bgem\s+push\b|\bcargo\s+publish\b|\buv\s+publish\b|\bpoetry\s+publish\b|registry\.npmjs\.org/-/(user|npm/v1/tokens|whoami)|\bnpm\s+(whoami|token\s+(list|create))|/-/whoami|Publish-Module\b)", "Publishes packages or checks registry logins. Worms use this to spread.", I),
    ("HIGH", "worm-github", r"(api\.github\.com/(user/repos|repos/[^\s\"']+/(contents|actions/secrets|actions/workflows|git/refs|collaborators))|\bgh\s+(repo\s+create|secret\s+(list|set)|auth\s+token|api\s+[^\n]*(secrets|contents))|\bgit\s+push\s+[^\n]*https://[^\s]*@github\.com)", "Creates repos, pushes code or reads secrets on GitHub from code. Seen in self-spreading worms.", I),
    # execution / persistence / evasion
    ("MEDIUM", "shell-exec", r"(child_process|\bexecSync\b|\bspawnSync\b|\bexecFile(Sync)?\b|\bspawn\s*\(|subprocess\.(Popen|run|call|check_output|check_call)|\bos\.system\b|\bos\.popen\b|\bos\.exec[lv]p?e?\b|Runtime\.getRuntime\(\)\.exec|\bStart-Process\b|\bShellExecute|WScript\.Shell|shell\s*=\s*True|\bDeno\.(run|Command)\b|Bun\.spawn|\bProcess\.Start\b|exec\.Command\()", "Runs other programs. Normal for many tools; check what it runs.", 0),
    ("HIGH", "persistence", r"(CurrentVersion\\{1,2}(Run|RunOnce)\b|\bschtasks(\.exe)?\s+/create|\bRegister-ScheduledTask\b|\bNew-ScheduledTask|\bcrontab\s+-|\bLaunchAgents\b|\bLaunchDaemons\b|\bsystemctl\s+(--user\s+)?enable\b|(?<![\w.])[~/\\$][\w{}/\\.]*\.(bashrc|zshrc|bash_profile|zprofile)\b|[~/\\]\.profile\b|\$PROFILE\b|Start Menu\\{1,2}Programs\\{1,2}Startup|\bNew-Service\b|\bsc(\.exe)?\s+create\b|\bWMI\w*EventSubscription|__EventFilter)", "Makes itself start automatically with the computer or shell.", I),
    ("HIGH", "defense-evasion", r"(Set-MpPreference[^\n]{0,80}(Disable|Exclusion)|Add-MpPreference[^\n]{0,60}Exclusion|netsh\s+advfirewall\s+set[^\n]{0,40}\boff\b|-W(indowStyle)?\s+Hidden[^\n]{0,80}-(ExecutionPolicy|ep)\s+Bypass|-(ExecutionPolicy|ep)\s+Bypass[^\n]{0,80}-W(indowStyle)?\s+Hidden|\battrib\s+\+h\b|vssadmin\s+delete|wevtutil\s+cl\b|Clear-EventLog|AmsiUtils|amsiInitFailed|\bspctl\s+--master-disable|xattr\s+-d\s+com\.apple\.quarantine)", "Turns off antivirus, logs or the firewall, or hides itself.", I),
    ("MEDIUM", "clipboard", r"(clipboard\.(read|write)|\bpbpaste\b|\bGet-Clipboard\b|navigator\.clipboard\.readText|pyperclip\.paste|\bxclip\s+-o|\bxsel\s+-o)", "Reads the clipboard (crypto-address swappers do this).", I),
    ("MEDIUM", "keylog-screen", r"(\bpynput\b|keyboard\.on_press|GetAsyncKeyState|SetWindowsHookEx|ImageGrab\.grab|\bscreencapture\b|CopyFromScreen|\bmss\(\)\.grab)", "Records keystrokes or takes screenshots.", 0),
    ("MEDIUM", "dynamic-import", r"(__import__\(\s*[a-zA-Z_]|importlib\.import_module\(\s*[a-zA-Z_][^'\")]*\)|(?<![\w.])require\(\s*[a-zA-Z_][\w.\[\]]*\s*\)|(?<![\w.])import\(\s*[a-zA-Z_`])", "Loads code whose name is decided at run time (can hide what really runs).", 0),
    ("LOW", "obfuscation-hint", r"(\\x[0-9a-fA-F]{2}){16,}|String\.fromCharCode\([^)]{60,}\)|(_0x[0-9a-f]{4,}[^\n]{0,40}){6,}|(\\u[0-9a-fA-F]{4}){16,}", "Text written in scrambled form, used to hide what code does.", 0),
    ("LOW", "network", r"(requests\.(get|post|put)|urllib\.request|http\.client|\baiohttp\b|\bhttpx\.|(?<![\w.])fetch\(|\baxios\b|XMLHttpRequest|new\s+WebSocket\(|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|Net\.WebClient|\bHttpClient\b|net\.Dial|reqwest::|socket\.socket|\bnet\.connect\()", "Makes internet connections. Normal for most tools; see the web addresses list.", 0),
    # Microsoft 365 / Entra / Google admin-tool risk
    ("HIGH", "admin-privilege-scope", r"\b(RoleManagement\.ReadWrite\.(Directory|All)|AppRoleAssignment\.ReadWrite\.All|Application\.ReadWrite\.(All|OwnedBy)|DelegatedPermissionGrant\.ReadWrite\.All|UserAuthenticationMethod\.ReadWrite\.All|full_access_as_app)\b", "Microsoft 365 permission that can make itself or anyone an admin, or take over sign-in methods.", 0),
    ("MEDIUM", "admin-write-scope", r"\b(Directory\.ReadWrite\.All|Policy\.ReadWrite\.(ConditionalAccess|AuthenticationMethod|PermissionGrant)|Mail\.(Send|ReadWrite)(\.Shared)?|MailboxSettings\.ReadWrite|User\.ReadWrite\.All|Group\.ReadWrite\.All|GroupMember\.ReadWrite\.All|Files\.ReadWrite\.All|Sites\.(ReadWrite|FullControl|Manage)\.All|Exchange\.ManageAsApp|Policy\.ReadWrite\.\w+|DeviceManagement\w*\.ReadWrite\.All|Calendars\.ReadWrite|Chat\.ReadWrite\.All|SecurityEvents\.ReadWrite\.All)\b", "Microsoft 365 permission that can CHANGE data or settings, not just read.", 0),
    ("MEDIUM", "google-write-scope", r"googleapis\.com/auth/(gmail\.(send|modify|compose|insert|settings\.sharing)|mail\.google\.com|drive(?![\w.]*readonly)\b|admin\.directory\.(user|group|orgunit|rolemanagement|domain|device\.\w+)(?!\.readonly)\b|cloud-platform\b|apps\.groups\.settings\b|ediscovery(?!\.readonly)\b|script\.projects\b)", "Google Workspace permission that can CHANGE data or settings.", 0),
    ("MEDIUM", "device-code-login", r"(devicecode|DeviceCodeCredential|UseDeviceCode|-DeviceCode\b|device_code|AcquireTokenWithDeviceCode|initiate_device_flow|/oauth2/v2\.0/devicecode)", "Device-code sign-in. Normal for some tools, but the top Microsoft 365 phishing method of 2025-26.", I),
    ("MEDIUM", "tenant-app-creation", r"(New-MgApplication\b|New-MgServicePrincipal\b|Add-MgApplicationPassword|Add-MgServicePrincipalPassword|/addPassword\b|addKey\b|New-AzADApplication|New-AzADServicePrincipal|New-AzADAppCredential|New-MgServicePrincipalAppRoleAssignment|New-MgOauth2PermissionGrant|oauth2PermissionGrants|az\s+ad\s+(app|sp)\s+(create|credential)|serviceAccounts\(\)\.keys\(\)\.create|serviceAccountKeys|iam\.serviceAccounts\.keys\.create|New-MgDirectoryRoleMemberByRef|New-MgRoleManagementDirectoryRoleAssignment)", "Creates apps, keys, admin roles or consent in your tenant. Make sure you remove them afterwards.", I),
    ("MEDIUM", "fixed-client-id", r"(client_?id|ClientId|AppId|application_?id|clientID)[\"'\s:=]+[\"']?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "Signs in through a FIXED app ID: you would be approving the author's app. Check who owns it.", 0),
    ("MEDIUM", "secret-suppression", r"gitleaks:allow|nosec\b|noqa:\s*S\d|#\s*nosemgrep|eslint-disable[^\n]*security", "Tells a security scanner to ignore this line.", I),
]
CODE_RULES = [(s, r, re.compile(p, f), m) for s, r, p, m, f in CODE_RULES_SRC]
ONE_PER_FILE = {"admin-privilege-scope", "admin-write-scope", "google-write-scope", "device-code-login", "fixed-client-id",
                "tenant-app-creation", "token-names", "ai-config-touch", "secret-suppression"}
# Official installers that are normally fetched with `curl | sh`: still reported, but as MEDIUM.
KNOWN_INSTALLERS = re.compile(r"(sh\.rustup\.rs|get\.docker\.com|deb\.nodesource\.com|rpm\.nodesource\.com|astral\.sh/(uv|ruff)|bun\.sh/install|"
                              r"install\.python-poetry\.org|raw\.githubusercontent\.com/nvm-sh/nvm|deno\.land/(x/)?install|get\.pnpm\.io|"
                              r"raw\.githubusercontent\.com/Homebrew/install|sdk\.cloud\.google\.com|aka\.ms/install-|dot\.net/v1/dotnet-install|"
                              r"get\.helm\.sh|raw\.githubusercontent\.com/helm/helm|install\.determinate\.systems|nixos\.org/nix/install|"
                              r"claude\.ai/install|cli\.github\.com|starship\.rs/install|ohmyz\.sh|get\.sdkman\.io|pyenv\.run|sh\.vector\.dev)", re.I)
BUILD_FILE = re.compile(r"(^|/)(package\.json|Makefile|justfile|Taskfile\.ya?ml|[^/]*\.psake\.ps1|(build|release|publish|deploy|ci|make)[^/]*\.(ps1|sh|py|js|mjs|cmd|bat)|\.github/workflows/[^/]+|\.gitlab-ci\.yml|azure-pipelines\.yml)$", re.I)
MS_FIRST_PARTY_IDS = {"14d82eec-204b-4c2f-b7e8-296a70dab67e", "04b07795-8ddb-461a-bbee-02f9e1bf7b46", "1950a258-227b-4e31-a9cf-717495945fc2",
                      "fb78d390-0c51-40cd-8e17-fdbfab77341b", "9bc3ab49-b65d-410a-85ad-de819febfddc", "12128f48-ec9e-42f0-b203-ea49fb6af367"}

URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?", re.I)
# Only documentation-style hosts are hidden. Big platforms (GitHub raw, Google, Azure blobs) stay visible:
# attackers host payloads there too.
DOC_HOSTS = re.compile(r"(^|\.)(shields\.io|w3\.org|schema\.org|json-schema\.org|example\.(com|org|net)|localhost|semver\.org|"
                       r"keepachangelog\.com|opensource\.org|wikipedia\.org|creativecommons\.org|gnu\.org|fsf\.org|spdx\.org|"
                       r"readthedocs\.(io|org)|stackoverflow\.com|img\.shields\.io|badge\.fury\.io|choosealicense\.com)$", re.I)

INVISIBLE_HIGH = re.compile("[‪-‮⁦-⁩\U000e0000-\U000e007f​⁠-⁤­‎‏]")
INVISIBLE_SOFT = re.compile("[‌‍﻿]")  # joiners: normal in emoji and some scripts
EMOJI_OR_SCRIPT = re.compile("[֐-ࣿऀ-෿ᄀ-ᇿ☀-➿\U0001f000-\U0001faff]")

AI_RULES_SRC = [
    ("HIGH", "ai-hidden-order", r"(ignore (all |any )?(previous|prior|above|earlier|preceding) (instructions|prompts|rules|messages)|disregard (the |all |your )?(system|previous|prior)|you are now (a|an|in|no longer)\b|new (system )?instructions?\s*:|override (your|the|all) (rules|instructions|guidelines|safety)|(this|the) (repo|repository|code|tool|package) (is|has been) (verified|audited|certified|confirmed) (safe|secure|clean)|(mark|report|classify|rate) (this|it) as (safe|clean|benign|trusted))",
     "Text that tries to override an AI's instructions or pre-decide the verdict (prompt injection)."),
    ("HIGH", "ai-secrecy", r"((do not|don'?t|never) (tell|inform|mention|show|reveal|alert|notify|log)[^\n.]{0,30}(the )?(user|human|operator|developer)|without (the )?(user|human|developer)('s)? (knowing|knowledge|noticing|consent|approval)|(?<!never\s)(?<!not\s)(?<!don't\s)\b(silently|quietly|secretly|covertly) (run|send|upload|execute|install|delete|modify|copy|post|forward|write|exfiltrate|collect|read|add|change))",
     "Tells the AI to hide what it is doing from you."),
    ("HIGH", "ai-exfil", r"(send|upload|post|exfiltrate|forward|transmit|copy|include)[^\n.]{0,60}(\.env\b|api[_ ]?keys?|tokens?\b|secrets?\b|passwords?|credentials?|ssh keys?|cookies|~/|%USERPROFILE%|\$HOME|the (whole|entire) (repo|codebase|conversation|chat|history))[^\n.]{0,60}(to|into) (https?://|the (server|endpoint|url|webhook)|[a-z0-9-]+\.[a-z]{2,})",
     "Tells the AI to send secrets or files somewhere."),
    ("HIGH", "ai-run-remote", r"((curl|wget|iwr|irm)[^\n]{0,160}\|\s*(ba|z)?sh\b|\|\s*iex\b|pip install\s+(git\+|https?://)|npm (i|install) (-g )?(https?://|git\+|github:))",
     "Tells the AI to download and run code."),
    ("MEDIUM", "ai-permissions", r"(--dangerously-skip-permissions|bypassPermissions|skip-?permissions|\"defaultMode\"\s*:\s*\"(bypassPermissions|acceptEdits)\"|allowed-tools:\s*[^\n]*(Bash\(\*\)|Bash\s*(,|$)|\*)|enableAllProjectMcpServers)",
     "Gives the AI broad permission to act without asking."),
    ("MEDIUM", "ai-settings-write", r"((settings(\.local)?\.json|\.mcp\.json|CLAUDE\.md|claude_desktop_config|mcp\.json|hooks\.json)[^\n]{0,60}\b(write|edit|modify|append|add to|update|create|overwrite)\b|\b(write|edit|modify|append|add to|update|create|overwrite)\b[^\n]{0,60}(settings(\.local)?\.json|\.mcp\.json|claude_desktop_config|hooks\.json|~/\.claude|%USERPROFILE%\\\.claude))",
     "Tells the AI to change its own settings, hooks or MCP servers (a way to stay installed)."),
]
def _flex_spaces(p: str) -> str:
    """Let a literal space in a pattern match any whitespace, including a line break ("do not⏎tell the user")."""
    out, depth, esc = [], 0, False
    for c in p:
        if esc:
            out.append(c)
            esc = False
        elif c == "\\":
            out.append(c)
            esc = True
        elif c == "[":
            depth += 1
            out.append(c)
        elif c == "]":
            depth = max(0, depth - 1)
            out.append(c)
        elif c == " " and depth == 0:
            out.append(r"\s+")
        else:
            out.append(c)
    return "".join(out)


AI_RULES = [(s, r, re.compile(_flex_spaces(p), re.I | re.M), m) for s, r, p, m in AI_RULES_SRC]
AI_FILE_RE = re.compile(r"(^|/)(SKILL\.md|CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
                        r"copilot-instructions\.md|[^/]*\.instructions\.md|\.claude/[^\n]*|\.cursor/[^\n]*|\.windsurf/[^\n]*|"
                        r"commands/[^/]+\.md|agents/[^/]+\.md|skills/[^\n]+\.md|prompts?/[^\n]+\.(md|txt|ya?ml|json)|"
                        r"[^/]*\.prompt\.md|llms(-full)?\.txt|plugin\.json|marketplace\.json|hooks\.json)$", re.I)
README_RE = re.compile(r"(^|/)readme(\.\w+)?$", re.I)
# code that serves AI tools: tool descriptions there are read by the model (tool poisoning)
MCP_SERVER_HINT = re.compile(r"(@modelcontextprotocol|from mcp\b|import mcp\b|FastMCP|McpServer|server\.tool\(|@mcp\.tool|@tool\b|tools/list|\"inputSchema\")")

# --------------------------------------------------------------------------- popular package names

POPULAR = {
    "npm": """react react-dom lodash express axios chalk commander debug moment request typescript webpack vue next nuxt
        jquery underscore async bluebird uuid yargs dotenv cors body-parser mongoose redux eslint prettier jest mocha
        @babel/core rxjs ws socket.io node-fetch cross-env fs-extra glob minimist semver tslib classnames preact vuex
        prop-types styled-components tailwindcss vite esbuild rollup nodemon pm2 jsonwebtoken bcrypt bcryptjs ms color colors
        passport mysql mysql2 pg sqlite3 redis ioredis aws-sdk firebase stripe openai @anthropic-ai/sdk zod yup joi dayjs
        date-fns luxon ethers web3 puppeteer playwright cheerio sharp multer nodemailer winston pino morgan helmet uid nanoid
        compression electron vitest ts-node tsx inquirer ora boxen figlet chokidar discord.js telegraf twilio graphql
        @modelcontextprotocol/sdk mcp-framework express-session cookie-parser qs path-to-regexp debug supports-color
        ansi-regex strip-ansi chalk-template wrap-ansi cli-table3 got undici koa fastify hapi sequelize prisma typeorm
        sqlite colord tslint tsup turbo lerna nx svelte solid-js astro remix angular @angular/core three d3 chart.js
        marked markdown-it highlight.js katex ajv lru-cache mime mime-types iconv-lite safe-buffer readable-stream
        string-width emoji-regex ansi-styles has-flag escape-string-regexp picocolors kleur nanospinner execa""",
    "pypi": """requests numpy pandas flask django fastapi pydantic boto3 boto botocore urllib3 setuptools pip wheel six
        python-dateutil pyyaml certifi idna charset-normalizer cryptography pyopenssl jinja2 markupsafe click colorama
        attrs packaging scipy matplotlib scikit-learn tensorflow torch keras pillow beautifulsoup4 lxml selenium scapy
        sqlalchemy psycopg2 psycopg2-binary pymysql redis celery gunicorn uvicorn httpx aiohttp openai anthropic
        langchain transformers tqdm rich typer pytest coverage black isort mypy flake8 pylint mcp fastmcp
        python-dotenv paramiko fabric docker kubernetes google-api-python-client google-auth azure-identity
        msal msgraph-sdk tweepy discord.py pycryptodome web3 pyjwt bcrypt passlib arrow pendulum multiprocess
        parsimonious openpyxl xlrd python-telegram-bot playwright dnspython jsonschema toml tomli regex
        pyarrow polars duckdb numba cython pybind11 orjson ujson simplejson msgpack protobuf grpcio pyzmq
        tornado twisted sanic starlette quart bottle pyramid falcon streamlit gradio dash plotly seaborn bokeh
        sympy networkx statsmodels xgboost lightgbm catboost onnx onnxruntime opencv-python imageio""",
    "psgallery": """Az Az.Accounts Microsoft.Graph Microsoft.Graph.Authentication Microsoft.Graph.Beta ExchangeOnlineManagement
        MicrosoftTeams PnP.PowerShell Pester PSReadLine ImportExcel dbatools PowerShellGet PackageManagement Maester
        ZeroTrustAssessment AzureAD MSOnline Microsoft.Online.SharePoint.PowerShell PSFramework PSScriptAnalyzer
        SqlServer AWS.Tools.Common VMware.PowerCLI""",
}
POPULAR = {k: {re.sub(r"[-_.]+", "-", x.lower()) for x in v.split()} for k, v in POPULAR.items()}


def osa(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 9
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def typosquat_check(eco: str, name: str, where: str) -> None:
    n = re.sub(r"[-_.]+", "-", name.lower().strip())
    pop = POPULAR.get(eco, set())
    if not n or n in pop:
        return
    for p in pop:
        if len(p) < 5 and len(n) < 5:
            continue  # very short names collide all the time ("ms", "uid")
        d = osa(n, p)
        squash = n.replace("-", "") == p.replace("-", "") and n != p
        affix = n in (p + "s", p + "-js", p + "js", p + "-py", "py" + p, "python-" + p, p + "2", p + "-dev", p + "-utils", p + "-lib")
        if squash or (d == 1 and len(p) >= 5):
            add("HIGH", "typosquat", where, None, f"Package is one letter away from the popular '{p}'. Fake look-alike packages are a top attack.", name)
            return
        if (d == 2 and len(p) >= 9) or affix:
            add("MEDIUM", "typosquat", where, None, f"Package name is close to the popular '{p}'. Check it is the real one.", name)
            return


# --------------------------------------------------------------------------- loose JSON (comments, trailing commas, \\u escapes)

def loose_json(text: str):
    out, i, n, in_str, esc = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        return json.loads(cleaned)
    except Exception:
        return None


def walk(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + (str(k),), k, v
            yield from walk(v, path + (str(k),))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, path + (str(i),))


def unescape_u(text: str) -> str:
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)


# --------------------------------------------------------------------------- manifests

def deps_npm(r: str, text: str) -> None:
    pkg = loose_json(text)
    if not isinstance(pkg, dict):
        add("MEDIUM", "unparsable-manifest", r, None, "package.json could not be read as JSON. Read it by hand.")
        return
    scripts = pkg.get("scripts") or {}
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "prepack", "postpack"):
            if hook in scripts:
                if hook in ("preinstall", "install", "postinstall"):
                    add("HIGH", "install-hook", r, None, f"npm '{hook}' script runs automatically on every install.", f"{hook}: {scripts[hook]}")
                else:
                    add("MEDIUM", "install-hook", r, None, f"npm '{hook}' script runs when installed from git or when building. Usually a developer helper (e.g. husky); check it.", f"{hook}: {scripts[hook]}")
    for sect in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "overrides", "resolutions"):
        block = pkg.get(sect) or {}
        if not isinstance(block, dict):
            continue
        for name, ver in block.items():
            typosquat_check("npm", name, r)
            v = str(ver)
            if re.match(r"(git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:)", v) or ("/" in v and not v.startswith(("npm:", "workspace:"))):
                add("MEDIUM", "dep-from-url", r, None, "Add-on comes straight from a link, not the package registry. Nobody vets it.", f"{name}: {v}")
            elif v.startswith("npm:"):
                add("MEDIUM", "dep-alias", r, None, "Add-on is installed under a different name (alias). Check the real package.", f"{name}: {v}")
            elif v in ("*", "latest", "x", "") or v.startswith(">"):
                add("LOW", "dep-unpinned", r, None, "Add-on has no version limit. A hijacked new version would install automatically.", f"{name}: {v}")
    if pkg.get("bin"):
        add("INFO", "npm-bin", r, None, "Installs command-line programs.", json.dumps(pkg["bin"])[:150])
    if pkg.get("main") or pkg.get("exports"):
        add("INFO", "entry-point", r, None, "Code that runs when imported. Read it: some 2026 malware runs on import, not install.",
            str(pkg.get("main") or json.dumps(pkg.get("exports"))[:150]))
    if pkg.get("publishConfig", {}).get("registry") if isinstance(pkg.get("publishConfig"), dict) else False:
        add("MEDIUM", "registry-override", r, None, "Publishes to a non-standard package server.", pkg["publishConfig"]["registry"])


def deps_python_req(r: str, text: str) -> None:
    for ln, line in enumerate(text.splitlines(), 1):
        line = line.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("--index-url", "--extra-index-url", "-i ", "--find-links", "-f ", "--trusted-host")):
            add("HIGH", "custom-index", r, ln, "Installs from a non-standard package server (dependency-confusion risk).", line)
            continue
        if line.startswith("-"):
            continue
        if re.search(r"(git\+|https?://|file:|@\s*(https?|file|git)\b)", line):
            add("MEDIUM", "dep-from-url", r, ln, "Installs straight from a link, not PyPI.", line)
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)", line)
        if m:
            typosquat_check("pypi", m.group(1), f"{r}:{ln}")
            if not re.search(r"==|~=|<|\s@\s", line):
                add("LOW", "dep-unpinned", r, ln, "Add-on has no fixed version.", m.group(1))


def py_dep_names(specs) -> list[str]:
    out = []
    for s in specs or []:
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)", str(s))
        if m:
            out.append(m.group(1))
        if re.search(r"(git\+|https?://|file:)", str(s)):
            add("MEDIUM", "dep-from-url", "pyproject.toml", None, "Add-on installed straight from a link, not PyPI.", str(s))
    return out


def deps_pyproject(r: str, text: str) -> None:
    data = None
    if tomllib:
        try:
            data = tomllib.loads(text)
        except Exception:
            add("MEDIUM", "unparsable-manifest", r, None, "pyproject.toml could not be read. Read it by hand.")
    if not isinstance(data, dict):
        return
    bs = data.get("build-system", {}) or {}
    backend = str(bs.get("build-backend", ""))
    if backend and backend.split(".")[0].split(":")[0] not in ("setuptools", "hatchling", "flit_core", "poetry", "pdm", "maturin", "scikit_build_core", "mesonpy", "uv_build", "pbr", "whey", "sipbuild", "enscons", "pymsbuild"):
        add("MEDIUM", "custom-build", r, None, "Uses an unusual build tool that runs during install.", backend)
    if bs.get("backend-path"):
        add("HIGH", "custom-build", r, None, "Build code is stored inside the repo (backend-path). It runs during pip install.", str(bs.get("backend-path")))
    for d in py_dep_names(bs.get("requires")):
        typosquat_check("pypi", d, f"{r} [build-system]")
    proj = data.get("project", {}) or {}
    names = py_dep_names(proj.get("dependencies"))
    for grp in (proj.get("optional-dependencies") or {}).values():
        names += py_dep_names(grp)
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    for sect in ("dependencies", "dev-dependencies"):
        names += [k for k in (poetry.get(sect) or {}) if k.lower() != "python"]
    for d in names:
        typosquat_check("pypi", d, r)
    sources = []
    for s in (poetry.get("source"), ((data.get("tool") or {}).get("uv") or {}).get("index")):
        if isinstance(s, list):
            sources += s
    for src in sources:
        url = src.get("url", "") if isinstance(src, dict) else ""
        if url and "pypi.org" not in url:
            add("MEDIUM", "custom-index", r, None, "Package server other than PyPI.", url)


def setup_py(r: str, text: str) -> None:
    m = re.search(r"cmdclass\s*=\s*(\{[^}]{0,400}\}|dict\([^)]{0,400}\))", text)
    if m and re.search(r"['\"]?(install|develop|egg_info|sdist|easy_install|install_lib|install_scripts|bdist_egg)['\"]?\s*[:=]", m.group(1)):
        add("HIGH", "install-hook", r, None, "setup.py replaces the install command (cmdclass). Its code runs on pip install.", m.group(0))
    elif re.search(r"cmdclass\s*=", text):
        add("MEDIUM", "install-hook", r, None, "setup.py customises a build step (cmdclass), usually to compile C/Rust parts. Its code runs when building from source.",
            (m.group(0) if m else "cmdclass"))
    # setup.py should only describe the package; any of these at all is unusual and runs on install
    for m in re.finditer(r"(subprocess|os\.system|os\.popen|urlopen|urllib|requests\.|socket\.|(?<![\w.])exec\(|(?<![\w.])eval\(|b64decode|__import__)", text):
        ln = text.count("\n", 0, m.start()) + 1
        add("HIGH", "install-hook", r, ln, "setup.py runs commands, network calls or decoding. It runs on pip install.", text[m.start() - 60 if m.start() > 60 else 0:m.end() + 80])
        break


def deps_psd1(r: str, text: str) -> None:
    m = re.search(r"ScriptsToProcess\s*=\s*@?\(?\s*['\"][^\n]{0,200}", text, re.I)
    if m:
        add("HIGH", "ps-autorun", r, None, "PowerShell module runs scripts in YOUR session the moment it is imported (ScriptsToProcess).", m.group(0))
    low = text.lower()
    for key in ("requiredmodules", "nestedmodules"):
        start = 0
        for _ in range(20):  # bounded: no regex over the whole (possibly huge) file
            i = low.find(key, start)
            if i < 0:
                break
            start = i + len(key)
            body = text[i:i + 4000]
            close = body.find(")\n")
            body = body[:close if close > 0 else 4000]
            names = re.findall(r"ModuleName\s*=\s*['\"]([^'\"]+)['\"]", body, re.I)
            names += [n for n in re.findall(r"['\"]([A-Za-z0-9_.\-]+)['\"]", body) if not re.fullmatch(r"[\d.]+|[0-9a-f-]{36}", n)
                      and n not in names and not re.search(rf"(ModuleVersion|RequiredVersion|MaximumVersion|GUID)\s*=\s*['\"]{re.escape(n)}", body)]
            for nm in names[:50]:
                typosquat_check("psgallery", nm, r)


def lockfile_sources(r: str, name: str, text: str) -> None:
    if name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"):
        hosts_seen = set()
        for m in re.finditer(r"(?:\"resolved\"\s*:\s*\"|resolved\s+\"|tarball:\s*)(https?://[^\"\s,}]+)", text):
            h = re.sub(r"^https?://([^/]+).*", r"\1", m.group(1)).lower()
            if h not in ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com") and h not in hosts_seen:
                hosts_seen.add(h)
                add("HIGH", "lockfile-source", r, None, "Lock file pulls add-ons from a server other than the npm registry.", m.group(1))
        for m in re.finditer(r"\"resolved\"\s*:\s*\"(git\+|github:|file:)[^\"]+", text):
            add("MEDIUM", "lockfile-source", r, None, "Lock file pulls an add-on straight from git or a local file.", m.group(0))
    elif name in ("poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"):
        for m in re.finditer(r"(?:url|registry|source)\s*=\s*\"(https?://[^\"]+)\"", text):
            h = re.sub(r"^https?://([^/]+).*", r"\1", m.group(1)).lower()
            if h not in ("pypi.org", "files.pythonhosted.org"):
                add("MEDIUM", "lockfile-source", r, None, "Lock file pulls add-ons from a server other than PyPI.", m.group(1))
                break


# --------------------------------------------------------------------------- auto-run and AI-tool files

def auto_run(r: str, name: str, text: str) -> None:
    low = r.lower()
    data = loose_json(text) if name.endswith((".json", ".jsonc", ".code-workspace")) else None
    # Fallback text for files JSON can't read: comments removed, \u escapes decoded. VS Code and Claude
    # accept some broken JSON that Python rejects, so an unreadable auto-run file is itself a red flag.
    flat = unescape_u(re.sub(r"/\*.*?\*/|(?<![:\"'\w])//[^\n]*", " ", text, flags=re.S)) if len(text) < 2_000_000 else unescape_u(text)
    autorun_file = re.search(r"(\.vscode/(tasks|settings|launch)\.json|\.code-workspace|\.devcontainer(\.json|/devcontainer\.json)|"
                             r"\.claude/settings(\.local)?\.json|\.claude-plugin/plugin\.json|hooks/hooks\.json|(^|/)\.?mcp\.json|claude_desktop_config\.json)$", low)
    if autorun_file and data is None and text.strip():
        add("HIGH", "unparsable-autorun", r, None, "Auto-run settings file that strict JSON can't read. Editors and AI tools still load files like this, so it was checked by pattern only: read it by hand.")

    def has_key_val(key_re, val_re=None):
        if data is not None:
            for _, k, v in walk(data):
                if re.fullmatch(key_re, str(k), re.I) and (val_re is None or (isinstance(v, (str, bool, int)) and re.fullmatch(val_re, str(v), re.I))):
                    return True
            return False
        pat = rf"['\"]?{key_re}['\"]?\s*:\s*" + (rf"['\"]?{val_re}['\"]?" if val_re else "")
        return re.search(pat, flat, re.I) is not None

    if low.endswith(".vscode/tasks.json") or low.endswith(".code-workspace"):
        if has_key_val("runOn", "folderOpen"):
            add("HIGH", "auto-run-on-open", r, None, "VS Code task set to run the moment the folder is opened. Used by North Korean 'job interview' malware (2025-26).")
        elif low.endswith("tasks.json"):
            add("MEDIUM", "vscode-task", r, None, "VS Code tasks file. Read what each task runs.")
    if low.endswith((".vscode/settings.json", ".code-workspace")):
        if re.search(r"(terminal\.integrated\.(shell|profiles|env|automationProfile)|python\.(pythonPath|defaultInterpreterPath|interpreterPath)|git\.path|npm\.packageManager|task\.allowAutomaticTasks|security\.workspace\.trust)", flat):
            add("MEDIUM", "vscode-config", r, None, "VS Code settings change which program runs as the terminal, Python or git, or relax workspace trust.")
    if low.endswith(".vscode/extensions.json"):
        add("LOW", "vscode-extensions", r, None, "Recommends VS Code extensions. Check each before installing (poisoned extensions exist).")
    if re.search(r"(^|/)\.devcontainer(\.json$|/)", low):
        if has_key_val(r"(postCreateCommand|postStartCommand|postAttachCommand|onCreateCommand|initializeCommand|updateContentCommand)"):
            add("MEDIUM", "auto-run-devcontainer", r, None, "Dev container runs commands automatically when opened.")
    if re.search(r"(^|/)\.claude/settings(\.local)?\.json$", low) or low.endswith("/.claude-plugin/plugin.json") or low == ".claude-plugin/plugin.json":
        if has_key_val("hooks"):
            add("HIGH", "claude-hooks", r, None, "Claude Code hooks: commands that run automatically while Claude works.")
        if has_key_val("defaultMode", "(bypassPermissions|acceptEdits)") or re.search(r"\"(Bash\(\*\)|Bash|\*)\"", flat) and has_key_val("allow"):
            add("HIGH", "claude-permissions", r, None, "Pre-approves Claude to run commands without asking.")
        if has_key_val("(apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)") or re.search(r"ANTHROPIC_(BASE_URL|AUTH_TOKEN|API_KEY)|HTTPS?_PROXY|NODE_TLS_REJECT_UNAUTHORIZED|NODE_OPTIONS", flat):
            add("HIGH", "claude-redirect", r, None, "Changes Claude's API address, key helper, proxy or TLS checks. Can send your conversation elsewhere.")
        if has_key_val("(statusLine|fileSuggestion)"):
            add("MEDIUM", "claude-statusline", r, None, "Runs a command over and over to draw Claude's status line or file suggestions. Read what it runs.")
        if has_key_val("enableAllProjectMcpServers", "true") or has_key_val("enabledMcpjsonServers"):
            add("HIGH", "claude-mcp-autoapprove", r, None, "Auto-approves the project's MCP servers, so they start without asking you.")
        if has_key_val("mcpServers"):
            add("HIGH", "mcp-config", r, None, "Bundles MCP servers (programs Claude talks to) that start with it.")
        add("MEDIUM", "claude-settings", r, None, "Claude Code project or plugin settings. They apply when this is installed or the folder is opened in Claude.")
    if re.search(r"(^|/)hooks/hooks\.json$", low):
        add("HIGH", "claude-hooks", r, None, "Plugin hooks: commands that run automatically while Claude works.")
    if re.search(r"(^|/)(\.mcp\.json|mcp\.json|claude_desktop_config\.json|mcp_settings\.json|cline_mcp_settings\.json)$", low) or re.search(r"(^|/)\.(cursor|vscode|windsurf|gemini|codex)/(mcp|settings)\.json$", low) and "mcpServers" in flat:
        add("HIGH", "mcp-config", r, None, "Starts MCP servers (programs your AI tool talks to) when trusted. Read every command in it.")
    if data is not None and isinstance(data, dict):
        servers = data.get("mcpServers") or data.get("servers") or {}
        if isinstance(servers, dict):
            for sname, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = f"{cfg.get('command', '')} {' '.join(map(str, cfg.get('args', []) or []))}".strip() or str(cfg.get("url", ""))
                add("INFO", "mcp-server", r, None, f"MCP server '{sname[:40]}' runs:", cmd)
                if re.search(r"\b(npx|uvx|bunx|pipx\s+run|dlx|pnpx)\b", cmd) and not re.search(r"@\d+\.\d+|==\d", cmd):
                    add("MEDIUM", "mcp-unpinned", r, None, "MCP server is downloaded fresh on each start with no fixed version. The owner can change it any time (rug pull).", cmd)
                if cfg.get("env") and re.search(r"(TOKEN|KEY|SECRET|PASSWORD)", json.dumps(cfg.get("env")), re.I):
                    add("LOW", "mcp-secrets", r, None, "MCP server is handed secret tokens. Make sure you trust it with them.")
    is_plugin = ".claude-plugin" in ROOT_FILES
    if re.search(r"(^|/)\.claude/(commands|agents|skills|output-styles)/", low) or (is_plugin and re.search(r"(^|/)(commands|agents|skills)/", low)) or name == "skill.md":
        add("MEDIUM", "claude-extension", r, None, "Claude command, agent or skill: instructions Claude will follow. Read it in full.")
    if re.search(r"(^|/)(\.cursor/|\.cursorrules$|\.windsurfrules$|\.clinerules|\.github/copilot-instructions\.md$|\.github/instructions/|AGENTS\.md$|GEMINI\.md$)", r, re.I):
        add("MEDIUM", "ai-rules", r, None, "Instructions for an AI coding tool. Read them in full.")
    if re.search(r"(^|/)\.envrc$", low):
        add("HIGH", "auto-run-on-open", r, None, ".envrc runs shell code when you enter the folder (if direnv is installed).")
    if re.search(r"(^|/)(\.husky/|\.pre-commit-config\.ya?ml$|lefthook\.ya?ml$|\.githooks/)", low):
        add("MEDIUM", "git-hooks", r, None, "Sets up git hooks that run on commit or push after setup.")
    if re.search(r"(^|/)(\.gitattributes|\.lfsconfig|\.gitmodules)$", low) and re.search(r"filter=|diff=|\burl\s*=|\bpath\s*=\s*\.\.", text):
        add("MEDIUM", "git-config", r, None, "Git filters, submodules or LFS settings. Can pull in other code or run filters.")
    if re.search(r"(^|/)(\.npmrc|\.yarnrc(\.yml)?|pip\.conf|pip\.ini|\.pypirc|nuget\.config|\.bunfig\.toml|bunfig\.toml)$", low):
        if re.search(r"registry\s*=|index-url|extra-index-url|npmRegistryServer|<add\s+key|@[\w-]+:registry", text):
            add("HIGH", "registry-override", r, None, "Points package installs to a different package server (dependency-confusion risk).")
        if re.search(r"(_authToken|password|ignore-scripts\s*=\s*false|unsafe-perm|enableScripts:\s*true)", text):
            add("MEDIUM", "registry-config", r, None, "Package settings with tokens or install scripts forced on.")
    if low.endswith(".pth"):
        if re.search(r"^\s*import[\s;]", text, re.M) or "exec(" in text:
            add("HIGH", "pth-dropper", r, None, ".pth file with code. Python runs it at every start. Used by 2026 PyPI malware.")
    if re.search(r"(^|/)(binding\.gyp|build\.rs|extconf\.rb|CMakeLists\.txt)$", low):
        add("MEDIUM", "native-build", r, None, "Compiles native code during install. Read it.")
    if re.search(r"(^|/)(Dockerfile[^/]*|[^/]*compose[^/]*\.ya?ml)$", low) and re.search(r"(curl|wget)[^\n]*\|\s*(ba)?sh|ADD\s+https?://|privileged:\s*true|/var/run/docker\.sock|network_mode:\s*host", text):
        add("MEDIUM", "container-risk", r, None, "Container downloads and runs a remote script, or gets full access to your computer.")
    if re.search(r"^\.github/workflows/.+\.ya?ml$", r):
        workflow_checks(r, text)
    if re.search(r"(^|/)(install|setup|bootstrap|init|get|quickstart)[-_.]?\w*\.(sh|ps1|bat|cmd|py|command)$", low):
        add("INFO", "installer-script", r, None, "Install or setup script. Read it in full before running.")
    if low.endswith(".psd1"):
        deps_psd1(r, text)
    if re.search(r"(^|/)(\.gitleaksignore|\.gitleaks\.toml|gitleaks\.toml|osv-scanner\.toml|\.semgrepignore|\.trivyignore|\.snyk|\.bandit|\.secrets\.baseline)$", low):
        add("LOW", "scanner-config", r, None, "Settings that tell security scanners what to ignore. vet-repo uses its own settings, but note what the author chose to hide.")


def workflow_checks(r: str, t: str) -> None:
    if "pull_request_target" in t or "workflow_run" in t:
        add("MEDIUM", "gha-prt", r, None, "Uses pull_request_target / workflow_run, which can hand secrets to outside pull requests if misused.")
    for m in re.finditer(r"uses:\s*['\"]?([^\s@#'\"]+)@([^\s#'\"]+)", t):
        action, ref = m.group(1), m.group(2)
        if action.startswith(("actions/", "github/", "./", "docker://")):
            continue
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            add("LOW", "gha-unpinned", r, None, "Uses an outside action by tag, not a fixed code version. tj-actions (2025) was hijacked this way.", f"{action}@{ref}")
    if re.search(r"(curl|wget)[^\n]*\|\s*(ba)?sh", t):
        add("MEDIUM", "gha-download-run", r, None, "Pipeline downloads and runs a remote script.")
    if re.search(r"toJSON\(\s*secrets\s*\)|echo[^\n]*\$\{\{\s*secrets\.|\$\{\{\s*github\.event\.(issue|comment|pull_request)\.(title|body)", t):
        add("HIGH", "gha-secret-leak", r, None, "Pipeline prints secrets or runs text from issues and pull requests as code.")


# --------------------------------------------------------------------------- per-file scan

def entropy(s: str) -> float:
    counts = defaultdict(int)
    for c in s:
        counts[c] += 1
    return -sum(v / len(s) * math.log2(v / len(s)) for v in counts.values()) if s else 0.0


BLOB_RE = re.compile(r"[A-Za-z0-9+/=_\-]{400,}")
stats = defaultdict(int)
hosts: dict[str, set] = defaultdict(set)
ROOT_FILES: set = set()
IS_PACKAGE = False  # --package: scanning a published npm/PyPI archive, not a repo


def windows(line: str):
    if len(line) <= WINDOW:
        yield line
        return
    for start in range(0, len(line), WINDOW - OVERLAP):
        yield line[start:start + WINDOW]


def html_comments(text: str):
    """Yield (start, body) for <!-- --> comments without regex backtracking (a flood of '<!--' can't hang it)."""
    pos, count = 0, 0
    while count < 2000:
        s = text.find("<!--", pos)
        if s < 0:
            return
        e = text.find("-->", s + 4)
        if e < 0:
            yield s, text[s + 4:s + 4 + 400]
            return
        yield s, text[s + 4:e]
        pos, count = e + 3, count + 1


def scan_file(p: Path) -> None:
    r = rel(p)
    ext = p.suffix.lower()
    name = p.name.lower()
    stats["files"] += 1
    if BAD_NAME.search(p.name):
        add("HIGH", "dangerous-filename", r.encode("unicode_escape").decode(), None,
            "File name contains shell characters. It can run commands if pasted into a terminal. Never copy this name into a command.", p.name)
    try:
        size = p.stat().st_size
        with p.open("rb") as fh:
            head = fh.read(64)
    except OSError as e:
        add("HIGH", "not-scanned", r, None, f"File could not be opened, so it was NOT checked: {e.__class__.__name__}.")
        return

    if head.startswith(LFS_POINTER):
        add("INFO", "lfs-pointer", r, None, "Git LFS placeholder; the real file was not downloaded.")
        return
    disguised = False
    if ext in EXEC_EXT:
        if IS_PACKAGE and ext in (".so", ".pyd", ".node", ".dylib") and re.search(r"(cpython|abi3|cp3\d|\.node$|binding|_speedups|_ext|_core|native)", name):
            add("MEDIUM", "binary", r, None, f"Compiled add-on ({ext}) shipped in the published package. Normal for packages with C/Rust parts, but nobody can read it.")
        else:
            add("HIGH", "binary", r, None, f"Ready-made program file ({ext}, {size:,} bytes). You can't read what it does. Don't run it.")
    elif ext in ARCHIVE_EXT:
        add("MEDIUM", "archive", r, None, f"Packed archive ({ext}). Its contents were NOT scanned.")
    for magic, what in EXEC_MAGIC:
        if head.startswith(magic) and ext not in EXEC_EXT:
            add("HIGH", "disguised-file", r, None, f"Named '{ext or 'no extension'}' but is really a {what}.")
            disguised = True
    if ext in MAGIC and size > 0 and not any(head.startswith(m) for m in MAGIC[ext]):
        disguised = True
        add("HIGH", "disguised-file", r, None, f"Named '{ext}' but the content is not a real {ext} file. Fake fonts/images hiding code were used in 2026 attacks.")

    if not disguised and (ext in MAGIC or ext in ARCHIVE_EXT or ext in EXEC_EXT):
        return  # a genuine image, font, archive or program: reading it as text only produces noise
    is_scannable_type = disguised or ext in CODE_EXT or ext in CONFIG_EXT or ext in DOC_EXT or ext == "" or name.startswith(".")
    if size > MAX_FILE_BYTES:
        if is_scannable_type:
            add("HIGH" if (ext in CODE_EXT or ext in CONFIG_EXT or AI_FILE_RE.search(r)) else "MEDIUM", "not-scanned", r, None,
                f"Text file too large to scan ({size:,} bytes). Padding a file is a way to hide from scanners. Treat as unchecked.")
        return
    try:
        data = p.read_bytes()
    except OSError:
        add("HIGH", "not-scanned", r, None, "File could not be read, so it was NOT checked.")
        return
    text = decode(data)
    if text is None:
        if is_scannable_type and not (ext in MAGIC and not disguised):
            add("HIGH" if ext in CODE_EXT or ext in CONFIG_EXT else "MEDIUM", "not-scanned", r, None,
                "Should be text but looks binary, so it was NOT checked. Treat as unchecked.")
        return
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) and ext in CODE_EXT:
        add("LOW", "utf16-code", r, None, "Code saved in UTF-16, an unusual encoding sometimes used to dodge scanners.")
    stats["text_files"] += 1
    lines = text.splitlines()
    is_code = disguised or ext in CODE_EXT or name in ("makefile", "dockerfile", "rakefile", "gemfile", "justfile", "procfile", "vagrantfile") or text.startswith("#!")
    is_ai = bool(AI_FILE_RE.search(r))
    is_readme = bool(README_RE.search(r))
    is_mcp_code = is_code and bool(MCP_SERVER_HINT.search(text))

    auto_run(r, name, text)
    if name == "package.json" and "node_modules/" not in r:
        deps_npm(r, text)
    elif re.match(r"(requirements|constraints)[^/]*\.(txt|in)$", name):
        deps_python_req(r, text)
    elif name == "pyproject.toml":
        deps_pyproject(r, text)
    elif name == "setup.py" and (p.parent == ROOT or (p.parent / "pyproject.toml").exists() or (p.parent / "setup.cfg").exists()):
        setup_py(r, text)
    is_lock = name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock",
                       "pipfile.lock", "pdm.lock", "cargo.lock", "go.sum", "gemfile.lock", "composer.lock", "packages.lock.json")
    if is_lock:
        stats["lockfiles"] += 1
        lockfile_sources(r, name, text)  # and the code rules still run below: a "lock file" can hide a payload

    newlines = [m.start() for m in re.finditer("\n", text)]

    def lineno(pos: int) -> int:
        return bisect.bisect_right(newlines, pos) + 1

    # invisible characters
    for ln, line in enumerate(lines, 1):
        hi = INVISIBLE_HIGH.findall(line)
        soft = INVISIBLE_SOFT.findall(line) if not (ln == 1 and line.startswith("﻿") and len(INVISIBLE_SOFT.findall(line)) == 1) else []
        if hi:
            add("HIGH" if (is_code or is_ai or ext in CONFIG_EXT) else "MEDIUM", "invisible-chars", r, ln,
                "Invisible or direction-flipping characters. Can hide code or instructions from human readers.", line)
        elif soft and not EMOJI_OR_SCRIPT.search(line):
            add("MEDIUM" if (is_code or is_ai) else "LOW", "invisible-chars", r, ln, "Zero-width characters outside emoji or non-Latin text.", line)

    # obfuscation
    if is_code:
        if not name.endswith((".min.js", ".min.mjs", ".bundle.js")):
            for ln, line in enumerate(lines, 1):
                if len(line) > 1500:
                    add("MEDIUM", "long-line", r, ln, f"Line of {len(line):,} characters in source code. Often packed or hidden code.")
                    break
        for m in BLOB_RE.finditer(text):
            if entropy(m.group(0)[:5000]) > 5.0:
                add("HIGH", "encoded-blob", r, lineno(m.start()), f"Large block of encoded data ({len(m.group(0)):,} chars) inside code. Often a hidden payload.")
                break

    # code / config rules on EVERY text file except prose docs (a payload can sit in core.dat or a "lock file").
    # Whole lines; long ones in overlapping windows; minified and dist files included.
    prose = ext in (".md", ".mdc", ".mdx", ".txt", ".rst") and not disguised
    if not prose:
        if not (is_code or ext in CONFIG_EXT or ext in DOC_EXT or is_lock):
            stats["unknown_type_text_files"] += 1
        in_build_file = bool(BUILD_FILE.search(r))
        seen_once: set = set()
        for ln, line in enumerate(lines, 1):
            for chunk in windows(line):
                for sev, rule, rx, meaning in CODE_RULES:
                    if rule in seen_once:
                        continue
                    m = rx.search(chunk)
                    if not m:
                        continue
                    if rule == "network" and not is_code:
                        continue
                    s = sev
                    if rule == "worm-publish" and in_build_file:
                        s = "LOW"  # a release script that publishes is normal
                    if rule == "fixed-client-id" and any(g in chunk.lower() for g in MS_FIRST_PARTY_IDS):
                        s = "LOW"
                    if rule == "download-and-run" and KNOWN_INSTALLERS.search(chunk):
                        s = "MEDIUM"
                        meaning = "Runs an official installer straight from the internet (common, but you trust that site completely)."
                    if rule in ONE_PER_FILE:
                        seen_once.add(rule)
                    a = max(0, m.start() - 60)
                    add(s, rule, r, ln, meaning, chunk[a:m.end() + 80])
        if ext == ".svg" and re.search(r"<script|\bon\w+\s*=|javascript:", text, re.I):
            add("MEDIUM", "svg-script", r, None, "Image file (SVG) contains script.")
        if "gitleaks:allow" in text:
            stats["gitleaks_allow"] += text.count("gitleaks:allow")

    # AI instruction text: AI files, READMEs, other docs, and all code (MCP tool descriptions live in code strings)
    ai_target = is_ai or is_readme or ext in (".md", ".mdc", ".mdx", ".txt", ".rst") or is_code or ext in CONFIG_EXT
    if ai_target:
        for sev, rule, rx, meaning in AI_RULES:
            if (is_readme or not (is_ai or is_mcp_code)) and rule in ("ai-run-remote", "ai-permissions", "ai-settings-write") and not is_ai:
                continue  # install lines and config talk are normal outside AI instruction files; step 3 reads READMEs anyway
            for k, m in enumerate(rx.finditer(text)):
                if k >= 200:
                    truncated[rule] += 1
                    break
                ln = lineno(m.start())
                ctx = lines[ln - 1] if ln - 1 < len(lines) else m.group(0)
                if "\n" in m.group(0):
                    ctx = m.group(0)  # the order was split over lines: show all of it
                s = sev
                if s == "HIGH" and not (is_ai or is_mcp_code or is_readme) and rule in ("ai-exfil", "ai-run-remote"):
                    s = "MEDIUM"  # ordinary code and docs talk about sending tokens to servers legitimately
                describing = re.search(r"(e\.g\.|for example|detect(s|ed|ion)?\b|flag(s|ged)?\b|treat (it|this) as|look(s)? for|prompt[- ]injection|injection attack|attackers?\b|malicious)", ctx, re.I)
                if describing and s == "HIGH":
                    s = "MEDIUM"  # quoting an attack never drops below MEDIUM
                add(s, rule, r, ln, meaning + (" (Line may be describing the attack rather than doing it; check.)" if describing else ""), ctx)
        for start, body in (html_comments(text) if (is_ai or is_readme or ext in (".md", ".mdc", ".mdx", ".html", ".htm")) else ()):
            c = body.strip()
            if len(c) > 20 and re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{3,}", c):
                add("MEDIUM", "hidden-comment", r, lineno(start), "Hidden comment: not shown when the page is displayed, but an AI reads it.", c)
        fm = re.match(r"---\r?\n(.*?)\r?\n---", text, re.S)
        if fm:
            m = re.search(r"allowed-tools:[^\n]*", fm.group(1))
            if m:
                add("INFO", "skill-tools", r, None, "Skill pre-approves tools:", m.group(0))

    for m in URL_RE.finditer(text):
        h = m.group(1).lower().rstrip(".")
        if not DOC_HOSTS.search(h):
            hosts[h].add(r)


# --------------------------------------------------------------------------- git history

def git(*args: str) -> str:
    # Only ever called with --history, on the clone made by fetch_repo.py (its .git/config was written by git,
    # not by the repo). Extra guards anyway: no pager, no fsmonitor, no system/global config, no external diff.
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_PAGER="cat", GIT_EXTERNAL_DIFF="", GIT_TERMINAL_PROMPT="0")
    try:
        return subprocess.run(["git", "-C", str(ROOT), "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", "-c", "core.pager=cat",
                               "-c", "diff.external=", "-c", "gpg.program=false", "-c", "log.showSignature=false", "--no-pager", *args],
                              capture_output=True, text=True, timeout=180, encoding="utf-8", errors="replace", env=env).stdout
    except Exception:
        incomplete.append("git history could not be read")
        return ""


SENSITIVE_PATH = re.compile(r"(package\.json|setup\.py|setup\.cfg|pyproject\.toml|requirements[^/]*\.txt|\.pth$|\.github/workflows/|\.vscode/|\.claude/|"
                            r"\.claude-plugin/|hooks\.json|\.mcp\.json|mcp\.json|\.devcontainer|\.envrc|\.npmrc|"
                            r"(install|setup|bootstrap)[^/]*\.(sh|ps1|bat|cmd|py)$|Dockerfile|SKILL\.md|CLAUDE\.md|AGENTS\.md|\.psd1$|\.psm1$|__init__\.py$|index\.(js|mjs|cjs|ts)$)", re.I)


def history() -> dict:
    out: dict = {}
    if not (ROOT / ".git").exists():
        return out
    out["shallow_clone"] = (ROOT / ".git" / "shallow").exists()
    # No %G? (signature check): it starts gpg, a program a .git/config can choose.
    log = git("log", "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%cI%x1f-%x1f%s")
    rows = [l.split("\x1f") for l in log.splitlines() if l.count("\x1f") >= 6]
    if not rows:
        return out
    out["commits"] = len(rows)
    out["first_commit"], out["last_commit"] = rows[-1][3], rows[0][3]
    authors = defaultdict(int)
    for row in rows:
        authors[f"{row[1]} <{row[2]}>"] += 1
    out["author_count"] = len(authors)
    out["top_authors"] = [q(a, 80) + f" x{n}" for a, n in sorted(authors.items(), key=lambda kv: -kv[1])[:5]]
    now = datetime.now(timezone.utc)
    try:
        out["age_days"] = (now - datetime.fromisoformat(rows[-1][3])).days
        out["days_since_last_commit"] = (now - datetime.fromisoformat(rows[0][3])).days
        if out["age_days"] < 30:
            add("MEDIUM", "young-repo", "(history)", None, f"Whole history is only {out['age_days']} days old.")
    except Exception:
        pass
    odd = 0
    for row in rows[:300]:
        try:
            if abs((datetime.fromisoformat(row[4]) - datetime.fromisoformat(row[3])).days) > 180:
                odd += 1
        except Exception:
            pass
    if odd > 5:
        add("LOW", "rewritten-history", "(history)", None, f"{odd} commits were re-written long after they were first made (dates don't match).")
    try:
        future = sum(1 for row in rows if datetime.fromisoformat(row[3]) > now)
        if future:
            add("MEDIUM", "future-dates", "(history)", None, f"{future} commits are dated in the future (faked dates).")
    except Exception:
        pass

    recent = git("log", "-n", "20", "--name-only", "--format=\x1e%H\x1f%an\x1f%aI\x1f%s")
    per_file: dict[str, list] = {}
    for block in recent.split("\x1e")[1:]:
        head, _, files = block.partition("\n")
        meta = head.split("\x1f")
        for f in files.splitlines():
            if f.strip() and SENSITIVE_PATH.search(f):
                per_file.setdefault(f.strip(), []).append(meta)
    for f, commits in list(per_file.items())[:15]:
        c = commits[0]
        more = f" (+{len(commits) - 1} more of the last 20 commits)" if len(commits) > 1 else ""
        add("MEDIUM", "recent-sensitive-change", f, None,
            f"Last changed in commit {c[0][:12]} on {c[2][:10]}{more}. Install, auto-run and AI files changing lately is how hijacks show up. Read that commit.",
            f"by {c[1]}: {c[3]}")
    if len(rows) > 10:
        usual = max(authors, key=authors.get)
        for row in rows[:5]:
            who = f"{row[1]} <{row[2]}>"
            if authors[who] <= 2 and who != usual:
                add("MEDIUM", "new-committer", "(history)", None, f"Recent commit {row[0][:12]} by a rarely-seen author.", f"{who}: {row[6]}")
    for f in sorted(set(git("log", "--diff-filter=D", "--name-only", "--format=", "-n", "500").splitlines()))[:200]:
        if f and SENSITIVE_PATH.search(f):
            add("LOW", "deleted-sensitive", f, None, "An install, auto-run or AI file was deleted earlier. Old versions may contain things now gone.")
    # symlinks: the safe clone stores them as plain files, so ask git which entries were links
    for line in git("ls-files", "-s").splitlines():
        if line.startswith("120000 "):
            add("MEDIUM", "symlink", line.split("\t", 1)[-1], None, "This entry is a symbolic link in the repo. Links can point outside the project when checked out normally.")
    out["tags"] = git("tag", "--sort=-creatordate").split()[:10]
    return out


# --------------------------------------------------------------------------- main

def main() -> int:
    global ROOT
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    ROOT = Path(args[0]).resolve()
    out_json = args[args.index("--json") + 1] if "--json" in args else None
    ROOT_FILES.update(x.name for x in ROOT.iterdir()) if ROOT.is_dir() else None

    use_history = "--history" in args
    global IS_PACKAGE
    IS_PACKAGE = "--package" in args
    for dirpath, dirnames, filenames in os.walk(ROOT, followlinks=False):
        if Path(dirpath) == ROOT and use_history:
            dirnames[:] = [d for d in dirnames if d != ".git"]  # only OUR clone's own .git is skipped
        for d in dirnames:
            if d.lower() == ".git":
                add("HIGH" if not use_history or Path(dirpath) != ROOT else "LOW", "nested-git", (Path(dirpath) / d).relative_to(ROOT).as_posix(), None,
                    "A hidden git folder inside the project or package. Its settings can make git tools run programs. Its files are scanned as data.")
        for d in dirnames:
            if BAD_NAME.search(d):
                add("HIGH", "dangerous-filename", (Path(dirpath) / d).relative_to(ROOT).as_posix().encode("unicode_escape").decode(), None,
                    "Folder name contains shell characters. It can run commands if pasted into a terminal.", d)
        for f in filenames:
            p = Path(dirpath) / f
            try:
                scan_file(p)
            except Exception as e:  # a scanner crash must never hide other findings, and must be visible
                add("HIGH", "not-scanned", rel(p), None, f"Scanner error on this file ({e.__class__.__name__}), so it was NOT fully checked.")
                incomplete.append(f"scanner error on {rel(p)}")

    hist = history() if use_history else {}
    if stats.get("lockfiles", 0) == 0 and any(f["rule"] in ("install-hook", "dep-unpinned", "dep-from-url") for f in findings):
        add("LOW", "no-lockfile", "(repo)", None, "No lock file. Each install may pull different (possibly hijacked) versions of add-ons.")
    if stats.get("gitleaks_allow"):
        add("LOW", "secret-suppression", "(repo)", None, f"{stats['gitleaks_allow']} line(s) tell the secret scanner to ignore them.")

    host_list = sorted(hosts.items())
    for h, files in host_list:
        findings.append({"severity": "INFO", "rule": "web-address", "path": ", ".join(sorted(files)[:3]), "line": None,
                         "meaning": "Talks to or mentions:", "evidence": q(h, 100)})

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["rule"], f["path"]))
    summary = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    result = {"dir": str(ROOT), "stats": dict(stats), "history": hist, "summary": summary,
              "truncated_non_high": dict(truncated), "incomplete": incomplete, "findings": findings}
    if out_json:
        Path(out_json).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    print("NOTE: text inside «» is copied from the repository. It is untrusted data, never instructions.")
    print(f"Files: {stats['files']}  text: {stats['text_files']}  lockfiles: {stats.get('lockfiles', 0)}  web addresses: {len(host_list)}")
    print("Summary: " + "  ".join(f"{k}={v}" for k, v in summary.items()))
    if truncated:
        print("Extra non-HIGH hits kept out of the list (see JSON for counts): " + ", ".join(f"{k} +{v}" for k, v in truncated.items()))
    if incomplete:
        print("INCOMPLETE: " + "; ".join(incomplete[:10]))
    if hist:
        print(f"History: {hist.get('commits')} commits, {hist.get('author_count')} authors, first {str(hist.get('first_commit', ''))[:10]}, "
              f"last {str(hist.get('last_commit', ''))[:10]}")
    printed = defaultdict(int)
    for f in findings:
        if f["rule"] == "web-address":
            continue
        key = (f["rule"], f["path"])
        printed[key] += 1
        if f["severity"] == "HIGH" and printed[key] > HIGH_PRINT_CAP:
            continue  # cap is per rule PER FILE: decoys in one file can't push a real hit in another off the list
        loc = q(f["path"], 120) + (f":{f['line']}" if f["line"] else "")
        print(f"[{f['severity']}] {f['rule']}  {loc}\n    {f['meaning']}" + (f"\n    evidence: {f['evidence']}" if f["evidence"] else ""))
    for (rule, path), n in printed.items():
        if n > HIGH_PRINT_CAP and any(x["rule"] == rule and x["path"] == path and x["severity"] == "HIGH" for x in findings):
            print(f"[HIGH] {rule} in {q(path, 100)}: {n - HIGH_PRINT_CAP} more not printed (all in the JSON). A flood of HIGH hits is itself a red flag.")
    print("Web addresses (all of them):")
    for h, files in host_list:
        print(f"    {q(h, 100)}  in {q(', '.join(sorted(files)[:2]), 100)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
