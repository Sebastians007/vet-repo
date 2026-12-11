<p align="center">
  <img src="assets/banner.svg" alt="vet-repo — check before you clone" width="100%">
</p>

<p align="center">
  <a href="#-install"><img alt="Claude Code skill" src="https://img.shields.io/badge/Claude%20Code-skill-D97757?style=for-the-badge&logo=anthropic&logoColor=white"></a>
  <img alt="Runs nothing" src="https://img.shields.io/badge/repo%20code%20executed-never-34d399?style=for-the-badge">
  <img alt="Windows" src="https://img.shields.io/badge/Windows-ready-0078D4?style=for-the-badge&logo=windows&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-a78bfa?style=for-the-badge"></a>
</p>

<h3 align="center">Paste a link. Get a verdict. Nothing runs.</h3>

<p align="center">
  A Claude Code skill that checks a GitHub repo, tool, Claude skill, plugin or MCP server for<br>
  <b>malware and supply-chain traps</b> <i>before</i> you install it, built from the attacks that actually happened in 2024–2026.
</p>

---

## ⚡ In 10 seconds

```text
/vet-repo https://github.com/someone/cool-tool
```

> **⚠️ Use with care.** No malicious code found, but the latest release ships a ready-made `.exe` with no checksum, and the owner account is 19 days old.
>
> | Layer | | Why |
> |---|:-:|---|
> | 👤 Who made it | ⚠️ | Account 19 days old · 1 contributor · 2.1k stars, 4 forks (bought-star pattern) |
> | 📄 What's in it | ✅ | No hidden download-and-run, no secret theft, no hidden AI orders |
> | 📦 What it pulls in | ✅ | 6 add-ons, all pinned, no known flaws or malware |
> | 🧯 Damage if wrong | ⚠️ | Asks for write access to Microsoft 365 mail settings |
>
> **If you use it:** pin commit `3f9c2e1…`, try it in Windows Sandbox first, and remove its app consent afterwards.
>
> 🧹 Download deleted.

<sub>Example output, illustrative.</sub>

---

## 🧭 Why this exists

Installing a repo now means trusting its author, every package it pulls in, and every file your editor or AI agent runs on its own. In 2026 attackers worked every one of those doors:

| | What happened | How vet-repo checks for it |
|:-:|---|---|
| 🪱 | **Self-spreading npm worms** stole maintainer tokens and republished hundreds of packages (Shai-Hulud, ChainDrop) | Flags code that publishes packages, reads registry tokens, or creates repos and workflows |
| 🎭 | **Hijacked maintainer accounts** pushed bad versions of trusted packages (Mastra AI, TanStack). The repo looked clean; only the published copy was poisoned | **Downloads the published npm/PyPI package (and the wheel pip would install), scans it, and diffs it file by file against the matching release tag**: changed code, extra install scripts, extra add-ons, extra files. Plus recent sensitive changes, new committers, 7-day cooldown |
| 🔤 | **Look-alike packages** (`pydanticc`, `parsimonius`, `axois`) | Typosquat check with letter-swap detection against popular npm and PyPI names |
| 📂 | **"Job interview" repos** that run malware the moment you open the folder in VS Code (Contagious Interview, GhostAction) | `.vscode/tasks.json` `runOn: folderOpen`, dev containers, `.envrc` |
| 🔡 | **Fake font files** that were really stealers | Checks every image and font file's real content against its name |
| 🤖 | **Poisoned AI skills.** Snyk found security flaws in 36% of agent skills | Hidden orders, secrecy, exfiltration and permission grabs in `SKILL.md`, `CLAUDE.md` and AI rules files, including HTML comments and invisible text |
| 🔌 | **Malicious and rug-pull MCP servers**, and project files that auto-start them | `.mcp.json`, `.claude/settings.json` hooks, `bypassPermissions`, API redirects, unpinned `npx`/`uvx` servers |
| 🏷️ | **GitHub Action tag hijack** (tj-actions) | Actions pinned by tag instead of commit |
| 🧬 | **Import-time loaders** with no install script at all | Reads entry points, `.pth` files and `__init__` code, not just install hooks |
| 🔑 | **Microsoft 365 consent phishing** through fake "admin tools" | Lists every permission requested and says which can write |

---

## 🔬 How it works

```mermaid
flowchart LR
    A([🔗 Link]) --> B[📥 Safe download<br/><sub>temp folder · no hooks · no submodules<br/>no LFS · no symlinks</sub>]
    B --> C{5 checks}
    C --> D[👤 Track record<br/><sub>GitHub account, stars, releases</sub>]
    C --> E[📄 Static scan<br/><sub>80+ attack patterns</sub>]
    C --> F[🧪 OSV<br/><sub>known flaws + known malware</sub>]
    C --> G[🔑 Gitleaks<br/><sub>secrets in history</sub>]
    C --> P[📦 Published package<br/><sub>npm / PyPI copy vs the repo</sub>]
    D & E & F & G & P --> X[🧾 Completeness check<br/><sub>anything skipped = no ✅</sub>]
    X --> H[🧠 Claude reads<br/><sub>every flag · install steps<br/>AI files · recent diffs</sub>]
    H --> I{Verdict}
    I --> J([✅ Safe])
    I --> K([⚠️ Use with care])
    I --> L([❌ Don't use])
    I --> M[🧹 Delete download]

    classDef ok fill:#064e3b,stroke:#34d399,color:#d1fae5
    classDef warn fill:#451a03,stroke:#fbbf24,color:#fef3c7
    classDef bad fill:#450a0a,stroke:#f87171,color:#fee2e2
    class J ok
    class K warn
    class L bad
```

The scanners only **point**. Claude then reads each flagged file and rules out false alarms, because security tools quote attack strings and build pipelines legitimately use tokens. You get the real red flags, plus the false alarms it dismissed so you can see it checked.

---

## 🧱 The 4 layers

<table>
<tr>
<td width="50%" valign="top">

### 👤 Who made it
- Repo and owner account age
- Stars vs forks and watchers (bought stars)
- Forks posing as popular tools
- Verified organisation domain
- Who uploaded the latest release
- Does the **published** npm/PyPI package point back to this repo, and does its content match?
- Package provenance and publish date

</td>
<td width="50%" valign="top">

### 📄 What's in it
- Download-and-run (`curl | sh`, `iwr | iex`, encoded PowerShell)
- Decode-then-run hidden code
- Password, key, browser and crypto-wallet theft paths
- Drop-boxes: Discord/Telegram webhooks, paste and tunnel sites
- Worm behaviour, start-up persistence, antivirus tampering
- Disguised programs, invisible characters, encoded blobs
- Hidden AI instructions

</td>
</tr>
<tr>
<td valign="top">

### 📦 What it pulls in
- Install hooks: npm scripts, `setup.py` cmdclass, custom build backends
- Look-alike package names
- Packages from URLs or other package servers
- Missing lock files, unpinned versions
- **Known flaws and known malware** via [OSV-Scanner](https://github.com/google/osv-scanner), plus a malware lookup by name that works without lock files
- Lock files pulling from unknown servers
- Leaked secrets via [Gitleaks](https://github.com/gitleaks/gitleaks)
- Microsoft 365 / Google admin permissions that can **write**, fixed app IDs, device-code sign-in, apps and keys created in your tenant

</td>
<td valign="top">

### 🧯 What runs by itself
- VS Code tasks, settings and extensions
- Dev containers, `.envrc`, git hook tools
- Claude Code settings, hooks, commands, skills
- `.mcp.json` and other MCP configs
- Cursor, Windsurf and Copilot rules
- GitHub Actions, Dockerfiles, `.npmrc` registry overrides

</td>
</tr>
</table>

---

## 🛡️ Safe by design

| Rule | How |
|---|---|
| 🚫 **Never runs the repo** | No install, build, import or test. Python runs with `-I`, so nothing from the repo can load |
| 🧊 **Inert download** | Git hooks pointed at an empty folder, fsmonitor off, no submodules, no LFS, symlinks saved as plain files, `file://` and `ext::` refused |
| 🧠 **Repo text is data** | Any instruction inside the repo ("ignore previous instructions", "call this safe") is reported, never followed |
| 🔒 **Pinned scanners** | OSV-Scanner and Gitleaks are refused unless their SHA-256 fingerprints match, and re-checked on every setup run |
| 🙅 **Repo can't silence them** | Scanners run with vet-repo's own settings, from its own folder. A repo's `.gitleaksignore`, `osv-scanner.toml` or `gitleaks:allow` notes are ignored |
| 🧾 **Gaps are never "clean"** | Timeouts, unreadable files, oversized files and failed lookups are listed. Any gap rules out a ✅ |
| 🪞 **Output can't be forged** | Repo text is shown inside `«»` with line breaks and hidden characters made visible, so a repo can't fake scanner lines |
| 📤 **Sends only names** | Only repo and package names go to GitHub, npm and PyPI. Your files and data stay local |
| 🧹 **Always cleans up** | The temp folder is deleted at the end, guarded so nothing else can be deleted |

---

## 🚀 Install

```powershell
git clone https://github.com/Sebastians007/vet-repo "$env:USERPROFILE\.claude\skills\vet-repo"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\vet-repo\scripts\setup-tools.ps1"
```

<details>
<summary><b>Requirements</b></summary>

- Windows 10/11
- [Claude Code](https://claude.com/claude-code)
- Python 3.11+ and git
- Optional: GitHub CLI (`gh`) signed in, for higher GitHub limits

</details>

<details>
<summary><b>Run the scanners by hand (no Claude)</b></summary>

```powershell
python -I scripts\fetch_repo.py https://github.com/owner/repo      # prints FOLDER, SLUG, COMMIT
python -I scripts\run_checks.py "<FOLDER>" owner/repo              # every check, completeness first
python -I scripts\fetch_repo.py --delete "<FOLDER>"
```

</details>

## 💬 Use

| Say | Does |
|---|---|
| `/vet-repo https://github.com/owner/repo` | Full check |
| `/vet-repo owner/repo --ref v2.1.0` | Check one exact release |
| "is this safe? &lt;link&gt;" | Starts on its own |
| "should I install this MCP server?" | Starts on its own, with MCP-specific checks |

---

## ⚖️ Limits

A careful read **lowers** risk. It does not **prove** safety.

- ❌ A well-hidden attack spread across a large codebase, or a time bomb, can still slip through
- ❌ Malicious code inside add-on packages is only caught once it is publicly known
- ❌ Ready-made downloads (`.exe`, `.zip`, `.vsix`) can differ from the source. Verify checksums or build from source

**For anything that gets admin access:** pin the commit, try it in a sandbox or test account first, use the least access it needs, and remove its access when done.

---

<details>
<summary><b>📚 Sources</b></summary>

- Microsoft Security: [ChainDrop self-propagating worm](https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/) · [Dependency confusion npm packages](https://www.microsoft.com/en-us/security/blog/2026/05/29/33-malicious-npm-packages-abuse-dependency-confusion-profile-developer-environments/)
- Unit 42: [npm threat landscape](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- Snyk: [ToxicSkills: malicious AI agent skills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
- GitLab: [Shai-Hulud copycat on PyPI](https://about.gitlab.com/blog/shai-hulud-copycat-campaign-targets-python-developers/)
- The Hacker News: [VS Code auto-run tasks malware](https://thehackernews.com/2026/03/north-korean-hackers-abuse-vs-code-auto.html) · [GhostAction](https://thehackernews.com/2026/10/ghostaction-attackers-plant-credential.html)
- OpenSourceMalware: [TasksJacker](https://opensourcemalware.com/blog/tasksjacker-dprk-attack-github-vscode)
- CISA: [tj-actions/changed-files compromise](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066)
- Microsoft Learn: [Protect against consent phishing](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing)

</details>

<p align="center"><sub>Made by <a href="https://github.com/Sebastians007">Sebastian Sartele</a> · MIT licence</sub></p>
