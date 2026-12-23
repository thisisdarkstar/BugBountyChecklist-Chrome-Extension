# BountyChecklist

A Chrome and Firefox extension for bug bounty hunters providing quick access to vulnerability techniques, 33,000+ payloads, modern testing playbooks, and curated external payload sources in a convenient side panel / sidebar.

![BountyChecklist](https://img.shields.io/badge/Version-2.3.0-blue)
![License](https://img.shields.io/badge/License-MIT-green)

## Features

- **Side Panel (Chrome) / Sidebar (Firefox)** - Access payloads without leaving your current tab
- **33,000+ Payloads across 34 categories** - Loaded dynamically from the [BountyChecklist-Payloads](https://github.com/thisisdarkstar/BountyChecklist-Payloads) manifest, with an offline bundle (~2.7 MB) for instant search and copying
- **Methodology Workflow** - A 7-phase, 44-step testing workflow (Recon → Auth → Injection → Protocol → Client & Logic → Infra/Cloud → Reporting) with per-workspace progress, suggested commands, and clickable links into all 72 technique/payload categories
- **58 built-in categories** - 50 technique checklists plus 8 modern playbooks (AI/LLM Security, SAML/SSO, Client-Side & Browser, HTTP/2 & HTTP/3, CI/CD & Supply Chain, Cloud & Edge, Modern Recon & JS Analysis, Reporting & Impact)
- **Techniques + Payloads tabs** - Overlapping categories (SQL Injection, IDOR, OAuth, RCE, etc.) show the checklist and payload list together
- **Target Workspace** - Save multiple targets (URL, host, token, cookie, collaborator, notes); `{{TARGET}}`, `{{HOST}}`, `{{TOKEN}}`, `{{COOKIE}}`, `{{COLLAB}}` variables are substituted when copying any payload, technique, or command
- **Report Helper & CVSS v3.1** - Auto-saved report drafts with 10 impact templates, CVSS base score calculator + vector, and one-click Markdown report / impact statement copying
- **Payload notes & worked tagging** - Annotate any payload with findings/context and mark **Worked on this target**; notes are saved per workspace, listed in Workspace, and included in workspace export/import
- **Persistent checklist progress** - Checked items are saved per target workspace, with progress counter and JSON export/import
- **Copy as curl** - Build a ready-to-run curl command from the active target's URL, token, cookie, method, path, and body
- **Payload transforms** - Copy payloads raw, URL-encoded (x1/x2), HTML-encoded, JSON-escaped, Base64, or case-swapped
- **Quick grab commands** - Copy-ready `curl` and `wget` commands for every category's plain-text wordlist
- **Curated Top Payloads** - Each payload category opens on a 20-item high-signal list (Top) with one click to switch to the full list (All); filtering searches all payloads
- **Category metadata** - Payload categories are labeled with kind (test payloads / wordlist / endpoints / dorks), testing phase, CWE IDs, and injection contexts from the payload manifest
- **Payload filter & pagination** - Filter large payload lists (e.g. 28k path traversal payloads) and load more without lag
- **External Sources** - 23 curated third-party repositories (SecLists, Payloads All The Things, HackTricks, OWASP WSTG, Nuclei Templates, ...) with copyable raw URLs
- **Dark/Light Theme** - Dark by default, toggle available in the header
- **Font Size Options** - Small, Medium, Large for better readability
- **Offline Search** - Searches technique checklists, playbooks, external sources, and all 33,000+ bundled payloads
- **Refresh Data** - Pull the latest payload manifest and external sources from GitHub (cached with offline fallback)
- **Copy to Clipboard** - One-click copy for any payload or command
- **Favorites** - Save your go-to checklist items for quick access

## Supported Categories

Payload categories come from the payload repository manifest and include:

- SQL Injection (808 payloads)
- XSS (916 payloads)
- Path Traversal (28,179 payloads)
- SSRF (350 payloads)
- Sensitive Endpoints (307 payloads)
- Parameters (419 payloads)
- RCE, LFI, IDOR, NoSQL Injection, LDAP/XPath Injection, CORS, CSRF, OAuth, JWT, GraphQL
- Host Header Injection, CRLF Injection, HTTP Request Smuggling, Web Cache Poisoning, Deserialization, File Upload, Prototype Pollution, Cloud Metadata, Subdomain Takeover, WordPress, Bug Bounty Dorks
- Plus 50 built-in technique/checklist categories (2FA Bypass, Business Logic, Mass Assignment, OAuth, GraphQL, Race Conditions, etc.) and 8 modern playbooks

## Installation

### Chrome / Edge

1. Build the Chrome bundle (adds the Chrome-only `sidePanel` permission and `side_panel` entry):
   ```bash
   node scripts/build.mjs
   ```
   (or `npm run build`) — output goes to `dist/chrome/`
2. Open `chrome://extensions/`
3. Enable **Developer mode**
4. Click **Load unpacked** and select the `dist/chrome` folder
5. Pin the extension icon and click it to open the popup, then click **Open Sidebar** (or choose a category)

### Firefox (Temporary Add-on)

1. Open `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on...**
3. Select `manifest.json` in this folder (the repository root is Firefox-ready with zero manifest warnings; requires Firefox 140+)
4. Open the sidebar from the extension popup, or via **View → Sidebar → BountyChecklist**

### Cross-browser manifest setup

The root `manifest.json` is Firefox-clean (`sidebar_action`, `background.scripts`, no Chrome-only keys). `scripts/build.mjs` reads that manifest and generates the Chrome variant in `dist/chrome` with `side_panel`, `sidePanel` permission, and `background.service_worker`. The JS detects which sidebar API exists at runtime, and falls back to a standalone popup window if neither is available.

## Usage

### Quick Actions

- **Headers** - Common HTTP headers for testing
- **Favorites** - View your saved checklist items
- **Random** - Get a random payload from the offline payload bundle
- **Sources** - Open the curated external payload repositories list
- **Workspace** - Save target details, variables, notes, checklist progress, and build curl commands
- **Report** - Draft a finding with impact templates, CVSS v3.1 calculator, and Markdown preview
- **Refresh** - Re-fetch the payload manifest and external sources from GitHub

### Methodology Workflow

Open **🧭 Testing Methodology** at the top of the category list for a phase-by-phase workflow. Each phase has a goal, checklist steps (progress saved per workspace), suggested commands with copy buttons, and linked category chips that jump directly to the relevant technique or payload list.

### Report Helper & CVSS

Open **📝 Report Helper** to draft a report for the active workspace. It includes 10 impact templates (IDOR/BOLA, BFLA, XSS, SQLi, SSRF, auth bypass, business logic, AI/LLM prompt injection, plus a blank template), a CVSS v3.1 base score calculator with copyable vector, auto-saved fields per workspace, `{{TARGET}}` variable resolution in the preview/copy output, and one-click Markdown report or impact statement copying.

### Target Workspace & Variables

Open the **Workspace** view to store target URL, host, token, cookie, collaborator URL, and notes. Use these placeholders anywhere in payloads or commands:

| Variable | Replaced with |
|----------|---------------|
| `{{TARGET}}` | Workspace target URL |
| `{{HOST}}` | Workspace host |
| `{{TOKEN}}` | Workspace token |
| `{{COOKIE}}` | Workspace cookie |
| `{{COLLAB}}` | Collaborator / OAST domain |

Unresolved variables are left intact and the copy toast reminds you to set them. Workspaces and checklist progress are saved in `chrome.storage.local` and can be exported/imported as JSON.

In a payload tab, click the **📝** button on any payload to add a note or mark it **Worked on this target**. Annotated payloads keep a visible marker, and all notes are listed under Workspace → Payload notes for the active target.

### Search

Use the search bar (`Ctrl+K`) to search all bundled 33,000+ payloads, technique checklists, and external source links offline.

### Grabbing Payloads via CLI

Every payload category shows a copyable block like:

```bash
curl -s -o xss.txt https://raw.githubusercontent.com/thisisdarkstar/BountyChecklist-Payloads/master/xss.txt
wget -qO xss.txt https://raw.githubusercontent.com/thisisdarkstar/BountyChecklist-Payloads/master/xss.txt
curl -s https://raw.githubusercontent.com/thisisdarkstar/BountyChecklist-Payloads/master/payloads/xss.json | jq '.payloads[]'
```

### Font Size & Theme

Adjust text size using the S/M/L buttons and toggle dark/light using the icon in the header.

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+K` | Focus search |

## Permissions

| Permission | Purpose |
|------------|---------|
| `storage` | Save preferences, favorites, target workspaces, checklist progress, and manifest cache |
| `tabs` | Read current tab URL for workspace auto-fill and sidebar functionality |
| `sidePanel` | Chrome side panel API (present only in `dist/chrome` build) |
| `activeTab` | Access current tab context |
| `clipboardWrite` | Copy payloads and commands to clipboard |
| `host_permissions` | Fetch the payload manifest, payload lists, and external sources from GitHub (Firefox prompts on first Refresh) |

## File Structure

```
├── manifest.json                  # Firefox-ready manifest (base for Chrome build)
├── package.json                   # Build, sync, validation, lint and packaging scripts
├── package-lock.json              # Locked dev dependency (web-ext)
├── .web-ext-config.mjs            # web-ext ignore rules + output directory config
├── .github/
│   └── workflows/
│       └── build-release.yml      # CI: sync check, validate, lint, build, tag releases
├── scripts/
│   ├── build.mjs                  # Generates dist/chrome manifest.json + copies files
│   ├── sync-data.mjs              # Syncs fallback manifest/sources + rebuilds offline bundle
│   └── validate.mjs               # Validates manifests, versions, data, DOM ids, cross-repo sync
├── dist/
│   └── chrome/                    # Chrome build output (load this unpacked in Chrome)
│       └── manifest.json          # Chrome manifest (side_panel + sidePanel permission)
├── web-ext-artifacts/             # Firefox package output from `npm run build:firefox`
├── background/
│   └── background.js              # Service worker / event page
├── popup/
│   ├── popup.html                 # Popup UI
│   ├── popup.css                  # Popup styles
│   └── popup.js                   # Popup logic
├── sidebar/
│   ├── sidebar.html               # Sidebar UI
│   ├── sidebar.css                # Sidebar styles
│   └── sidebar.js                 # Sidebar logic
└── assets/
    ├── data/
    │   ├── vulnerabilities.json   # Built-in technique checklists, modern playbooks + payload mappings
    │   ├── methodology.json       # 7-phase workflow: steps, suggested commands, linked categories
    │   ├── payloads-bundle.json   # Offline bundle of all 33,589 payloads (instant copy + global search)
    │   ├── payloads-manifest.json # Offline fallback snapshot of payload manifest
    │   └── external-sources.json  # Offline fallback snapshot of external sources
    └── icons/                     # Extension icons
```

## Development & Release

Requires Node.js 20+ and npm. The payload data lives in the separate `BountyChecklist-Payloads` repository, checked out next to this one by default (or pass `--payload-repo <path>` / set `PAYLOAD_REPO`).

```bash
npm install                     # installs web-ext for linting and packaging
npm run build                   # generate Chrome build at dist/chrome
npm run lint                    # web-ext lint against the Firefox root manifest
npm run sync -- --payload-repo ../BountyChecklist-Payloads    # sync fallback manifest/sources + rebuild offline bundle
npm run sync:check -- --payload-repo ../BountyChecklist-Payloads
npm run validate -- --payload-repo ../BountyChecklist-Payloads
npm run package                 # validate + Chrome build + Firefox zip in web-ext-artifacts/
```

What gets verified:

- Version alignment between `package.json`, `manifest.json`, and `vulnerabilities.json`
- Root manifest stays Firefox-clean; generated `dist/chrome/manifest.json` has the Chrome-only keys
- Built-in categories, payload mappings, methodology phases/category links, payload metadata and top-index bounds
- Offline bundle matches the payload manifest (counts, versions, payload arrays) and the payload repo snapshots
- Every `getElementById(...)` referenced in sidebar/popup JS exists in HTML or JS-rendered markup

The GitHub Actions workflow (`.github/workflows/build-release.yml`) runs the sync check, validation, lint, Chrome build and Firefox packaging on pushes and pull requests. Pushing a `v*` tag (for example `git tag v2.3.0 && git push origin v2.3.0`) creates a GitHub release with both `bountychecklist-*.zip` (Firefox) and `bountychecklist-chrome-*.zip` (Chrome/Edge).

## Screenshots

![Popup](screenshots/popup.png)

![Sidepanel](screenshots/sidepanel.png)

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## License

MIT License - free to use, modify, and distribute.

## Disclaimer

This tool is intended for legitimate security testing and educational purposes only. Always obtain proper authorization before testing any target. The developers are not responsible for any misuse of this tool.

---

**Happy Hunting! 🐛**
