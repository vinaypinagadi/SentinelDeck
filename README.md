<div align="center">
  <img src="./docs/assets/hero-banner.svg" alt="SentinelDeck — Unified 30-in-1 Cybersecurity Operations Dashboard" width="100%" />

  <br /><br />

  <img src="./docs/assets/boot-strip.svg" alt="SentinelDeck Initialization & Vault Status" width="100%" />

  <p>
    <strong>30 actionable security utilities</strong> consolidated into one cohesive, privacy-first SOC workspace —
    persisted locally in <strong>IndexedDB</strong> (<code>SentinelDeckDB</code>) with zero external database dependencies and an optional <strong>Python FastAPI</strong> OS/socket bridge.
  </p>

  <p>
    <a href="#-quick-start">Quick Start</a> •
    <a href="#-architecture--correlation">Architecture</a> •
    <a href="#-complete-30-module-suite">30-Module Matrix</a> •
    <a href="#-optional-local-python-agent">Python Agent API</a> •
    <a href="#-security--privacy-guarantees">Privacy Guarantees</a>
  </p>
</div>

---

## ✨ Design Philosophy & Highlights

| Capability | Implementation |
| :--- | :--- |
| **Zero Placeholders** | All 30 utilities across 5 security pillars are fully functional end-to-end with real binary, crypto, and log parsers. |
| **Privacy-First Local Vault** | Scan runs, file baselines, IOC feeds, tracked assets, timelines, and alerts persist in browser IndexedDB (`Dexie.js`). |
| **One-Click Testability** | Every module (`#01`–`#30`) includes a **Load Sample Data** action wired to realistic payloads and synthetic binary samples. |
| **Cross-Tool Correlation** | Every run automatically sweeps extracted indicators against `ioc_feeds`, logs `timeline_events`, and escalates `alerts`. |
| **Enterprise SOC UX** | High-contrast **Dark & Light Mode**, `Ctrl+K` / `Cmd+K` Command Palette, `1.5s` boot sequence, and JSON Vault Export/Import. |
| **Graceful Offline Agent Fallback** | All 6 OS/network modules (`#12`, `#13`, `#14`, `#16`, `#18`, `#19`) run via raw CLI paste/diagnostics even when FastAPI is offline. |

---

## 🔄 Architecture & Correlation

<div align="center">
  <img src="./docs/assets/architecture-flow.svg" alt="SentinelDeck Cross-Tool Correlation Pipeline" width="100%" />
</div>

Whenever any utility completes via `recordToolExecution()` in [`src/db/vaultService.ts`](./src/db/vaultService.ts), SentinelDeck runs an atomic IndexedDB transaction across 6 object stores in [`src/db/database.ts`](./src/db/database.ts):

1. **`scan_runs`** — Records tool ID, category, severity, metrics, and itemized findings.
2. **`ioc_feeds`** — Automatically sweeps extracted IPs, domains, URLs, and SHA-256 hashes against the local watchlist (seeded with 8 baseline threat indicators on first launch) and raises an IOC Match alert on hit.
3. **`timeline_events`** — Appends chronological investigation telemetry for [`#29 Incident Timeline Builder`](./src/modules/workflow/IncidentTimelineBuilder.tsx).
4. **`alerts`** — Escalates `High` and `Critical` findings directly into the live triage queue in [`#30 Lab Alert Dashboard`](./src/modules/workflow/LabAlertDashboard.tsx) and [`#28 Security Report Generator`](./src/modules/workflow/SecurityReportGenerator.tsx).
5. **`fim_baselines` & `tracked_assets`** — Maintains SHA-256 file integrity baselines (`#01`) alongside TLS certificates (`#13`), domains (`#16`), exposed ports (`#18`), and LAN devices (`#19`).

---

## 🧩 Complete 30-Module Suite

<details open>
<summary><strong>Pillar 1 — Core Basics (#01–#06)</strong> · Integrity, Password Auditing, Logs &amp; Forensics</summary>

| # | Module | Execution | Core Capabilities |
| :-: | :--- | :--- | :--- |
| `01` | **File Integrity Monitor** | `Browser Native` | Drag-and-drop SHA-256 hashing via Web Crypto, baseline comparison (`Verified` / `Modified` / `New`), side-by-side hash diff. |
| `02` | **Password Strength Checker** | `Browser Native` | Shannon entropy, hardware crack-time tiers, sequential/dictionary weakness checks (raw secrets never stored). |
| `03` | **Log Analyzer** | `Browser Native` | Apache/Nginx/Syslog/JSON parser, status bucket Recharts chart, top source IPs, timeline event correlation. |
| `04` | **Failed Login Detector** | `Browser Native` | Sliding-window SSH/auth brute-force & credential-stuffing burst detection with configurable thresholds. |
| `05` | **File Metadata Viewer** | `Browser Native` | Client-side PDF Info/XMP & OOXML (`DOCX`/`XLSX`/`ZIP` via `fflate`) author, software, and timestamp extractor. |
| `06` | **EXIF Inspector** | `Browser Native` | Binary JPEG/TIFF IFD0, ExifIFD, and GPSInfoIFD parser decoding camera hardware and decimal GPS coordinates. |

</details>

<details>
<summary><strong>Pillar 2 — File Protection (#07–#12)</strong> · Sanitization, Encryption &amp; Deduplication</summary>

| # | Module | Execution | Core Capabilities |
| :-: | :--- | :--- | :--- |
| `07` | **EXIF Cleaner** | `Browser Native` | Canvas pixel re-encoding to strip EXIF/IPTC/XMP tags, before/after byte delta, zero-metadata binary verification. |
| `08` | **Secure Password Generator** | `Browser Native` | Rejection-sampled `crypto.getRandomValues()` character passwords & Diceware passphrases with batch output. |
| `09` | **Local File Encryptor** | `Browser Native` | Client-side **AES-256-GCM** + **PBKDF2-SHA256** (120,000 iterations) `.sdeck` encryption and instant decrypt check. |
| `10` | **Encrypted Backup Tool** | `Browser Native` | Multi-file ZIP bundling (`fflate`) with SHA-256 integrity manifest encrypted into `.sdeckb` with verified restore mode. |
| `11` | **Duplicate File Finder** | `Browser Native` | Parallel SHA-256 hashing across multi-file/directory trees to group exact duplicates and reclaimable bytes. |
| `12` | **Folder Permission Auditor** | `Python Agent + Fallback` | Flags world-writable (`o+w` / `777`) & overly broad POSIX/Windows ACLs via `/api/permissions` or `ls -la` / `icacls` paste. |

</details>

<details>
<summary><strong>Pillar 3 — Web &amp; Network Inspection (#13–#18)</strong> · TLS, Headers, DNS &amp; Sockets</summary>

| # | Module | Execution | Core Capabilities |
| :-: | :--- | :--- | :--- |
| `13` | **TLS Certificate Checker** | `Python Agent + Fallback` | Inspects issuer, SANs, protocol/cipher, and expiry countdown (`< 30d` alerts) via `/api/tls` or `openssl s_client` paste. |
| `14` | **HTTP Header Auditor** | `Python Agent + Fallback` | Scores CSP, HSTS, X-Frame-Options, Referrer-Policy & CORS leaks (`A–F` grade) via `/api/headers` or `curl -I` paste. |
| `15` | **URL Parser & Defanger** | `Browser Native` | Deconstructs scheme, credentials, subdomains, query params, Punycode/IDN homograph warnings, and `hxxps[://]` defanging. |
| `16` | **Domain Expiry Reminder** | `Python Agent + Fallback` | Tracks domain WHOIS registration/expiration dates in `tracked_assets` via `/api/whois`, raw WHOIS paste, or manual watch. |
| `17` | **DNS Record Viewer** | `Browser Native` | Live Cloudflare DNS-over-HTTPS (`application/dns-json`) queries for `A`, `AAAA`, `MX`, `NS`, `CNAME`, `TXT`, SPF & DMARC. |
| `18` | **Local Port Inventory** | `Python Agent + Fallback` | Enumerates listening TCP/UDP sockets, PIDs, and exposed `0.0.0.0` binds via `/api/ports` (`psutil`) or `netstat`/`ss` paste. |

</details>

<details>
<summary><strong>Pillar 4 — System &amp; Code Auditing (#19–#24)</strong> · LAN, PCAP, CVEs, Secrets &amp; Configs</summary>

| # | Module | Execution | Core Capabilities |
| :-: | :--- | :--- | :--- |
| `19` | **Home Network Inventory** | `Python Agent + Fallback` | Diffs active LAN IP/MAC neighbors against trusted `tracked_assets` to surface rogue devices or MAC changes. |
| `20` | **Packet Capture Summary** | `Browser Native` | Pure TypeScript binary `.pcap` parser (little/big-endian) with protocol Recharts chart, top talkers & suspicious ports. |
| `21` | **Firewall Log Dashboard** | `Browser Native` | Parses UFW/iptables/pfSense/CSV logs into Allowed vs. Blocked charts, targeted ports & one-click IOC feed promotion. |
| `22` | **Dependency Audit Reporter** | `Browser Native` | Parses `npm audit --json`, `pip-audit`, `package.json`, and `requirements.txt` with CVE donut chart & upgrade commands. |
| `23` | **Secret Scanner** | `Browser Native` | Regex + Shannon entropy detection for AWS keys, GitHub PATs, Stripe keys, GCP/Gemini keys, Slack tokens, JWTs & PEMs. |
| `24` | **Configuration Linter** | `Browser Native` | Audits `.env`, YAML, JSON, and `Dockerfile` content for `USER root`, `DEBUG=true`, `CORS=*`, weak secrets & TLS bypasses. |

</details>

<details>
<summary><strong>Pillar 5 — Security Workflow &amp; Command (#25–#30)</strong> · Phishing, IOCs, Reporting &amp; SOC</summary>

| # | Module | Execution | Core Capabilities |
| :-: | :--- | :--- | :--- |
| `25` | **Phishing Message & Link Triage** | `Browser Native` | Weighted `0–100` risk scoring on `.eml`/HTML/SMS for mismatched `<a href>` anchors, typosquatting, urgency & IOC hits. |
| `26` | **Email Header Analyzer** | `Browser Native` | Unfolds RFC 5322 headers, reverse-orders `Received` hops with latency deltas, flags spoofing, and badges SPF/DKIM/DMARC. |
| `27` | **IOC Matcher** | `Browser Native` | Full CRUD manager for `ioc_feeds` (single add, CSV/JSON bulk import) + live artifact sweep with line-level matches. |
| `28` | **Security Report Generator** | `Browser Native` | Aggregates live `scan_runs`, `alerts`, and `tracked_assets` into toggleable **Markdown (`.md`)**, **HTML**, or **Print-to-PDF** reports. |
| `29` | **Incident Timeline Builder** | `Browser Native` | Filterable cross-tool chronology with custom analyst milestones and **JSON** / **CSV** export. |
| `30` | **Lab Alert Dashboard** | `Browser Native` | Unified SOC Command Center: live KPIs, Recharts severity/pillar charts, interactive alert triage queue, and 30-tool launcher. |

</details>

---

## 🚀 Quick Start

### Prerequisites
- **Node.js 18+** (tested on Node `v24.13.0`)
- **Python 3.10+** (optional, only if running the local FastAPI agent)

### 1. Run the Frontend Dashboard

```bash
npm install
npm run dev
```

Open **`http://localhost:5173`** (or **`http://127.0.0.1:5173`**).

Production verification:

```bash
npm run build
npm run lint
```

---

## 🐍 Optional Local Python Agent

The 6 OS and raw-socket utilities (`#12`, `#13`, `#14`, `#16`, `#18`, `#19`) work offline out of the box and automatically upgrade to live host/network probing when the FastAPI bridge is running on port `8000`:

```bash
cd agent
pip install -r requirements.txt
uvicorn main:app --port 8000
```

Or from the repository root:

```bash
uvicorn agent.main:app --port 8000
```

| Endpoint | Method | Backing Module(s) | Function |
| :--- | :---: | :--- | :--- |
| `/api/health` | `GET` | Top Bar Status Pill | Lightweight availability check (`{"status":"ok"}`). |
| `/api/permissions?path=...` | `GET` | `#12` Folder Permission Auditor | Inspects filesystem permissions and flags `o+w` / exposed secrets. |
| `/api/tls?host=...` | `GET` | `#13` TLS Certificate Checker | Performs live TLS handshake and inspects X.509 metadata & expiry. |
| `/api/headers?url=...` | `GET` | `#14` HTTP Header Auditor | Fetches response headers with redirect following for security grading. |
| `/api/whois?domain=...` | `GET` | `#16` Domain Expiry Reminder | Direct port-43 WHOIS lookup with IANA referral resolution. |
| `/api/ports` | `GET` | `#18` Local Port Inventory | Enumerates listening TCP/UDP sockets & process names via `psutil`. |
| `/api/network` | `GET` | `#19` Home Network Inventory | Discovers active LAN neighbors via ARP table inspection. |

> **CORS Policy:** Strictly restricted to `http://localhost:5173` and `http://127.0.0.1:5173`.

---

## 📁 Project Structure

```text
SentinelDeck/
├── agent/
│   ├── main.py                  # Optional FastAPI local OS/network bridge
│   └── requirements.txt         # FastAPI, Uvicorn, psutil, httpx
├── docs/
│   └── assets/                  # Custom animated SVG hero, boot strip & architecture flow
├── src/
│   ├── components/              # Preloader (1.5s), Sidebar, TopBar, CommandPalette, ToolShell
│   ├── context/                 # ThemeContext (Light/Dark) & AgentContext (Health/Requests)
│   ├── data/                    # 30-module registry & realistic sample payloads
│   ├── db/                      # Dexie SentinelDeckDB schema & recordToolExecution() pipeline
│   ├── modules/
│   │   ├── core/                # #01–#06 (FIM, Password, Logs, Auth, Doc Metadata, EXIF)
│   │   ├── files/               # #07–#12 (EXIF Cleaner, PassGen, AES Encryptor, Backup, Dedup, ACL)
│   │   ├── network/             # #13–#18 (TLS, Headers, URL Defang, WHOIS, DoH DNS, Ports)
│   │   ├── audit/               # #19–#24 (LAN ARP, PCAP, Firewall, Deps, Secrets, Config Lint)
│   │   └── workflow/            # #25–#30 (Phishing, Email Headers, IOCs, Reports, Timeline, SOC)
│   └── utils/                   # Web Crypto helpers & deterministic binary sample builders
└── README.md
```

---

## 🛡️ Security & Privacy Guarantees

- **No External Telemetry:** All scan records, alerts, baselines, and timelines remain strictly inside your browser's local IndexedDB vault (`SentinelDeckDB`), with one-click **JSON Export / Import / Clear** in the top command bar.
- **Zero Secret Storage (`#02` & `#08`):** Raw passwords entered in Password Strength Checker or generated by Secure Password Generator remain strictly in memory and are **never** written to IndexedDB.
- **Authenticated Client-Side Encryption (`#09` & `#10`):** Uses native Web Crypto **AES-256-GCM** with **PBKDF2-SHA256** (`120,000` iterations), CSPRNG 128-bit salts, and 96-bit IVs.
