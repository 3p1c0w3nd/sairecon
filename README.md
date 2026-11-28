<div align="center">

```
=====================================================================
  =====     ===    ====  ======   ======   ====    ======  ==   ==
 ==        == ==    ==   ==   ==  ==      ==  ==  ==    == ===  ==
  ====    ==   ==   ==   ======   =====   ==      ==    == == = ==
     ==   =======   ==   ==  ==   ==      ==  ==  ==    == ==  ===
 =====    ==   ==  ====  ==   ==  ======   ====    ======  ==   ==
=====================================================================
```

**One CLI. 23 recon modules. Zero attack code.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)]()

</div>

---

SaiRecon aggregates the best open-source recon tools (subfinder, httpx, naabu, katana…) into a single, authorised pipeline. One command → 23 modules → clean JSON + HTML + Markdown reports.

> **Guía de uso detallada en español:** [GUIA-USO.md](GUIA-USO.md)

---

## Table of Contents

1. [Installation](#installation)
2. [Quick start](#quick-start)
3. [Usage reference](#usage-reference)
4. [23 Modules](#23-modules)
5. [Architecture](#architecture)
6. [Output & reports](#output--reports)
7. [Troubleshooting](#troubleshooting)
8. [Contributing](#contributing)
9. [Legal & ethical use](#legal--ethical-use)
10. [Guía de uso en español](GUIA-USO.md)

---

## Installation

### Option A — pip from GitHub (recommended, no git clone needed)

```bash
pip install git+https://github.com/saivishwaa/sairecon.git
```

That's it. The `sairecon` command is now available anywhere.

---

### Option B — Clone + pip install (for development / modifying code)

```bash
git clone https://github.com/saivishwaa/sairecon.git
cd sairecon
pip install -e .          # -e = editable, changes to source take effect immediately
sairecon doctor           # verify setup
```

---

### Option C — Full installer (Linux/Kali — installs Go tools too)

```bash
git clone https://github.com/saivishwaa/sairecon.git
cd sairecon
chmod +x install_tools.sh
./install_tools.sh
```

The script installs: system packages → Go 1.22 → all 18 Go tools → Python venv → pip deps → gf patterns → `/usr/local/bin/sairecon` wrapper.

---

### Option D — Windows PowerShell

```powershell
git clone https://github.com/saivishwaa/sairecon.git
cd sairecon
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
.\install_tools_windows.ps1
```

---

### Option E — Docker

```bash
docker build -t sairecon .
docker run --rm -v "$(pwd)/reports:/app/sairecon_output" sairecon scan example.com --yes
```

---

### Option F — Python-only (no Go tools, works everywhere)

```bash
pip install git+https://github.com/saivishwaa/sairecon.git
sairecon doctor             # shows which Go tools are missing (optional)
sairecon scan example.com   # works with Python-native fallbacks
```

> Python-only mode runs: whois, dns, email_security, security_posture, wayback_robots, sensitive_files, breach_check, ssl_cert (stdlib), and passive URL archive. Go tools unlock the full pipeline speed.

---

## Quick start

```bash
# After any install method above:
sairecon doctor                # check tools + environment
sairecon install --check       # show missing Python/Go dependencies
sairecon install -y            # install Python deps + Go tools automatically

sairecon scan example.com      # single domain (most common)
sairecon scan "*.example.com"  # wildcard — full scope
sairecon scan admin.example.com # single subdomain

# Fast scan (skip heavy modules)
sairecon scan example.com \
  --skip-modules screenshot,content_discovery,param_discovery

# Specific modules only
sairecon scan example.com \
  --modules whois_recon,dns_recon,subdomain_enum,live_recon,port_scan

# CI / automation (no interactive prompt)
sairecon scan example.com --yes --format json

# Custom output directory
sairecon scan example.com -o /tmp/my-recon

# Network-safe defaults (global 5 req/s, 2 tool threads, 200 hosts)
sairecon scan example.com --rate 5 --tool-threads 2 --max-hosts 200

# Preview the plan without sending a single packet
sairecon scan example.com --dry-run

# Out-of-scope domains (defaults to ./outofscope.txt)
sairecon scan example.com --out-of-scope outofscope.txt

# Subdomain-only extraction (all passive sources)
sairecon scan example.com --subdomains --yes
sairecon scan example.com --subdomains --no-resolve --print-subdomains --yes
```

### Batch scanning from `dominios.txt`

Create `dominios.txt` next to the project, one domain per line (lines starting
with `#` are ignored), then run:

```bat
scan-dominios.bat
```

The launcher scans the list sequentially and forwards any extra options to
every scan:

```bat
scan-dominios.bat --rate 3 --tool-threads 1 --max-hosts 100
scan-dominios.bat --skip-modules screenshot,content_discovery,param_discovery
scan-dominios.bat --modules dns_recon,live_recon,port_scan
scan-dominios.bat --subdomains --no-resolve
```

Each domain gets its own `sairecon_output/<domain>_<timestamp>/` folder.
Domains listed in `outofscope.txt` are rejected before any traffic is sent,
and the batch continues with the next domain.

### Subdomain-only extraction

`--subdomains` runs **only** the subdomain module, using every passive source
available, and writes plain-text lists instead of full reports:

```text
sairecon_output/<domain>_<timestamp>/
  <domain>_subdomains.txt      all unique subdomains
  <domain>_resolved.txt        hosts resolved by dnsx (if enabled)
  <domain>_subdomains.json     counts, sources used/skipped/failed, full list
```

Sources: subfinder, assetfinder, findomain, github-subdomains, crt.sh,
Cert Spotter, AlienVault OTX, Wayback CDX, Anubis, HackerTarget, RapidDNS,
plus optional amass/chaos/VirusTotal in deep mode.

### Web port discovery (`naabu` + `httpx`)

Use `scan_web_ports.py` for browser-facing ports: naabu discovers open ports,
then httpx validates HTTP/HTTPS and captures status, title, server and tech.

```bash
python scan_web_ports.py dominios.txt
python scan_web_ports.py dominios.txt --dry-run
python scan_web_ports.py dominios.txt --rate 50 --http-rate 5
python scan_web_ports.py dominios.txt --httpx-only --ports 80,443,8080,8443
```

Results: `open-ports.txt`, `web-services.txt`, `web-services.tsv` and
`summary.json` under `web-ports_<timestamp>/`.

### DNS resolver for lists

Use `resolver.py` to resolve a file of domains/subdomains with dnspython:

```bash
python resolver.py dominios.txt
python resolver.py dominios.txt --dry-run
python resolver.py dominios.txt --types A,AAAA,CNAME,MX
python resolver.py dominios.txt --nameservers 1.1.1.1,8.8.8.8 --threads 3 --rate 10
```

Results: `resolved.txt`, `exists.txt`, `unresolved.txt`, `results.tsv`,
`results.jsonl` and `summary.json` under `resolver_<timestamp>/`.

---

## Usage reference

```
sairecon scan <target> [OPTIONS]

ARGUMENTS
  target        *.example.com  |  example.com  |  sub.example.com

OPTIONS
  --modules       Comma-separated modules to run  (default: all 23)
  --skip-modules  Comma-separated modules to skip
  --format        json | html | markdown | md | all  (default: all)
  -o, --output    Base output directory  (default: ./sairecon_output)
  -y, --yes       Skip authorisation prompt  (CI mode)
  --concurrency   Host-level Python thread pool  (default: 4)
  --rate          Global HTTP requests/second  (default: 5; 0 = unlimited)
  --tool-threads  External tool concurrency  (default: 2)
  --max-hosts     Cap host-level modules  (default: 200; 0 = no cap)
  --port-scan-limit  Cap naabu targets  (default: 200)
  --out-of-scope  Out-of-scope domains file  (default: ./outofscope.txt)
  --no-out-of-scope  Disable scope filtering  (dangerous)
  --subdomains    Only extract subdomains with all passive sources
  --no-resolve    With --subdomains, skip dnsx resolution
  --print-subdomains  With --subdomains, print every name to stdout
  --dry-run       Print the plan and exit without network traffic
  --install-missing  Install missing Python/Go tools before scanning
  -h, --help      Show help

sairecon install [--check] [-y] [--python|--go]
                  Install Python deps + Go recon tools
sairecon doctor   Check all external tools and environment status
```

### Out-of-scope file

`sairecon` automatically reads `outofscope.txt` from the current directory (or
the project root). One domain per line; a domain also covers all of its
subdomains. Lines starting with `#` and inline ` # comments` are ignored.
Full URLs are accepted too:

```text
example.com
*.internal.example.com
https://staging.example.com/path
```

Filtering happens before DNS resolution, HTTP probing, URL crawling, port
scanning and content discovery, so excluded hosts are never contacted.

### All 23 module keys (for --modules / --skip-modules)

```
whois_recon         dns_recon           subdomain_enum
asn_cloud_recon     passive_exposure    live_recon
subdomain_takeover  port_scan           ssl_cert
techstack           waf_detect          security_posture
websocket_recon     email_security      url_discovery
content_discovery   param_discovery     js_secrets
wayback_robots      sensitive_files     screenshot
breach_check        nvd_correlate
```

---

## 23 Modules

| # | Module key | What it does | Go tools | Python fallback |
|---|---|---|---|---|
| 1 | `whois_recon` | WHOIS registration data | `whois` binary | python-whois ✓ |
| 2 | `dns_recon` | Full DNS record enumeration | `dig` | dnspython ✓ |
| 3 | `subdomain_enum` | Multi-source subdomain discovery + DNS resolution | subfinder, assetfinder, findomain, github-subdomains, amass, chaos, crt.sh, Cert Spotter, OTX, Wayback, Anubis, HackerTarget, RapidDNS, VirusTotal, dnsx | archive only |
| 4 | `asn_cloud_recon` | ASN → CIDR mapping, cloud provider detection | asnmap, mapcidr | ipwhois ✓ |
| 5 | `passive_exposure` | Internet-wide asset discovery | uncover (Shodan/Censys) | public engines |
| 6 | `live_recon` | HTTP/S probe — status, title, tech, redirects | httpx | requests ✓ |
| 7 | `subdomain_takeover` | Unclaimed CNAME detection | Python logic | — |
| 8 | `port_scan` | Rate-limited port discovery | naabu | skipped |
| 9 | `ssl_cert` | TLS cert details, expiry, SANs | tlsx | ssl stdlib ✓ |
| 10 | `techstack` | Web framework / CMS fingerprinting | whatweb | header parse ✓ |
| 11 | `waf_detect` | WAF / CDN identification | wafw00f | header heuristics ✓ |
| 12 | `security_posture` | Security headers audit (CSP, HSTS…) | — | requests ✓ |
| 13 | `websocket_recon` | WebSocket discovery, RFC 6455 handshake verification & CSWSH posture check | — | requests ✓ |
| 14 | `email_security` | SPF, DMARC, DKIM, MTA-STS | — | dnspython ✓ |
| 15 | `url_discovery` | Crawl + archive URL collection | katana, gau, waybackurls | archive ✓ |
| 16 | `content_discovery` | Directory/file brute-force | ffuf | skipped |
| 17 | `param_discovery` | Query parameter enumeration | arjun | skipped |
| 18 | `js_secrets` | API keys/tokens in JS files | gf patterns | regex ✓ |
| 19 | `wayback_robots` | Historical robots.txt from Wayback | — | requests ✓ |
| 20 | `sensitive_files` | Sensitive path probe (.env, .git…) | — | requests ✓ |
| 21 | `screenshot` | Full-page screenshots | gowitness | skipped |
| 22 | `breach_check` | HaveIBeenPwned domain breach lookup | — | requests ✓ |
| 23 | `nvd_correlate` | NVD / CVSS vulnerability correlation for fingerprinted technologies & services | — | NVD API v2.0 + offline KB ✓ |

---

## Architecture

```
sairecon scan *.example.com
        │
        ▼
  ┌─────────────────────────────────┐
  │         cli.py                  │
  │   Theme: Stealth Dark + Amber   │
  │   ▓▓▒▒░░  PHASE  ░░▒▒▓▓         │  ← amber gradient separators
  │   ✦ running  ✔ ok  ✘ failed      │  ← status icons (ASCII on Windows)
  └────────────┬────────────────────┘
               │
               ▼
  ┌────────────────────────────────────────────────────────────┐
  │                 ReconOrchestrator.run()                    │
  │                                                            │
  │  ┌── DOMAIN LEVEL ──────────────────────────────────────┐  │
  │  │  whois_recon, dns_recon, subdomain_enum,             │  │
  │  │  asn_cloud_recon, passive_exposure, email_security   │  │
  │  └──────────────────────────────────────────────────────┘  │
  │                           │                                │
  │               resolved_hosts (from subdomain_enum)         │
  │                           │                                │
  │  ┌── HOST LEVEL ───────────▼────────────────────────────┐  │
  │  │  live_recon → live_hosts                             │  │
  │  │  subdomain_takeover, port_scan, ssl_cert, waf_detect │  │
  │  └──────────────────────────────────────────────────────┘  │
  │                           │                                │
  │               live_hosts (from live_recon)                 │
  │                           │                                │
  │  ┌── HTTP & VULN LEVEL ────▼────────────────────────────┐  │
  │  │  techstack, security_posture, websocket_recon,       │  │
  │  │  url_discovery, content_discovery, js_secrets,       │  │
  │  │  wayback_robots, sensitive_files, screenshot,        │  │
  │  │  nvd_correlate                                       │  │
  │  └──────────────────────────────────────────────────────┘  │
  │                                                            │
  │  Every module wrapped in try/except — one crash ≠ stop    │
  └──────────────┬─────────────────────────────────────────────┘
                 ▼
  modules_status: {whois_recon: "ok", screenshot: "skipped", ...}
  modules_timing: {whois_recon: 2.1, subdomain_enum: 45.3, ...}
                 │
       ┌──────────┴──────────┐
       ▼          ▼          ▼
   report.json  report.html  report.md
```

---

## Output & reports

```
./sairecon_output/example.com_20261101_120000/
├── example.com.json       ← machine-readable, all findings + metadata
├── example.com.html       ← interactive HTML with severity colours
└── example.com.md         ← Markdown for GitHub issues / notes
```

Wildcard scans:

```
./sairecon_output/wildcard_example.com_20261101_120000/
```

### JSON structure

```json
{
  "sairecon_version": "1.0.0",
  "target_raw": "*.example.com",
  "apex_domain": "example.com",
  "started_at": "2026-11-01T12:00:00+00:00",
  "duration_sec": 182.4,
  "resolved_hosts": ["sub1.example.com", "sub2.example.com"],
  "live_hosts":     ["https://sub1.example.com"],
  "modules_run":    ["whois_recon", "dns_recon"],
  "modules_status": {"whois_recon": "ok", "screenshot": "skipped"},
  "modules_timing": {"whois_recon": 2.1, "subdomain_enum": 45.3},
  "findings": [
    {
      "title": "WHOIS Record for example.com",
      "command": "whois example.com",
      "source_module": "whois_recon",
      "severity": null,
      "result": { ... }
    }
  ]
}
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `sairecon: command not found` | Run `source ~/.bashrc` or `export PATH="$PATH:$HOME/.local/bin"` |
| Go tools missing after install | Ensure `export PATH="$PATH:$HOME/go/bin"` is in `~/.bashrc` |
| `subdomain_enum` returns 0 results | Install at least one of: subfinder, assetfinder, findomain |
| Module shows `skipped` | Expected: HTTP modules skip when no live hosts found. Tool modules skip when binary missing. |
| `content_discovery` very slow | Use `--skip-modules content_discovery` for quick scans |
| Windows: garbled output | Run `chcp 65001` first, or use Windows Terminal |
| ImportError | `pip install -r requirements.txt` inside the virtualenv |
| SSL/TLS errors | `pip install --upgrade certifi` |

---

## Contributing

Contributions from the community are welcome! SaiRecon is an open-source tool, and we appreciate bug reports, feature requests, and pull requests.

### Development Setup

1. **Fork the repository** on GitHub.
2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/YOUR_USERNAME/sairecon.git
   cd sairecon
   ```
3. **Create a new branch** for your feature or bugfix:
   ```bash
   git checkout -b feature/your-feature-name
   ```
4. **Install in editable mode**:
   ```bash
   pip install -e .
   ```
5. **Make your changes** and test your module or improvement.
6. **Commit your changes**:
   ```bash
   git commit -m "feat: add your feature description"
   ```
7. **Push to your branch**:
   ```bash
   git push origin feature/your-feature-name
   ```
8. **Open a Pull Request** on GitHub.

### Adding a new module

```python
# sairecon/modules/my_mod.py
from sairecon.core.base import BaseModule

class MyModule(BaseModule):
    name = "my_check"
    description = "Does something useful"
    required_tools = ["mytool"]   # or [] for pure Python

    def execute(self):
        if not self.guard_required_tools():
            return self.findings

        # Use specific exception types, not bare except:
        try:
            result = self.run(["mytool", "--target", self.target])
        except FileNotFoundError:
            self.log("mytool binary not found")
            return self.findings

        self.add_finding(
            title="My finding",
            command=f"mytool --target {self.target}",
            result={"status": "ok", "data": {}},
            severity="low",   # critical | high | medium | low | None
        )
        return self.findings
```

Then register the module in `orchestrator.py` → `MODULE_REGISTRY` and `config.py` → `MODULE_ORDER`.

---

## Legal & ethical use

> ⚠️ **You must have explicit written authorisation to scan any target that is not your own.**

SaiRecon performs real network requests and DNS lookups. It contains no exploit code, no attack payloads, and no vulnerability confirmation.

Acceptable targets:
- Your own domains and infrastructure
- Bug bounty programme in-scope targets (check scope carefully)
- Signed pentest agreement targets

Unauthorised scanning may violate the CFAA (USA), CMA (UK), and similar laws worldwide.
**The author accepts no liability for misuse.**

---

## License

MIT — see [LICENSE](LICENSE).

---

<div align="center">

Made by [Sai Vishwaa](https://github.com/saivishwaa) · Built on tools by [ProjectDiscovery](https://github.com/projectdiscovery), [tomnomnom](https://github.com/tomnomnom) and many others.

*SaiRecon — recon only, no attack code.*

</div>
