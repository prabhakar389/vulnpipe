# vulnpipe: Automated Vulnerability Scan & Report Pipeline

Scans a network with **Nmap** and **OpenVAS/GVM**, then turns the raw results into a
**plain-English, severity-ranked report** that a non-technical business owner can read
and act on. Severity uses **CVSS** (scores are calculated from vectors when a scanner
only supplies the vector).

> **Legal / ethical:** only scan networks you own or have *written permission* to test.
> The tool enforces this with guards (below), but the responsibility is yours.

```
 targets ─► scope guard ─► Nmap ──────────┐
 (IP/CIDR)  (authz, ranges)               ├─► merge + dedupe ─► CVSS rank ─► grade ─► HTML / MD / JSON
                           OpenVAS (GMP) ─┘   plain-English rewrite
```

## Quick start (no scanners needed)

```bash
python3 -m vulnpipe demo            # builds a report from bundled sample scan data
open reports/demo-*/report.html     # (xdg-open on Linux)
python3 -m pytest -q                # 95 tests
```

## Real scan

```bash
# 1. Install
sudo apt install nmap                     # Nmap
pip install -r requirements.txt           # python-gvm (OpenVAS step only)
# OpenVAS/GVM: Kali -> `sudo apt install gvm && sudo gvm-setup`; or Greenbone Community Containers (Docker).

# 2. Credentials come from the environment, never the command line
export GVM_USERNAME=admin
export GVM_PASSWORD='...'                 # or leave unset to be prompted

# 3. Scan a LAB / owned network
python3 -m vulnpipe scan 192.168.56.0/24 \
    --authorized-by "Jane Owner" --business-name "Acme Dental" --profile standard
```

Outputs land in `reports/scan-<timestamp>/` (folder `0700`, files `0600`):

| File | For |
|---|---|
| `report.html` | The owner: grade, "Fix these first", plain-English cards, glossary |
| `report.md` | Quick read / ticket systems |
| `findings.json` | Other tools, dashboards, diffing scans over time |
| `raw/nmap.xml`, `raw/openvas.xml` | Evidence |
| `audit.log` | Who authorised what, when, exact commands run |

Other modes:

```bash
python3 -m vulnpipe report --nmap-xml raw/nmap.xml --openvas-xml raw/openvas.xml --scope 192.168.56.0/24
python3 -m vulnpipe scan 10.0.0.0/28 --authorized-by "Jane" --skip-openvas --yes --fail-on high   # cron / CI: exit 1 on High+
```

**Safe practice lab:** a VirtualBox *host-only* network (192.168.56.0/24) with
Metasploitable 2 and/or DVWA, kept off your real LAN. The bundled sample data mimics this.

**Scan profiles** (`--profile`): `quick` (top 100 ports) · `standard` (top 1000, default) ·
`full` (all 65535) · `vuln` (adds only NSE scripts that are *both* "vuln" and "safe").

## What "toughened" means here

| Risk | Control |
|---|---|
| Scanning something you shouldn't | Only literal IPs/CIDRs (no hostnames); private/loopback only unless `--allow-public`; link-local, multicast, reserved, `0.0.0.0` always blocked; `--max-hosts` cap (256); `--authorized-by` required and logged; interactive `YES` confirmation, or explicit `--yes` when non-interactive |
| Command / option injection | No shell ever; argv lists only; targets validated by `ipaddress`, `--` separator before targets; option-looking strings rejected |
| Results from outside scope | Findings for IPs outside the authorised ranges are discarded and noted in the report |
| Hostile scan data (malicious banner, hostile XML) | DTD/entity declarations and UTF-16 refused (XXE / billion-laughs); 100 MB cap; control and bidi characters stripped; port/IP/CVE fields strictly validated |
| XSS in the report | Every dynamic value HTML-escaped; **zero JavaScript**; CSP meta (`default-src 'none'`); Markdown values entity-escaped |
| Fragile devices (printers, old routers) | Gentle defaults: `-T3`, `--max-rate 300`, safe NSE only; never the intrusive `vuln` script category |
| Secrets | Creds via env/prompt only; `password` field hidden from `repr`; audit log strips secret keys |
| File tampering | `0700`/`0600` perms; refuses to write through symlinks (`O_NOFOLLOW`); unique run folders (no overwrite) |
| Orphaned scans | OpenVAS task+target always deleted in `finally`, including on timeout, error and Ctrl-C |
| Scanner failure | Default: **partial report with a visible "incomplete" warning, grade capped (never an A)**; `--strict` aborts instead |
| Hangs | Hard timeouts on Nmap and OpenVAS; polling deadline |
| Misleading output | Banner-only findings flagged "likely, please verify"; confirmed findings rank above guesses within a severity band; the report lists what was *not* checked |

## How findings become a report

1. **Nmap**: open services -> risky-service rules (Telnet, FTP, SMB, RDP, VNC, databases, Docker API, unencrypted web...) and old/backdoored versions (e.g. vsftpd 2.3.4). Each rule carries a CVSS vector and the score is *calculated*.
2. **OpenVAS**: results parsed from the GMP XML (min QoD 70); scores taken from the result, falling back to the NVT score, then to calculating from the vector.
3. **Merge**: the same service on the same host/port seen by both scanners becomes one issue (highest score wins, other advice kept under "Also on the same service"). The same weakness on many hosts is one issue listing every device.
4. **Rank**: severity -> confirmed before banner-guessed -> CVSS -> devices affected. Bands: Critical 9-10, High 7-8.9, Medium 4-6.9, Low 0.1-3.9.
5. **Plain English**: each issue gets *What we found / Why it matters / What to do / Fix within* (24-48 h, 1 week, 30 days, next maintenance). Jargon is rewritten; CVEs/vectors go in a collapsible "technical details" for the IT person.
6. **Grade A-F**: weighted points (Critical 25, High 10, Medium 3, Low 1, up to 3 devices each); any Critical caps at D, two or more Criticals = F.

## Layout

```
vulnpipe/
  cli.py          orchestration, exit codes     models.py     Finding / Host / Severity
  safety.py       scope, safe XML, audit, I/O   cvss.py       CVSS v3.x + v2 calculator
  nmap_scan.py    run + parse Nmap              openvas_scan.py   GMP driver + parser
  knowledge.py    rules + plain-English text    analyze.py    merge, rank, grade, report data
  report.py       HTML / Markdown / JSON
samples/          demo Nmap + OpenVAS XML, sample_report.html
tests/            95 tests (attack-style cases, fake GVM server)
```

Exit codes: `0` ok · `1` findings at/above `--fail-on` · `2` refused (scope/usage) · `3` scan/parse error · `130` interrupted.

## Extending

* New risky service: add a `ServiceRule` in `knowledge.py` (CVSS vector -> score is computed).
* Better plain-English for a scanner finding: add a row to `KEYWORD_RULES`.
* Trend reporting: diff two `findings.json` files by issue `title` + `affected`.
* PDF: print `report.html` from a browser (print CSS included).

## Known limits (honest list)

* Nmap/OpenVAS integration is verified with sample data and a fake GVM server in tests; run it against your own lab first, since GVM socket paths and report-format IDs vary slightly by install (`openvas_scan.py` constants; use `--gvm-host/--gvm-port` for TLS).
* IPv4 is the focus; IPv6 targets parse but the sample rules/tests are IPv4.
* Banner-based version checks can be wrong on back-ported distro packages; that's why they are labelled "likely".
* Not a penetration test; unauthenticated network scan only (no Wi-Fi, cloud, web app logic, or phishing).

## Web dashboard deployment (new)

This release includes a Streamlit dashboard (`app.py`) and Docker deployment files. The dashboard reuses the existing CLI/scanner/report engine. It supports sample report generation, authorised private-network scans, and HTML/Markdown/JSON downloads.

### Run locally

```bash
pip install -r requirements.txt
# Linux/macOS: export VULNPIPE_WEB_PASSWORD='use-a-long-unique-password'
# PowerShell: $env:VULNPIPE_WEB_PASSWORD='use-a-long-unique-password'
streamlit run app.py
```

### Deploy on an Ubuntu VPS

See [DEPLOYMENT.md](DEPLOYMENT.md) for the complete beginner guide. In short: install Docker Engine, copy/clone this folder, run `cp .env.example .env`, set a strong `VULNPIPE_WEB_PASSWORD`, then run `docker compose up -d --build`. The dashboard is bound to `127.0.0.1:8501`; use an SSH tunnel or an HTTPS reverse proxy.

**OpenVAS note:** Greenbone/OpenVAS is a separate service and is not bundled in this application image. Configure `GVM_HOST`, `GVM_PORT`, `GVM_USERNAME`, and `GVM_PASSWORD` to connect to a Greenbone instance on a private network. Nmap and demo-report features work without GVM.

**Safety:** the dashboard only accepts private/loopback targets, requires an explicit authorisation confirmation, and caps each scan request at 256 addresses. Only scan systems you own or have written permission to test. Do not expose port 8501 or GVM management ports directly to the public internet.
