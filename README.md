# RedOSINT — Passive OSINT Recon Toolkit

A passive, **read-only** OSINT reconnaissance toolkit for authorized red team engagements. Queries public data sources (DNS, WHOIS, certificate transparency logs, Wayback Machine, GitHub code search) and the Shodan InternetDB index. Performs **no port scanning, no exploitation, no brute-forcing** — only public-record lookups equivalent to what a normal browser would do.

## What you get

| File | Purpose |
|---|---|
| `osint_recon.py` | The recon engine. CLI tool. Accepts a `--domain` **or** an `--ip`. Outputs JSON + Markdown (+ optional PDF) reports. |
| `osint_dashboard.html` | A self-contained, offline HTML dashboard with 11 tabs. Drag-and-drop a `*_recon.json` in, or click "Open a sample dossier". |
| `sample_recon_output.json` | Example report — use it to try the dashboard without running the tool. |
| `view_dashboard.sh` | One-shot helper: runs a recon, then opens the dashboard with the freshest report. |
| `requirements.txt` | Python dependencies. |
| `README.md` | This file. |

## 1. Install

```bash
# Optional: only needed for view_dashboard.sh auto-open
sudo apt install -y xdg-utils

# Python dependencies
pip install -r requirements.txt --break-system-packages
```

Required Python packages: `dnspython`, `requests`, `python-whois`, `reportlab` (PDF export is optional; the tool still works without it).

## 2. Quick start

### Scan a domain

```bash
python3 osint_recon.py --domain example.com --output ./recon_out/example
```

By default this runs the **core** modules:
1. WHOIS lookup (graceful error if the domain has no record)
2. DNS enumeration (A, AAAA, MX, NS, TXT, SOA, CNAME)
3. Subdomain enumeration via crt.sh (Certificate Transparency)
4. Subdomain → IP resolution + `hosts.txt` export
5. Email pattern generator (generic patterns + sample addresses if you pass `--names`)
6. Search-dork generator (Google / GitHub / LinkedIn / Pastebin / StackOverflow — for manual review, not auto-executed)

### Scan an IP address

```bash
python3 osint_recon.py --ip 93.184.216.34 --output ./recon_out/ip --internetdb --fingerprint
```

The `--ip` mode is intentionally lighter: it runs **reverse DNS (PTR)**, **Shodan InternetDB** for the IP, and (if `--fingerprint` is set) a single passive HTTP GET to the IP and any PTR hostnames. It skips WHOIS / crt.sh / subdomain modules, which require a domain. The IP is validated; malformed values are rejected with a clear error.

### Use the helper

```bash
# Run recon + open the dashboard with the freshest report
./view_dashboard.sh --domain example.com --all

# IP target
./view_dashboard.sh --ip 93.184.216.34 --internetdb

# Just open an existing report
./view_dashboard.sh --report ./recon_out/example/example.com_recon.json
```

## 3. All CLI flags

| Flag | What it does |
|---|---|
| `--domain DOMAIN` | Target domain (e.g. `example.com`). Mutually required with `--ip`. |
| `--ip IP` | Target IPv4 / IPv6 address. Validated; rejected if malformed. |
| `--company NAME` | Company/org display name (used in dorks and the report header). |
| `--names [NAMES ...]` | Known employee full names to build sample email guesses (max 5). |
| `--output DIR` | Output directory (default `./osint_recon_out`). Created if missing. |
| `--skip-whois` | Skip WHOIS. |
| `--skip-dns` | Skip DNS enumeration. |
| `--skip-subdomains` | Skip crt.sh subdomain enumeration. |
| `--skip-resolve` | Skip resolving discovered subdomains to IPs. |
| `--wayback` | Query the Wayback Machine CDX index for historical URLs. |
| `--typosquat` | Generate lookalike domains and check which currently resolve. |
| `--fingerprint` | Passive tech fingerprint (one HTTP GET per live host). |
| `--internetdb` | Shodan InternetDB lookup per IP (free, no key). |
| `--github-search` | Search public GitHub code for the domain / company. |
| `--github-token TOKEN` | Optional GitHub token to raise search rate limits. |
| `--shodan-key KEY` | Your Shodan API key for full host lookups. |
| `--censys-id ID` / `--censys-secret SECRET` | Your Censys credentials. |
| `--pdf` | Also export a PDF report (requires `reportlab`). |
| `--all` | Enable every optional module at once. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | `argparse` error (bad flags, missing required input) |
| 2 | Filesystem error (unwritable output, name too long, etc.) |
| 130 | Interrupted (Ctrl-C) |

## 4. Outputs

All written to `--output DIR` (created automatically):

| File | What it is |
|---|---|
| `<target>_recon.json` | Full structured report — what the dashboard reads. |
| `<target>_recon.md` | Human-readable report. |
| `hosts.txt` | `hostname<TAB>ip[,ip...]` list for handing off to a separately authorized active-testing stage. |
| `subdomains.txt` | All discovered subdomains. |
| `live_subdomains.txt` | Subdomains that currently resolve. |
| `resolving_typosquats.txt` | Only emitted with `--typosquat`; lists lookalike domains that resolve. |
| `emails.txt` | Only emitted with `--names`; flat list of candidate addresses. |
| `<target>_recon.pdf` | Only emitted with `--pdf`. |

### JSON schema

Every report contains these top-level fields (all may be empty lists / dicts / `{"error": "..."}` placeholders):

| Field | Type | What it is |
|---|---|---|
| `target_domain` | string | Whatever you passed to `--domain` or `--ip`. |
| `company_name` | string\|null | From `--company`. |
| `timestamp` | string | UTC ISO 8601. |
| `whois` | dict | Public WHOIS. `{"error": "..."}` if lookup failed or no record. |
| `dns_records` | dict | Keyed by record type (A / AAAA / MX / NS / TXT / SOA / CNAME / PTR). |
| `subdomains` | list[str] | From crt.sh CT logs. |
| `resolved_hosts` | dict[str, list[str]] | `subdomain → [ips]`. |
| `email_patterns` | list[str] | Generic pattern strings. **Unverified guesses.** |
| `sample_emails` | list[str] | Built from `--names` input. **Unverified guesses.** |
| `search_dorks` | dict[str, list[str]] | Google / GitHub / LinkedIn / etc. queries for a human analyst. **Not auto-executed.** |
| `wayback_urls` | list[str] | Historical URLs from archive.org. |
| `typosquat_domains` | list[dict] | Each: `{domain, resolves, ips}`. |
| `tech_fingerprint` | dict[str, dict] | Each host: `{url, status_code, server, powered_by, generator, title, headers_of_interest}`. |
| `exposure_lookups` | dict[str, dict] | `ip → {internetdb|shodan|censys: {...}}` from already-collected third-party indices. |
| `github_code_hits` | list[dict] | Public code search results. `{query, error}` if a query failed. |
| `notes` | list[str] | Caveats, errors, and run-mode info. |

## 5. The dashboard

Open `osint_dashboard.html` in any modern browser — no server, no network calls, all data stays local.

**11 tabs (rail on the left):**

WHOIS · DNS Records · Subdomains · Wayback URLs · Typosquats · Tech Fingerprint · Exposure Lookups · GitHub Hits · Email Patterns · Search Dorks · Notes

**Behavior:**

- Drop any `*_recon.json` onto the page, or click "Choose file".
- Click "Open a sample dossier" to preview the layout without a real report.
- Each tab's rail shows a live count of items.
- Empty / missing data shows a contextual empty-state message — no broken tabs.
- Email Patterns and Dorks rows have a "copy" button to copy to clipboard.
- "Load different file" button (top-right of the dossier) returns to the empty state.

## 6. Project layout

```
RedOSINT/
├── osint_recon.py          # CLI recon engine
├── osint_dashboard.html    # Static HTML report viewer (11 tabs)
├── sample_recon_output.json
├── view_dashboard.sh       # Run recon + open dashboard helper
├── requirements.txt
└── README.md
```

## 7. Safety & scope

This tool is for **authorized testing only**. Before running it:

1. Get a signed **Rules of Engagement / scope document** that names the target.
2. Treat every output (subdomain, IP, email pattern, typosquat) as **unverified** until confirmed.
3. The `hosts.txt` export is intended to feed **separately authorized** active-testing tools (nmap, nuclei) — not this script. This script itself does not port-scan, exploit, or brute-force.
4. `--github-search` is rate-limited without a token; a 401/429 from GitHub is not a tool bug — supply `--github-token`.
5. `--wayback` queries `web.archive.org`; transient timeouts are normal — re-run later. Errors are captured in the JSON and shown in the dashboard as a friendly message.
6. `--internetdb` queries Shodan's free endpoint; IPs with no indexed data return `{"found": false}` — that's an API response, not a tool error.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Provide either --domain or --ip` | You passed neither flag. |
| `--ip must be a valid IPv4 or IPv6 address` | Bad IP literal. `ipaddress` module rejected it. |
| `Filesystem error: ...` (exit 2) | Output path unwritable or domain name too long for a filename. Pick a different `--output` or shorter target. |
| `Wayback Machine query failed: timed out` | `web.archive.org` unreachable. Re-run, or skip with `--skip-wayback` (no such flag — just omit `--wayback`). |
| `GitHub code search requires authentication` | Pass `--github-token YOUR_PAT` (no special scopes needed for public code search). |
| `Skipping PDF export: reportlab not installed` | `pip install reportlab --break-system-packages`, or just omit `--pdf`. |
| `python-whois not installed` | `pip install python-whois --break-system-packages`. |
| `dnspython not installed` | `pip install dnspython --break-system-packages`. |
| All WHOIS fields are `null` | You probably hit a TLD whose WHOIS server is rate-limiting or down. The tool returns `{"error": "no WHOIS record found..."}` in that case. |
| Dashboard tab shows "No data" empty state | That module wasn't enabled when you ran the recon. Re-run with the relevant flag (`--wayback`, `--fingerprint`, etc.). |
