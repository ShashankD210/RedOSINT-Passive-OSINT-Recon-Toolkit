# RedOSINT — Passive OSINT Recon Toolkit

A passive, **read-only** OSINT reconnaissance toolkit for authorized red team engagements. Queries public data sources (DNS, WHOIS, certificate transparency logs, Wayback Machine, GitHub code search) and the Shodan InternetDB index. Performs **no port scanning, no exploitation, no brute-forcing** — only public-record lookups equivalent to what a normal browser would do.

## What you get

| File | Purpose |
|---|---|
| `osint_recon.py` | The recon engine. CLI tool. Accepts a `--domain` **or** an `--ip`. Outputs JSON, HTML, and Markdown (+ optional PDF) reports. |
| `osint_dashboard.html` | An HTML dashboard with local scan controls and report viewing when served by `web_dashboard.py`. |
| `web_dashboard.py` | Loopback-only local web server for starting passive domain/URL/IP scans from the dashboard. |
| `sample_recon_output.json` | Example JSON report for reviewing the report schema. |
| `view_dashboard.sh` | One-shot helper: runs a recon, then opens the dashboard with the freshest report. |
| `requirements.txt` | Python dependencies. |
| `README.md` | This file. |

## 1. Install

```bash
# Optional: only needed for view_dashboard.sh auto-open
sudo apt install -y xdg-utils

# Python dependencies (isolated from system Python)
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Core Python packages: `dnspython`, `requests`, and `python-whois` (Python 3.10–3.13 supported). PDF generation remains an opt-in code path but is intentionally not included in the supported dependency install. Do not install ReportLab/Pillow manually for production use yet: the latest Pillow release available on 2026-12-27 is affected by CVE-2026-137940, and the advisory has no fixed PyPI release available at this time. The core toolkit does not require Pillow or ReportLab.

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

Enable selected passive email and certificate policy checks with
`--security-posture`. It queries SPF using the existing TXT lookup, and adds
DMARC and CAA DNS lookups; with `--fingerprint`, it also reviews selected HTTP
security headers already captured by that request. These are configuration
observations, not vulnerability tests or proof of exploitability.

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

### Scan from the web dashboard

Start the local-only dashboard server:

```bash
python3 web_dashboard.py
```

Open the printed `http://127.0.0.1:8765/` address, then enter an authorized
domain, HTTP(S) URL, or IP address. URL input is reduced to its hostname; paths
and queries are not fetched. Domain scans run the same passive core modules as
the CLI. IP scans run reverse DNS. Optional checkboxes enable a public-host
HTTP fingerprint or Shodan InternetDB lookup. Fingerprinting is restricted to
public IPs, does not follow redirects, and reads at most 1 MB.
The DNS and HTTP security-posture option is enabled by default for domain scans;
it adds DMARC and CAA queries, while HTTP header checks require enabling the
separate fingerprint option. IP scans do not query domain DNS policy records.

The server binds only to `127.0.0.1`, requires same-origin authorization for
scan requests, and does not expose a public API or accept API credentials from
the browser. Provider credentials configured in the environment are inherited
by the local scan process. Reports are saved under
`~/.local/share/redosint/reports` by default; use `--output DIR` to choose a
different local directory. The dashboard applies a request-read timeout and
caps concurrent request handlers. Keep the server running only while using the
dashboard and stop it with Ctrl-C.

## 3. All CLI flags

| Flag | What it does |
|---|---|
| `--domain DOMAIN` | Target domain (e.g. `example.com`). Mutually required with `--ip`. |
| `--ip IP` | Target IPv4 / IPv6 address. Validated; rejected if malformed. |
| `--company NAME` | Company/org display name (used in dorks and the report header). |
| `--names [NAMES ...]` | Known employee full names to build sample email guesses (max 5). |
| `--output DIR` | Output directory (default `./osint_recon_out`). Created if missing. |
| `--retention-days N` | Delete generated report/export artifacts older than N days (default 30; 0 disables cleanup). |
| `--skip-whois` | Skip WHOIS. |
| `--skip-dns` | Skip DNS enumeration. |
| `--skip-subdomains` | Skip crt.sh subdomain enumeration. |
| `--skip-resolve` | Skip resolving discovered subdomains to IPs. |
| `--wayback` | Query the Wayback Machine CDX index for historical URLs. |
| `--typosquat` | Generate lookalike domains and check which currently resolve. |
| `--fingerprint` | Passive tech fingerprint (one HTTP GET per live host). |
| `--internetdb` | Shodan InternetDB lookup per IP (free, no key). |
| `--security-posture` | Review SPF, DMARC, CAA, and collected HTTP security headers. |
| `--github-search` | Search public GitHub code for the domain / company. |
| `--github-token TOKEN` | Optional GitHub token to raise search rate limits. Prefer `GITHUB_TOKEN` in the environment. |
| `--shodan-key KEY` | Your Shodan API key for full host lookups. Prefer `SHODAN_API_KEY` in the environment. |
| `--censys-id ID` / `--censys-secret SECRET` | Your Censys credentials. Prefer `CENSYS_API_ID` and `CENSYS_API_SECRET` in the environment. |
| `--pdf` | Also export a PDF report (requires `reportlab`). |
| `--all` | Enable every optional module at once, including security posture checks. |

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
| `<target>_recon.json` | Full structured report returned to the dashboard and available for external review. |
| `<target>_recon.html` | Standalone, offline-friendly HTML report with local advisor recommendations and complete report data. |
| `<target>_recon.md` | Human-readable report. |
| `hosts.txt` | `hostname<TAB>ip[,ip...]` list for handing off to a separately authorized active-testing stage. |
| `subdomains.txt` | All discovered subdomains. |
| `live_subdomains.txt` | Subdomains that currently resolve. |
| `resolving_typosquats.txt` | Only emitted with `--typosquat`; lists lookalike domains that resolve. |
| `emails.txt` | Only emitted with `--names`; flat list of candidate addresses. |
| `<target>_recon.pdf` | Only emitted with `--pdf`. |

On POSIX systems, generated report and export files are restricted to the
current user (`0600`); newly created output directories use `0700`. Existing
output-directory permissions are not changed. Reports can contain sensitive
reconnaissance data, so keep the output directory in an approved, access-
restricted location. Generated report and export artifacts older than 30 days
are deleted automatically when a report is written. Use --retention-days N to
change the window; --retention-days 0 disables cleanup. Unrelated files are
never removed by this cleanup routine.

### JSON schema

Every report contains these top-level fields (all may be empty lists / dicts / `{"error": "..."}` placeholders):

| Field | Type | What it is |
|---|---|---|
| `target_domain` | string | Whatever you passed to `--domain` or `--ip`. |
| `company_name` | string\|null | From `--company`. |
| `timestamp` | string | UTC ISO 8601. |
| `whois` | dict | Public WHOIS. `{"error": "..."}` if lookup failed or no record. |
| `dns_records` | dict | Keyed by record type (A / AAAA / MX / NS / TXT / SOA / CNAME / PTR); may include `lookup_errors` when a DNS query fails. |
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
| `security_posture` | list[dict] | Passive SPF / DMARC / CAA and collected HTTP-header observations. Each item has `status`, `title`, `evidence`, and `recommendation`; empty when no check was applicable. |
| `advisor_recommendations` | list[dict] | Local rules-based defensive suggestions derived from report evidence; does not contact an AI service. |
| `notes` | list[str] | Caveats, errors, and run-mode info. |

## 5. The dashboard

Run `python3 web_dashboard.py` and open its loopback URL to scan and view
reports. The dashboard no longer accepts report uploads or loads a bundled
sample dossier. Generated JSON and standalone HTML reports can be opened
separately for review; scan lookups use public data sources and reports stay
on the local machine.

**13 tabs (rail on the left):**

Rules-based Red Team Advisor · Security Posture · WHOIS · DNS Records · Subdomains · Wayback URLs · Typosquats · Tech Fingerprint · Exposure Lookups · GitHub Hits · Email Patterns · Search Dorks · Notes

**Behavior:**

- Start scans from the local dashboard scan form.
- Reports can be opened separately as JSON or standalone HTML; imported
  report files are not loaded into the dashboard session.
- Each tab's rail shows a live count of items.
- Empty / missing data shows a contextual empty-state message — no broken tabs.
- Email Patterns and Dorks rows have a "copy" button to copy to clipboard.
- "Start another scan" returns to the scan form.

## 6. Project layout

```
RedOSINT/
├── osint_recon.py          # CLI recon engine
├── osint_dashboard.html    # Static HTML report viewer (13 tabs)
├── web_dashboard.py        # Loopback-only dashboard scan server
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
7. Domain inputs are normalized and validated before lookup. Fingerprinting
   refuses hosts resolving to non-public IP addresses, does not follow redirects,
   and reads at most 1 MB of response content. Network egress controls remain
   recommended where DNS rebinding or untrusted local networks are in scope.
8. Configure provider credentials through the environment or an approved secret
   manager instead of command-line arguments; command-line values may be exposed
   in shell history or process listings.
9. The dashboard's Red Team Advisor uses transparent, local defensive rules; it
   is not a generative AI model and sends no report data to an AI service.
   Recommendations are leads for authorized human review, not confirmed
   vulnerabilities or instructions to test out-of-scope systems.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Provide either --domain or --ip` | You passed neither flag. |
| `--ip must be a valid IPv4 or IPv6 address` | Bad IP literal. `ipaddress` module rejected it. |
| `Filesystem error: ...` (exit 2) | Output path unwritable or domain name too long for a filename. Pick a different `--output` or shorter target. |
| `Wayback Machine query failed: timed out` | `web.archive.org` unreachable. Re-run later, or omit `--wayback` to avoid querying the archive. |
| `GitHub code search requires authentication` | Pass `--github-token YOUR_PAT` (no special scopes needed for public code search). |
| `Skipping PDF export: reportlab not installed` | PDF dependencies are intentionally excluded pending a fixed, audited Pillow release; omit `--pdf` for now. |
| `python-whois not installed` | Activate `.venv` and run `python -m pip install python-whois`. |
| `dnspython not installed` | Activate `.venv` and run `python -m pip install dnspython`. |
| All WHOIS fields are `null` | You probably hit a TLD whose WHOIS server is rate-limiting or down. The tool returns `{"error": "no WHOIS record found..."}` in that case. |
| Dashboard tab shows "No data" empty state | That module wasn't enabled when you ran the recon. Re-run with the relevant flag (`--wayback`, `--fingerprint`, etc.). |


## 9. Maintenance, dependency security, and releases

Core runtime and transitive dependencies are pinned in `requirements.lock`, included by `requirements.txt`.
The repository's CI runs unit and mocked-provider integration tests on Linux,
Windows, and macOS across supported Python versions. Live provider contract
checks run weekly against fixed public fixtures at crt.sh, the Wayback Machine,
and Shodan InternetDB, and can also be started manually through Actions → Live
provider contract tests → Run workflow by enabling `run_live_contracts`.
They are excluded from normal PR CI because external providers can rate-limit
or become unavailable; transient scheduled failures should be triaged as provider
availability signals rather than automatically treated as application regressions. A separate quality job runs
Ruff and Bandit; GitHub Actions are pinned to reviewed full commit SHAs.
CodeQL is managed through the repository's GitHub default code-scanning setup;
a duplicate advanced-configuration workflow is intentionally not included.
The dependency-review job blocks pull requests that introduce high-severity
dependency advisories. CI retains a Cobertura coverage report as a downloadable
14-day workflow artifact. A scheduled workflow runs `pip-audit` against the
supported core runtime dependencies. PDF export remains outside the supported install because the
currently available Pillow release has a published security advisory
(CVE-2026-137940) without a fixed PyPI release as of 2026-12-27. Keep that stack
disabled until a fixed release is available, pinned, audited, and covered by a
PDF-generation CI test. The daily Pillow security-watch workflow checks PyPI
and opens a review issue when a stable 13.1.0-or-newer release is published.
Dependabot checks Python packages and GitHub Actions weekly.
Review dependency update PRs and audit findings before merging; a clean audit
is a point-in-time result, not a guarantee that dependencies are vulnerability-free.

The current project version is recorded in `VERSION` and is available from
the CLI with `python osint_recon.py --version`. To publish a release, update
`VERSION`, commit the change, create a matching annotated tag (for example
`git tag -a v0.2.0 -m "RedOSINT 0.2.0"`), and push the tag. The release workflow
checks that the tag matches `VERSION`, generates an SPDX JSON SBOM, creates a
deterministic source archive from the tagged Git tree, and attaches both plus a
SHA-256 checksum manifest to the GitHub release. Rebuilding the same tagged
source archive produces the same archive bytes; the SBOM includes generation
metadata and is not itself claimed to be byte-for-byte reproducible.

Every push and pull request to `main` also runs Gitleaks against repository
history. A weekly scheduled scan checks the current history again. The SBOM
workflow runs on pushes, pull requests, and manual dispatch, and retains its
workflow artifact for 30 days. CI also runs branch coverage and enforces a
50% minimum baseline for `osint_recon.py` and `web_dashboard.py`; raise this
threshold as additional behavior is covered.

Generated scan output is local data and must not be committed. The repository
ignores the standard output directories, and previously committed sample scan
artifacts have been removed from Git tracking. The intentionally curated
`sample_recon_output.json` remains as a schema/example fixture.

### Secret protection and logging

Gitleaks runs in GitHub Actions, but repository-level push protection is a
separate GitHub setting. For this public repository, review
**Settings → Code security and analysis** and enable secret scanning and
push protection if the controls are available. Keep the workflow enabled even
after push protection is configured: it scans committed history, while push
protection blocks supported secret patterns before they are pushed. If a
credential is exposed, revoke or rotate it immediately; deleting the commit
alone does not invalidate the credential.

The CLI and dashboard emit structured JSON log records to stderr for lifecycle,
provider, fingerprint, and HTTP events. Records include UTC timestamps and
selected context fields. Exception messages are deliberately omitted because
they can contain URLs, query strings, or credentials. The CLI's human-readable
progress and completion summaries remain on stdout. Treat target identifiers
and local request metadata in logs as engagement-sensitive data.

For encrypted report backup and recovery guidance, see
[`docs/BACKUP_AND_RECOVERY.md`](docs/BACKUP_AND_RECOVERY.md).


### Repository governance

The current GitHub ruleset prevents branch deletion and force pushes, but additional server-side merge controls are recommended. See [the repository governance hardening checklist](docs/REPOSITORY_GOVERNANCE.md) for the observed configuration and administrator steps to require pull requests, enforce successful CI checks, and enable native secret scanning and push protection. These controls must be configured in GitHub Settings; Gitleaks CI is not a substitute for native push protection.
