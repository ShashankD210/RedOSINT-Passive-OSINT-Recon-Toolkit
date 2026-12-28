#!/usr/bin/env python3
"""
OSINT Recon Tool — Passive Reconnaissance for Authorized Red Team Engagements
===============================================================================

IMPORTANT: Use only against targets you are explicitly authorized to test
(signed rules of engagement / scope document). This tool performs PASSIVE
OSINT only — it queries public data sources (DNS, WHOIS, certificate
transparency logs) and generates structured search queries ("dorks") for
manual review. It does NOT scan, brute-force, exploit, or scrape private
data, and it does not automate login-walled platforms.

Modules:
  1. WHOIS lookup
  2. DNS enumeration (A, AAAA, MX, NS, TXT, SOA)
  3. Subdomain enumeration via certificate transparency (crt.sh)
  4. Subdomain -> IP resolution, with a plain hosts.txt export for handing off
     to a separately-authorized active-scanning stage (this tool does not
     scan ports or vulnerabilities itself — see note in module 9)
  5. Email pattern generator + common-format guesses (for manual verification)
  6. Search-dork generator (Google/LinkedIn/GitHub/Pastebin/social) — produces
     query strings/URLs for a human analyst to review manually
  7. Wayback Machine URL history (archive.org CDX API — passive, public archive)
  8. Lookalike/typosquat domain generator + DNS resolution check (passive)
  9. Passive tech fingerprint — a single normal HTTP GET per live host
     (equivalent to opening it in a browser), reading Server/title/meta-generator
  10. Optional exposure lookups against Shodan / Censys using YOUR OWN API
      credentials (these query data those services already collected — this
      tool does not scan hosts directly)
  11. Report generation (JSON + Markdown + PDF)

Out of scope by design: active port scanning, vulnerability scanning, exploitation,
and credential/brute-force testing. Those need their own authorization scope and
dedicated tools (e.g. nmap, nuclei) — this script exports a hosts.txt so you can
feed verified in-scope hosts straight into that next stage.

Requirements:
  python -m pip install -r requirements.txt

Usage:
  python3 osint_recon.py --domain example.com --company "Example Corp" --output ./recon_out
  python3 osint_recon.py --domain example.com --wayback --fingerprint --typosquat --pdf
  python3 osint_recon.py --domain example.com --shodan-key YOUR_KEY
"""

import argparse
import html
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import string
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional

MAX_FINGERPRINT_BYTES = 1_000_000
VERSION_FILE = Path(__file__).with_name("VERSION")
__version__ = VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else "0+unknown"
LOGGER = logging.getLogger("redosint")


def provider_failure(provider: str, exc: Exception) -> Dict[str, object]:
    """Safe provider diagnostic without URLs, response bodies, or credential strings."""
    retryable = isinstance(exc, (requests.Timeout, requests.ConnectionError, TimeoutError, socket.timeout))
    return {"provider": provider, "error": f"{provider} lookup failed",
            "error_type": type(exc).__name__, "retryable": retryable}


def record_provider_failure(failures, provider: str, exc: Exception) -> None:
    if failures is not None:
        failures.append(provider_failure(provider, exc))


class JsonLogFormatter(logging.Formatter):
    """Emit compact JSON log records with selected structured context."""

    CONTEXT_FIELDS = (
        "client_ip", "request", "target", "return_code", "target_host",
        "pinned_ip", "http_status", "scheme", "error_type", "event",
        "mode", "port", "subdomain_count", "provider_failure_count",
    )

    def format(self, record):
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field_name in self.CONTEXT_FIELDS:
            if hasattr(record, field_name):
                payload[field_name] = getattr(record, field_name)
        if record.exc_info and record.exc_info[1] is not None:
            # Exception messages can contain URLs, query strings, or credentials.
            # Keep the error class, not the potentially sensitive exception text.
            payload["error_type"] = type(record.exc_info[1]).__name__
        return json.dumps(payload, sort_keys=True)


def configure_logging():
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        root_logger.addHandler(logging.StreamHandler())
    for handler in root_logger.handlers:
        if not isinstance(handler.formatter, JsonLogFormatter):
            handler.setFormatter(JsonLogFormatter())
    root_logger.setLevel(logging.INFO)


def normalize_domain(domain: str) -> str:
    """Validate a DNS hostname and return its lowercase ASCII form."""
    value = domain.strip()
    if value.endswith("."):
        value = value[:-1]
    if not value or value.endswith("."):
        raise ValueError("domain must be a fully qualified hostname")
    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("domain is not a valid DNS hostname") from exc
    labels = normalized.split(".")
    if len(normalized) > 253 or len(labels) < 2:
        raise ValueError("domain must contain at least two valid DNS labels")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise ValueError("use --ip for an IP address")
    label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("domain contains an invalid DNS label")
    return normalized


def report_stem(target: str) -> str:
    """Create a filename-safe report stem from a target."""
    return re.sub(r"[^A-Za-z0-9.-]", "_", target).strip(".") or "target"


def restrict_file_permissions(path: Path) -> None:
    if os.name == "posix":
        path.chmod(0o600)


def resolve_public_addresses(host: str) -> List[str]:
    """Resolve once and return only an all-public address set.

    The returned addresses are used directly for the TCP connection, avoiding
    a second hostname lookup by the HTTP client (DNS-rebinding protection).
    """
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
        addresses = [str(literal)]
    except ValueError:
        try:
            addresses = sorted({
                ipaddress.ip_address(info[4][0]).compressed
                for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            })
        except (OSError, ValueError):
            return []

    parsed = [ipaddress.ip_address(address) for address in addresses]
    if not parsed or not all(address.is_global for address in parsed):
        return []
    return addresses


try:
    import requests
except ImportError:
    print("[!] Missing dependency: requests. Activate your virtual environment and run:\n    python -m pip install requests")
    sys.exit(1)

try:
    import dns.resolver
    HAVE_DNSPYTHON = True
except ImportError:
    HAVE_DNSPYTHON = False

try:
    import whois as pywhois
    HAVE_PYWHOIS = True
except ImportError:
    HAVE_PYWHOIS = False

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    HAVE_REPORTLAB = True
except ImportError:
    HAVE_REPORTLAB = False


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class ReconResult:
    target_domain: str
    company_name: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    whois: Dict = field(default_factory=dict)
    dns_records: Dict = field(default_factory=dict)
    subdomains: List[str] = field(default_factory=list)
    resolved_hosts: Dict[str, List[str]] = field(default_factory=dict)  # subdomain -> [ips]
    email_patterns: List[str] = field(default_factory=list)
    sample_emails: List[str] = field(default_factory=list)
    search_dorks: Dict[str, List[str]] = field(default_factory=dict)
    wayback_urls: List[str] = field(default_factory=list)
    typosquat_domains: List[Dict] = field(default_factory=list)
    tech_fingerprint: Dict[str, Dict] = field(default_factory=dict)
    exposure_lookups: Dict[str, Dict] = field(default_factory=dict)  # ip -> {internetdb/shodan/censys: {...}}
    github_code_hits: List[Dict] = field(default_factory=list)
    security_posture: List[Dict[str, str]] = field(default_factory=list)
    advisor_recommendations: List[Dict[str, str]] = field(default_factory=list)
    provider_failures: List[Dict[str, object]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# 1. WHOIS
# --------------------------------------------------------------------------

def run_whois(domain: str) -> Dict:
    print(f"[*] Running WHOIS lookup for {domain} ...")
    if not HAVE_PYWHOIS:
        return {"error": "python-whois not installed. Activate your virtual environment and run: python -m pip install python-whois"}
    try:
        w = pywhois.whois(domain)
        data = {}
        for key in ("domain_name", "registrar", "creation_date", "expiration_date",
                    "updated_date", "name_servers", "emails", "org", "country", "status"):
            val = w.get(key) if isinstance(w, dict) else getattr(w, key, None)
            if isinstance(val, (datetime,)):
                val = val.isoformat()
            elif isinstance(val, list):
                val = [str(v) for v in val]
            data[key] = val
        # python-whois returns all-None for failed lookups; flag it so the
        # dashboard doesn't show an empty "no data" table that looks like
        # a real (uninformative) record.
        if not any(v for v in data.values() if v):
            return {"error": f"no WHOIS record found for {domain}"}
        return data
    except Exception as e:
        return {"error": str(e)}


# --------------------------------------------------------------------------
# 2. DNS enumeration
# --------------------------------------------------------------------------

def run_dns_enum(domain: str, include_security_records: bool = False) -> Dict:
    print(f"[*] Enumerating DNS records for {domain} ...")
    results = {}
    if not HAVE_DNSPYTHON:
        results["error"] = "dnspython not installed. Activate your virtual environment and run: python -m pip install dnspython"
        return results

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
    if include_security_records:
        record_types.extend(["CAA", "DMARC"])
    resolver = dns.resolver.Resolver()
    query_errors = {}
    for rtype in record_types:
        try:
            query_name = f"_dmarc.{domain}" if rtype == "DMARC" else domain
            answers = resolver.resolve(
                query_name, "TXT" if rtype == "DMARC" else rtype, lifetime=5
            )
            results[rtype] = [str(r.to_text()) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            results[rtype] = []
        except Exception:
            results[rtype] = []
            query_errors[rtype] = "DNS query failed"
    if query_errors:
        results["lookup_errors"] = query_errors
    return results


# --------------------------------------------------------------------------
# 3. Subdomain enumeration via crt.sh (Certificate Transparency)
# --------------------------------------------------------------------------

def run_crtsh_subdomains(domain: str, failures=None) -> List[str]:
    domain = normalize_domain(domain)
    print(f"[*] Querying crt.sh certificate transparency logs for {domain} ...")
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=15, headers={"User-Agent": "osint-recon-tool"})
        resp.raise_for_status()
        entries = resp.json()
        for entry in entries:
            name_value = entry.get("name_value", "")
            for line in name_value.split("\n"):
                candidate = line.strip().lstrip("*.").rstrip(".")
                try:
                    candidate = normalize_domain(candidate)
                except ValueError:
                    continue
                if candidate == domain or candidate.endswith(f".{domain}"):
                    subdomains.add(candidate)
    except Exception as exc:
        LOGGER.warning("crt.sh lookup failed", extra={"error_type": type(exc).__name__})
        record_provider_failure(failures, "crt.sh", exc)
    return sorted(subdomains)


# --------------------------------------------------------------------------
# 4. Subdomain -> IP resolution + hosts.txt export for hand-off
# --------------------------------------------------------------------------

def resolve_hosts(subdomains: List[str], root_domain: str) -> Dict[str, List[str]]:
    """Resolve each discovered subdomain (plus the root domain) to its IPs.
    This is plain DNS resolution — the same lookup a browser does — not a scan."""
    print(f"[*] Resolving {len(subdomains)} host(s) to IP addresses ...")
    resolved = {}
    if not HAVE_DNSPYTHON:
        return resolved
    resolver = dns.resolver.Resolver()
    hosts = sorted(set(subdomains) | {root_domain})
    for host in hosts:
        try:
            answers = resolver.resolve(host, "A", lifetime=5)
            resolved[host] = [str(r.to_text()) for r in answers]
        except Exception:
            resolved[host] = []
    return resolved


def write_hosts_txt(resolved_hosts: Dict[str, List[str]], output_dir: Path) -> Path:
    """Plain-text hostname/IP list for handing off to a separately-authorized
    active-scanning stage (nmap, nuclei, etc.) — this tool does not scan itself."""
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = output_dir / "hosts.txt"
    with open(path, "w") as f:
        for host, ips in sorted(resolved_hosts.items()):
            if ips:
                f.write(f"{host}\t{','.join(ips)}\n")
            else:
                f.write(f"{host}\t(unresolved)\n")
    restrict_file_permissions(path)
    print(f"[+] Host list for next-stage tooling written: {path}")
    return path


# --------------------------------------------------------------------------
# 5. Email pattern generation (for manual verification, not automated harvesting)
# --------------------------------------------------------------------------

COMMON_PATTERNS = [
    "{first}.{last}@{domain}",
    "{first}{last}@{domain}",
    "{f}{last}@{domain}",
    "{first}.{l}@{domain}",
    "{first}@{domain}",
    "{last}.{first}@{domain}",
    "{f}.{last}@{domain}",
]


def generate_email_patterns(domain: str, sample_names: Optional[List[str]] = None) -> Dict[str, List[str]]:  # noqa: E741
    print(f"[*] Generating candidate email patterns for {domain} ...")
    patterns = [p.format(first="first", last="last", f="f", l="l", domain=domain) for p in COMMON_PATTERNS]

    samples = []
    if sample_names:
        for full_name in sample_names[:5]:
            parts = re.split(r"\s+", full_name.strip().lower())
            if len(parts) < 2:
                continue
            first, last = parts[0], parts[-1]
            first_initial, last_initial = first[0], last[0]
            for p in COMMON_PATTERNS:
                samples.append(p.format(
                    first=first, last=last, f=first_initial,
                    l=last_initial, domain=domain,
                ))

    return {"patterns": patterns, "samples": samples}


# --------------------------------------------------------------------------
# 6. Search dork generation (manual-review queries, no automated scraping)
# --------------------------------------------------------------------------

def generate_dorks(domain: str, company: Optional[str]) -> Dict[str, List[str]]:
    print("[*] Generating OSINT search dorks (for manual analyst review) ...")
    company_q = f'"{company}"' if company else f'"{domain}"'

    dorks = {
        "google_general": [
            f'site:{domain}',
            f'site:{domain} filetype:pdf',
            f'site:{domain} filetype:xlsx OR filetype:docx OR filetype:pptx',
            f'site:{domain} intitle:"index of"',
            f'{company_q} "confidential"',
            f'{company_q} "internal use only"',
        ],
        "code_repos": [
            f'site:github.com {company_q}',
            f'site:github.com "{domain}" password OR secret OR api_key',
            f'site:gitlab.com {company_q}',
            f'site:pastebin.com {company_q}',
        ],
        "social_and_people": [
            f'site:linkedin.com/in {company_q}',
            f'site:linkedin.com/company {company_q}',
            f'site:twitter.com {company_q}',
            f'site:x.com {company_q}',
        ],
        "job_postings_tech_stack": [
            f'{company_q} careers "we use" OR "tech stack"',
            f'site:stackoverflow.com "{domain}"',
            f'{company_q} site:indeed.com',
        ],
        "breach_and_exposure_awareness": [
            f'"{domain}" site:haveibeenpwned.com',
            f'"{domain}" "leaked" OR "breach"',
        ],
    }
    return dorks


# --------------------------------------------------------------------------
# 7. Wayback Machine URL history (archive.org CDX API — passive, public archive)
# --------------------------------------------------------------------------

def get_wayback_urls(domain: str, limit: int = 500, failures=None) -> List[str]:
    print(f"[*] Querying Wayback Machine CDX index for {domain} ...")
    urls = set()
    api = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "collapse": "urlkey",
        "limit": str(limit),
        "fl": "original",
    }
    try:
        resp = requests.get(api, params=params, timeout=20, headers={"User-Agent": "osint-recon-tool"})
        resp.raise_for_status()
        rows = resp.json()
        for row in rows[1:]:  # first row is the header ["original"]
            if row:
                urls.add(row[0])
    except Exception as exc:
        LOGGER.warning("Wayback lookup failed", extra={"error_type": type(exc).__name__})
        record_provider_failure(failures, "Wayback Machine", exc)
    return sorted(urls)


# --------------------------------------------------------------------------
# 8. Lookalike / typosquat domain generator (passive — DNS resolution only)
# --------------------------------------------------------------------------

def _typo_variants(name: str) -> List[str]:
    variants = set()
    letters = string.ascii_lowercase + string.digits + "-"

    # Character omission
    for i in range(len(name)):
        variants.add(name[:i] + name[i + 1:])
    # Adjacent transposition
    for i in range(len(name) - 1):
        variants.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
    # Character substitution (limited to keep the list manageable)
    keyboard_neighbors = {
        "a": "qsz", "b": "vghn", "c": "xdfv", "d": "erfcxs", "e": "wrsdf",
        "g": "ftyhbv", "i": "ujko", "l": "kop", "m": "njk", "n": "bhjm",
        "o": "iklp", "r": "edft", "s": "awedxz", "t": "rfgy", "u": "yhji",
    }
    for i, ch in enumerate(name):
        for sub in keyboard_neighbors.get(ch, ""):
            variants.add(name[:i] + sub + name[i + 1:])
    # Character insertion (double letter)
    for i, ch in enumerate(name):
        variants.add(name[:i] + ch + name[i:])
    # Hyphenation
    for i in range(1, len(name)):
        variants.add(name[:i] + "-" + name[i:])

    variants.discard(name)
    return [v for v in variants if v and set(v) <= set(letters)]


def generate_typosquats(domain: str, check_dns: bool = True, max_check: int = 60) -> List[Dict]:
    """Generates lookalike domains for the registered name and, optionally,
    checks which ones currently resolve — useful for spotting phishing
    infrastructure impersonating the target. DNS resolution only, no scanning."""
    print(f"[*] Generating typosquat/lookalike candidates for {domain} ...")
    parts = domain.split(".")
    if len(parts) < 2:
        return []
    name, tld = parts[0], ".".join(parts[1:])

    variants = sorted(set(_typo_variants(name)))[:max_check]
    results = []
    resolver = dns.resolver.Resolver() if HAVE_DNSPYTHON else None

    for variant in variants:
        candidate = f"{variant}.{tld}"
        entry = {"domain": candidate, "resolves": False, "ips": []}
        if check_dns and resolver:
            try:
                answers = resolver.resolve(candidate, "A", lifetime=3)
                entry["resolves"] = True
                entry["ips"] = [str(r.to_text()) for r in answers]
            except Exception:
                pass
        results.append(entry)
        if check_dns:
            time.sleep(0.05)

    # Surface the resolving ones first — those are the ones worth a human look.
    results.sort(key=lambda r: (not r["resolves"], r["domain"]))
    return results


# --------------------------------------------------------------------------
# 9. Passive tech fingerprint — single normal GET per live host
# --------------------------------------------------------------------------

GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _request_pinned_http(host: str, address: str, scheme: str, timeout: int):
    """Make one GET to a pinned IP while preserving Host and TLS SNI."""
    port = 443 if scheme == "https" else 80
    host_header = f"[{host}]" if ":" in host else host

    class PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.create_connection((address, port), self.timeout)

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            raw_socket = socket.create_connection((address, port), self.timeout)
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=host)

    connection_type = PinnedHTTPSConnection if scheme == "https" else PinnedHTTPConnection
    connection = connection_type(host, port=port, timeout=timeout)
    try:
        connection.request(
            "GET", "/", headers={
                "Host": host_header,
                "User-Agent": "Mozilla/5.0 (osint-recon-tool)",
                "Accept": "text/html,*/*;q=0.8",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = response.read(MAX_FINGERPRINT_BYTES)
        return response, body
    finally:
        connection.close()


def fingerprint_host(host: str, timeout: int = 8) -> Dict:
    """Fetch public HTTP metadata using a DNS-pinned, single-request connection.

    Every resolved address must be globally routable. The TCP connection is
    made to that exact validated address; redirects are never followed and the
    response body is capped. HTTPS still verifies the original hostname.
    """
    addresses = resolve_public_addresses(host)
    if not addresses:
        return {"error": "host does not resolve exclusively to public IP addresses"}

    for scheme in ("https", "http"):
        for address in addresses:
            try:
                response, body = _request_pinned_http(host, address, scheme, timeout)
                headers = response.headers
                charset = headers.get_content_charset() or "utf-8"
                page = body.decode(charset, errors="replace")
                title_match = TITLE_RE.search(page)
                gen_match = GENERATOR_RE.search(page)
                result = {
                    "url": f"{scheme}://{host}/",
                    "status_code": response.status,
                    "server": headers.get("Server", ""),
                    "powered_by": headers.get("X-Powered-By", ""),
                    "headers_of_interest": {
                        key: value for key, value in headers.items()
                        if key.lower() in (
                            "content-security-policy",
                            "strict-transport-security",
                            "x-frame-options",
                        )
                    },
                    "title": re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else "",
                    "generator": gen_match.group(1) if gen_match else "",
                }
                LOGGER.info("HTTP fingerprint completed", extra={
                    "target_host": host, "pinned_ip": address, "http_status": response.status,
                })
                return result
            except (OSError, http.client.HTTPException, TimeoutError, UnicodeError) as exc:
                LOGGER.debug("Fingerprint endpoint failed", extra={
                    "target_host": host, "pinned_ip": address, "scheme": scheme,
                    "error_type": type(exc).__name__,
                })
                continue
            except Exception as exc:
                LOGGER.warning("Fingerprint request failed", extra={
                    "target_host": host, "pinned_ip": address, "scheme": scheme,
                    "error_type": type(exc).__name__,
                })
                continue
    return {"error": "host did not respond over HTTPS or HTTP"}


def fingerprint_hosts(hosts: List[str], max_hosts: int = 15, failures=None) -> Dict[str, Dict]:
    print(f"[*] Fingerprinting up to {max_hosts} live host(s) via a single GET each ...")
    fingerprints = {}
    for host in hosts[:max_hosts]:
        fingerprints[host] = fingerprint_host(host)
        if fingerprints[host].get('error') and failures is not None:
            failures.append({'provider': 'HTTP fingerprint', 'target': host,
                             'error': 'HTTP fingerprint failed', 'error_type': 'EndpointUnavailable',
                             'retryable': True})
        time.sleep(0.2)
    return fingerprints


# --------------------------------------------------------------------------
# 10. Shodan InternetDB (free, no key) — passive lookup of already-collected data
# --------------------------------------------------------------------------

def query_internetdb(ip: str) -> Dict:
    """Shodan's free InternetDB endpoint — no API key needed. Returns whatever
    Shodan has already indexed for this IP (open ports, CPEs, known CVEs).
    This reads an existing dataset; it does not scan the host itself."""
    try:
        resp = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        data = resp.json()
        return {
            "found": True,
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "cpes": data.get("cpes", []),
            "vulns": sorted(data.get("vulns", [])),
        }
    except Exception as exc:
        return provider_failure("Shodan InternetDB", exc)


# --------------------------------------------------------------------------
# 11. GitHub code search — public code mentioning the domain/company (leak awareness)
# --------------------------------------------------------------------------

def search_github_code(domain: str, company: Optional[str], github_token: Optional[str] = None, failures=None) -> List[Dict]:
    """Searches GitHub's public code search API for the domain, surfacing
    hits that may indicate leaked config/secrets referencing it. Uses
    GitHub's own public API — no scraping, no cloning of private repos."""
    print(f"[*] Searching public GitHub code for mentions of {domain} ...")
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    findings = []
    queries = [f'"{domain}"']
    for q in queries:
        try:
            resp = requests.get(
                "https://api.github.com/search/code",
                params={"q": q, "per_page": 15},
                headers=headers, timeout=15,
            )
            if resp.status_code in (401, 403):
                findings.append({"query": q, "error": "GitHub code search requires authentication or is rate limited"})
                if failures is not None:
                    failures.append({"provider": "GitHub Code Search", "error": "Authentication or rate limit rejected the request",
                                     "error_type": "HTTPAuthOrRateLimit", "retryable": resp.status_code == 403})
                continue
            resp.raise_for_status()
            items = resp.json().get("items", [])
            for item in items:
                findings.append({
                    "query": q,
                    "repo": item.get("repository", {}).get("full_name"),
                    "path": item.get("path"),
                    "url": item.get("html_url"),
                })
        except Exception as exc:
            findings.append({"query": q, **provider_failure("GitHub Code Search", exc)})
            record_provider_failure(failures, "GitHub Code Search", exc)
        time.sleep(1)
    return findings


# --------------------------------------------------------------------------
# 12. Optional exposure lookups against Shodan / Censys (your own API creds)
# --------------------------------------------------------------------------

def query_shodan(ip: str, api_key: str) -> Dict:
    """Reads Shodan's already-collected public dataset for this IP.
    Requires the analyst's own Shodan API key. Does not scan the host itself."""
    try:
        resp = requests.get(f"https://api.shodan.io/shodan/host/{ip}",
                             params={"key": api_key}, timeout=15)
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        data = resp.json()
        return {
            "found": True,
            "org": data.get("org"),
            "os": data.get("os"),
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "vulns": sorted(data.get("vulns", [])) if data.get("vulns") else [],
        }
    except Exception as exc:
        return provider_failure("Shodan", exc)


def query_censys(ip: str, api_id: str, api_secret: str) -> Dict:
    """Reads Censys's already-collected public dataset for this IP.
    Requires the analyst's own Censys API credentials."""
    try:
        resp = requests.get(
            f"https://search.censys.io/api/v2/hosts/{ip}",
            auth=(api_id, api_secret), timeout=15
        )
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        data = resp.json().get("result", {})
        services = data.get("services", [])
        return {
            "found": True,
            "autonomous_system": data.get("autonomous_system", {}).get("name"),
            "services": [{"port": s.get("port"), "service_name": s.get("service_name")} for s in services],
        }
    except Exception as exc:
        return provider_failure("Censys", exc)


def run_exposure_lookups(ips: List[str], use_internetdb: bool, shodan_key: Optional[str],
                          censys_id: Optional[str], censys_secret: Optional[str], failures=None) -> Dict[str, Dict]:
    exposure = {}
    unique_ips = sorted(set(ip for ip in ips if ip))
    if not unique_ips:
        return exposure
    print(f"[*] Running exposure lookups for {len(unique_ips)} unique IP(s) ...")
    for ip in unique_ips:
        entry = {}
        if use_internetdb:
            entry["internetdb"] = query_internetdb(ip)
            if entry["internetdb"].get("error") and failures is not None:
                failures.append({"target": ip, **entry["internetdb"]})
            time.sleep(0.3)
        if shodan_key:
            entry["shodan"] = query_shodan(ip, shodan_key)
            if entry["shodan"].get("error") and failures is not None:
                failures.append({"target": ip, **entry["shodan"]})
            time.sleep(1)
        if censys_id and censys_secret:
            entry["censys"] = query_censys(ip, censys_id, censys_secret)
            if entry["censys"].get("error") and failures is not None:
                failures.append({"target": ip, **entry["censys"]})
            time.sleep(1)
        if entry:
            exposure[ip] = entry
    return exposure


# --------------------------------------------------------------------------
# Report generation
# --------------------------------------------------------------------------

def write_flat_exports(result: ReconResult, output_dir: Path):
    """Simple newline-delimited exports for chaining into other tooling."""
    if result.subdomains:
        with open(output_dir / "subdomains.txt", "w") as f:
            f.write("\n".join(result.subdomains) + "\n")
        restrict_file_permissions(output_dir / "subdomains.txt")
        print(f"[+] subdomains.txt written ({len(result.subdomains)} hosts)")

    live_hosts = sorted(h for h, ips in result.resolved_hosts.items() if ips)
    if live_hosts:
        with open(output_dir / "live_subdomains.txt", "w") as f:
            f.write("\n".join(live_hosts) + "\n")
        restrict_file_permissions(output_dir / "live_subdomains.txt")
        print(f"[+] live_subdomains.txt written ({len(live_hosts)} responding hosts)")

    if result.sample_emails:
        with open(output_dir / "emails.txt", "w") as f:
            f.write("\n".join(sorted(set(result.sample_emails))) + "\n")
        restrict_file_permissions(output_dir / "emails.txt")
        print(f"[+] emails.txt written ({len(set(result.sample_emails))} candidates)")

    resolving_typosquats = [t["domain"] for t in result.typosquat_domains if t.get("resolves")]
    if resolving_typosquats:
        with open(output_dir / "resolving_typosquats.txt", "w") as f:
            f.write("\n".join(resolving_typosquats) + "\n")
        restrict_file_permissions(output_dir / "resolving_typosquats.txt")
        print(f"[+] resolving_typosquats.txt written ({len(resolving_typosquats)} live lookalikes — review for phishing infra)")


def build_markdown(result: ReconResult) -> str:
    lines = []
    lines.append(f"# OSINT Recon Report — {result.target_domain}")
    lines.append(f"_Generated: {result.timestamp}_\n")
    if result.company_name:
        lines.append(f"**Company:** {result.company_name}\n")

    lines.append("## WHOIS")
    lines.append("```json")
    lines.append(json.dumps(result.whois, indent=2, default=str))
    lines.append("```\n")

    lines.append("## DNS Records")
    lines.append("```json")
    lines.append(json.dumps(result.dns_records, indent=2, default=str))
    lines.append("```\n")

    lines.append(f"## Subdomains ({len(result.subdomains)} found via crt.sh)")
    for sd in result.subdomains:
        ips = result.resolved_hosts.get(sd, [])
        status = ", ".join(ips) if ips else "unresolved"
        lines.append(f"- {sd} — {status}")
    lines.append("")

    if result.wayback_urls:
        lines.append(f"## Wayback Machine URLs ({len(result.wayback_urls)} historical URLs)")
        for u in result.wayback_urls[:100]:
            lines.append(f"- {u}")
        if len(result.wayback_urls) > 100:
            lines.append(f"- _...and {len(result.wayback_urls) - 100} more (see JSON report)_")
        lines.append("")

    if result.typosquat_domains:
        resolving = [t for t in result.typosquat_domains if t["resolves"]]
        lines.append(f"## Typosquat/Lookalike Domains ({len(resolving)} of {len(result.typosquat_domains)} candidates currently resolve)")
        if resolving:
            lines.append("**Currently resolving (review for phishing infrastructure):**")
            for t in resolving:
                lines.append(f"- `{t['domain']}` → {', '.join(t['ips'])}")
        lines.append("")

    if result.tech_fingerprint:
        lines.append("## Technology Fingerprint (single passive GET per host)")
        for host, fp in result.tech_fingerprint.items():
            lines.append(f"### {host}")
            lines.append("```json")
            lines.append(json.dumps(fp, indent=2, default=str))
            lines.append("```")
        lines.append("")

    if result.exposure_lookups:
        lines.append("## Exposure Lookups (InternetDB / Shodan / Censys — existing indexed data)")
        for ip, entry in result.exposure_lookups.items():
            lines.append(f"### {ip}")
            lines.append("```json")
            lines.append(json.dumps(entry, indent=2, default=str))
            lines.append("```")
        lines.append("")

    if result.github_code_hits:
        lines.append(f"## GitHub Code Search ({len([h for h in result.github_code_hits if 'repo' in h])} hits)")
        for hit in result.github_code_hits:
            if "repo" in hit:
                lines.append(f"- [{hit['repo']}: {hit['path']}]({hit['url']})")
            elif "error" in hit:
                lines.append(f"- _query `{hit['query']}` failed: {hit['error']}_")
        lines.append("")

    lines.append("## Email Patterns (unverified — for manual confirmation only)")
    lines.append("**Generic patterns:**")
    for p in result.email_patterns:
        lines.append(f"- `{p}`")
    if result.sample_emails:
        lines.append("\n**Sample candidate addresses:**")
        for e in result.sample_emails:
            lines.append(f"- `{e}`")
    lines.append("")

    lines.append("## Search Dorks (manual analyst review — not auto-executed)")
    for category, queries in result.search_dorks.items():
        lines.append(f"### {category.replace('_', ' ').title()}")
        for q in queries:
            lines.append(f"- `{q}`")
        lines.append("")

    if result.provider_failures:
        lines.append("## Third-party Provider Failures")
        for failure in result.provider_failures:
            retry = "retryable" if failure.get("retryable") else "review configuration"
            lines.append(f"- {failure.get('provider', 'Provider')}: {failure.get('error', 'lookup failed')} "
                         f"({failure.get('error_type', 'UnknownError')}; {retry})")
        lines.append("")

    if result.notes:
        lines.append("## Notes")
        for n in result.notes:
            lines.append(f"- {n}")

    return "\n".join(lines)


def build_security_posture(result: ReconResult) -> List[Dict[str, str]]:
    """Assess selected defensive DNS and HTTP settings from passive evidence."""
    checks: List[Dict[str, str]] = []

    def add(status: str, title: str, evidence: str, recommendation: str) -> None:
        checks.append({
            "status": status,
            "title": title,
            "evidence": evidence,
            "recommendation": recommendation,
        })

    dns = result.dns_records
    query_errors = dns.get("lookup_errors", {})
    if "TXT" in dns and query_errors.get("TXT"):
        add(
            "info",
            "SPF lookup unavailable",
            "The TXT DNS query failed, so SPF policy could not be assessed.",
            "Retry the passive lookup and validate the DNS resolver's availability before drawing conclusions.",
        )
    elif "TXT" in dns:
        txt_records = [
            str(record).replace('" "', "").strip('"')
            for record in dns.get("TXT", [])
        ]
        spf_records = [record for record in txt_records if record.lower().startswith("v=spf1")]
        if not spf_records:
            add(
                "review",
                "SPF record not observed",
                "No SPF policy was present in the queried root-domain TXT records.",
                "If this domain sends email, verify all legitimate senders and consider publishing "
                "an SPF policy; confirm impact before enforcing a hard-fail policy.",
            )
        elif len(spf_records) > 1:
            add(
                "review",
                "Multiple SPF records observed",
                f"{len(spf_records)} SPF records were returned; receivers may treat this as a permerror.",
                "Consolidate authorized senders into one SPF record and validate it with your mail-security owner.",
            )
        elif re.search(r"(?:^|\s)[+?]all(?:\s|$)", spf_records[0], re.IGNORECASE):
            add(
                "review",
                "SPF policy uses a permissive all mechanism",
                "The observed SPF record ends with +all or ?all.",
                "Verify intended senders and adopt an appropriate SPF ending only after assessing "
                "delivery impact and testing in your environment.",
            )
        else:
            add(
                "observed",
                "SPF record observed",
                "A single SPF TXT record was returned; this check does not validate all includes or sender alignment.",
                "Periodically review authorized senders, DNS lookup limits, and alignment with DMARC.",
            )

    if "DMARC" in dns and query_errors.get("DMARC"):
        add(
            "info",
            "DMARC lookup unavailable",
            "The DMARC DNS query failed, so policy presence could not be assessed.",
            "Retry the passive lookup and validate the DNS resolver's availability before drawing conclusions.",
        )
    elif "DMARC" in dns:
        dmarc_records = [
            str(record).replace('" "', "").strip('"')
            for record in dns.get("DMARC", [])
            if str(record).strip('"').lower().startswith("v=dmarc1")
        ]
        if not dmarc_records:
            add(
                "review",
                "DMARC policy not observed",
                "No DMARC TXT policy was returned for _dmarc." + result.target_domain + ".",
                "If the domain sends email, establish reporting and a monitored rollout plan; "
                "move toward enforcement only after legitimate mail sources are aligned.",
            )
        elif len(dmarc_records) > 1:
            add(
                "review",
                "Multiple DMARC policies observed",
                f"{len(dmarc_records)} DMARC policies were returned.",
                "Verify the published policy and remove unintended duplicates according to your mail-security change process.",
            )
        elif re.search(r"(?:^|;)\s*p\s*=\s*none(?:;|$)", dmarc_records[0], re.IGNORECASE):
            add(
                "review",
                "DMARC is in monitoring mode",
                "The observed DMARC policy uses p=none.",
                "Review aggregate reports and alignment; consider a staged enforcement plan only when mail flows are understood.",
            )
        else:
            add(
                "observed",
                "DMARC policy observed",
                "A DMARC policy was returned; this check does not validate reporting destinations or alignment.",
                "Review policy coverage, aggregate reporting, and alignment as part of routine mail-security maintenance.",
            )

    if "CAA" in dns and query_errors.get("CAA"):
        add(
            "info",
            "CAA lookup unavailable",
            "The CAA DNS query failed, so certificate-issuance policy could not be assessed.",
            "Retry the passive lookup and validate the DNS resolver's availability before drawing conclusions.",
        )
    elif "CAA" in dns:
        if dns.get("CAA"):
            add(
                "observed",
                "CAA records observed",
                f"{len(dns['CAA'])} CAA record(s) were returned.",
                "Confirm the authorized certificate authorities and issuance/reporting directives match policy.",
            )
        else:
            add(
                "info",
                "No CAA record observed",
                "The CAA query returned no records; CAA is an optional certificate-issuance restriction.",
                "Consider restricting certificate issuance to approved authorities if that fits your certificate-management process.",
            )

    for host, fingerprint in result.tech_fingerprint.items():
        if not isinstance(fingerprint, dict) or fingerprint.get("error"):
            continue
        headers = {
            str(name).lower(): str(value)
            for name, value in (fingerprint.get("headers_of_interest") or {}).items()
        }
        missing = []
        if fingerprint.get("url", "").lower().startswith("https://") and not headers.get("strict-transport-security"):
            missing.append("Strict-Transport-Security")
        if not headers.get("content-security-policy"):
            missing.append("Content-Security-Policy")
        if not headers.get("x-frame-options") and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
            missing.append("X-Frame-Options or CSP frame-ancestors")
        if missing:
            add(
                "review",
                f"Review HTTP security headers for {host}",
                "The collected response did not include: " + ", ".join(missing) + ".",
                "Compare the response with your security-header baseline; apply headers appropriate "
                "to the application and test compatibility before deployment.",
            )
        else:
            add(
                "observed",
                f"Selected HTTP security headers observed for {host}",
                "The collected response included HSTS, CSP, and a clickjacking mitigation.",
                "Review directives, scope, and browser behavior; header presence alone does not establish effectiveness.",
            )

    return checks


def build_advisor_recommendations(result: ReconResult) -> List[Dict[str, str]]:
    """Generate transparent, local defensive recommendations from report data."""
    recommendations = []

    def add(priority: str, title: str, evidence: str, action: str) -> None:
        recommendations.append({
            "priority": priority,
            "title": title,
            "evidence": evidence,
            "action": action,
        })

    reported_vulnerabilities = sorted({
        vulnerability
        for exposure in result.exposure_lookups.values()
        for source in exposure.values()
        for vulnerability in source.get("vulns", [])
        if isinstance(vulnerability, str)
    })
    if reported_vulnerabilities:
        add(
            "high",
            "Validate indexed vulnerability references",
            f"Public exposure sources listed {len(reported_vulnerabilities)} vulnerability reference(s).",
            "Compare each reference with your authorized asset inventory and vendor advisories; "
            "prioritize supported patches and verify remediation through approved processes.",
        )

    resolving_lookalikes = [
        item.get("domain", "")
        for item in result.typosquat_domains
        if item.get("resolves") and item.get("domain")
    ]
    if resolving_lookalikes:
        add(
            "medium",
            "Review resolving lookalike domains",
            f"{len(resolving_lookalikes)} generated lookalike domain(s) resolved.",
            "Have the brand-protection or incident-response owner review ownership and "
            "possible impersonation; use registrar or hosting-provider reporting channels "
            "where appropriate.",
        )

    code_hits = [hit for hit in result.github_code_hits if hit.get("repo")]
    if code_hits:
        add(
            "high",
            "Review public code-search references",
            f"Public code search returned {len(code_hits)} matching result(s); a match does not prove a secret is exposed.",
            "Ask repository owners to verify whether any result contains sensitive material. "
            "If a credential is confirmed exposed, revoke and rotate it, then review access logs.",
        )

    if result.subdomains:
        add(
            "info",
            "Confirm discovered assets and scope",
            f"{len(result.subdomains)} hostname(s) were found in certificate-transparency data.",
            "Reconcile hostnames with the approved asset inventory and rules of engagement "
            "before any testing beyond these passive lookups.",
        )

    dns_types = {record_type.upper() for record_type in result.dns_records}
    has_mail_records = bool(dns_types.intersection({"MX", "TXT"}))
    if has_mail_records:
        add(
            "info",
            "Review email-domain protections",
            "Mail-routing or TXT records are present in the DNS results.",
            "Confirm SPF, DKIM, and DMARC policy and monitoring with the mail-security owner; "
            "validate any changes in a controlled rollout.",
        )

    if result.tech_fingerprint:
        add(
            "info",
            "Review exposed service metadata",
            f"Public HTTP metadata was collected for {len(result.tech_fingerprint)} host(s).",
            "Check that banners and framework metadata disclose no information beyond policy, "
            "and compare observed services with the approved baseline.",
        )

    review_checks = [check for check in result.security_posture if check["status"] == "review"]
    if review_checks:
        add(
            "medium",
            "Review passive security-posture checks",
            f"{len(review_checks)} DNS, email, or HTTP posture check(s) need review.",
            "Validate each item against organizational policy and asset context. "
            "These configuration observations are not proof of exploitability.",
        )

    if not recommendations:
        add(
            "info",
            "Confirm assessment scope and coverage",
            "The available report data did not trigger a specific advisor rule.",
            "Verify authorization, review which modules ran, and compare the report with "
            "your asset inventory; no finding here is proof that an asset is secure.",
        )

    return recommendations


def build_html_report(result: ReconResult) -> str:
    """Build a self-contained, escaped HTML report for offline review."""
    def escape(value):
        return html.escape(str(value), quote=True)

    rows = []

    def add_section(title: str, content: str) -> None:
        rows.append(f"<section><h2>{escape(title)}</h2>{content}</section>")

    add_section(
        "Assessment",
        f"<p><strong>Target:</strong> {escape(result.target_domain)}</p>"
        f"<p><strong>Generated:</strong> {escape(result.timestamp)}</p>"
        + (f"<p><strong>Organization:</strong> {escape(result.company_name)}</p>" if result.company_name else ""),
    )
    advisor_cards = "".join(
        "<article class='recommendation'>"
        f"<span class='priority {escape(item['priority'])}'>{escape(item['priority'])}</span>"
        f"<h3>{escape(item['title'])}</h3>"
        f"<p>{escape(item['evidence'])}</p>"
        f"<p><strong>Recommended action:</strong> {escape(item['action'])}</p>"
        "</article>"
        for item in result.advisor_recommendations
    )
    add_section(
        "Local rules-based Red Team Advisor",
        "<p>This transparent local advisor uses report evidence and defensive rules. "
        "It does not contact an AI service, execute tests, or establish that a vulnerability exists.</p>"
        + advisor_cards,
    )
    posture_rows = "".join(
        "<tr>"
        f"<td>{escape(check['status'])}</td>"
        f"<td>{escape(check['title'])}</td>"
        f"<td>{escape(check['evidence'])}</td>"
        f"<td>{escape(check['recommendation'])}</td>"
        "</tr>"
        for check in result.security_posture
    )
    add_section(
        "Passive security posture",
        "<p>Public DNS policy records and already-collected HTTP response headers. "
        "Review findings against the organization's configuration baseline.</p>"
        + (f"<table><thead><tr><th>Status</th><th>Check</th><th>Evidence</th>"
           f"<th>Suggested review</th></tr></thead><tbody>{posture_rows}</tbody></table>"
           if posture_rows else "<p>No posture checks were enabled or applicable.</p>"),
    )
    add_section("WHOIS", f"<pre>{escape(json.dumps(result.whois, indent=2, default=str))}</pre>")
    add_section("DNS records", f"<pre>{escape(json.dumps(result.dns_records, indent=2, default=str))}</pre>")
    add_section(
        f"Subdomains ({len(result.subdomains)})",
        "<ul>" + "".join(f"<li>{escape(host)}</li>" for host in result.subdomains) + "</ul>"
        if result.subdomains else "<p>No subdomains recorded.</p>",
    )
    add_section(
        "Exposure lookups",
        f"<pre>{escape(json.dumps(result.exposure_lookups, indent=2, default=str))}</pre>",
    )
    add_section(
        "Third-party provider failures",
        "<ul>" + "".join("<li>" + escape(
            f"{item.get('provider', 'Provider')}: {item.get('error', 'lookup failed')} "
            f"({item.get('error_type', 'UnknownError')})") + "</li>"
            for item in result.provider_failures) + "</ul>"
        if result.provider_failures else "<p>No provider failures recorded.</p>",
    )
    add_section(
        "Notes",
        "<ul>" + "".join(f"<li>{escape(note)}</li>" for note in result.notes) + "</ul>"
        if result.notes else "<p>No notes recorded.</p>",
    )
    add_section(
        "Complete report data",
        f"<details><summary>Expand complete JSON data</summary>"
        f"<pre>{escape(json.dumps(asdict(result), indent=2, default=str))}</pre></details>",
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>RedOSINT report — {escape(result.target_domain)}</title>"
        "<style>"
        "body{margin:0;background:#f4f7fb;color:#17263a;font:16px/1.6 system-ui,sans-serif}"
        "main{max-width:980px;margin:32px auto;padding:0 20px}"
        "header,section,.recommendation{background:#fff;border:1px solid #dce5ef;border-radius:14px;"
        "box-shadow:0 8px 26px #17365d0d;padding:22px;margin:16px 0}"
        "h1,h2,h3{line-height:1.25}h1{overflow-wrap:anywhere}h2{font-size:1.25rem}"
        ".recommendation{margin:12px 0;padding:16px}.priority{text-transform:uppercase;"
        "font-size:.75rem;font-weight:700;color:#245a82}.priority.high{color:#a63434}"
        ".priority.medium{color:#8b5a11}pre{white-space:pre-wrap;overflow-wrap:anywhere;"
        "background:#f4f7fb;padding:14px;border-radius:8px}li{overflow-wrap:anywhere}"
        "@media(max-width:600px){main{margin:14px auto;padding:0 12px}header,section{padding:16px}}"
        "</style></head><body><main>"
        f"<header><h1>RedOSINT report</h1><p>Passive assessment summary for {escape(result.target_domain)}</p></header>"
        + "".join(rows)
        + "</main></body></html>"
    )


def write_html_report(result: ReconResult, output_dir: Path) -> Path:
    html_path = output_dir / f"{report_stem(result.target_domain)}_recon.html"
    html_path.write_text(build_html_report(result), encoding="utf-8")
    restrict_file_permissions(html_path)
    print(f"[+] HTML report written: {html_path}")
    return html_path


def write_pdf_report(result: ReconResult, output_dir: Path):
    if not HAVE_REPORTLAB:
        print("[!] Skipping PDF export: reportlab not installed. "
              "Activate your virtual environment and run: python -m pip install reportlab")
        return

    pdf_path = output_dir / f"{report_stem(result.target_domain)}_recon.pdf"
    styles = getSampleStyleSheet()
    mono_style = ParagraphStyle("Mono", parent=styles["Code"], fontSize=8, leading=10)
    body = styles["Normal"]

    story = [
        Paragraph(f"OSINT Recon Report — {result.target_domain}", styles["Title"]),
        Paragraph(f"Generated: {result.timestamp}", body),
    ]
    if result.company_name:
        story.append(Paragraph(f"Company: {result.company_name}", body))
    story.append(Spacer(1, 16))

    def add_section(title, body_lines):
        story.append(Paragraph(title, styles["Heading2"]))
        for line in body_lines[:200]:
            story.append(Paragraph(line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), mono_style))
        story.append(Spacer(1, 10))

    add_section("WHOIS", [f"{k}: {v}" for k, v in result.whois.items()])
    add_section("DNS Records", [f"{k}: {', '.join(v) if isinstance(v, list) else v}" for k, v in result.dns_records.items()])
    add_section(f"Subdomains ({len(result.subdomains)})", result.subdomains)
    if result.typosquat_domains:
        resolving = [f"{t['domain']} -> {', '.join(t['ips'])}" for t in result.typosquat_domains if t["resolves"]]
        add_section(f"Resolving Typosquats ({len(resolving)})", resolving or ["None currently resolve."])
    add_section("Email Patterns", result.email_patterns)
    if result.sample_emails:
        add_section("Candidate Emails", result.sample_emails)
    for category, queries in result.search_dorks.items():
        add_section(f"Dorks — {category.replace('_', ' ').title()}", queries)
    if result.notes:
        add_section("Notes", result.notes)

    doc = SimpleDocTemplate(str(pdf_path), pagesize=letter)
    doc.build(story)
    restrict_file_permissions(pdf_path)
    print(f"[+] PDF report written: {pdf_path}")


def cleanup_old_reports(output_dir: Path, retention_days: int = 30, now=None) -> List[Path]:
    """Remove only known RedOSINT report/export artifacts beyond the retention window."""
    if retention_days <= 0 or not output_dir.exists():
        return []
    cutoff = (now if now is not None else time.time()) - retention_days * 86400
    exports = {"hosts.txt", "subdomains.txt", "live_subdomains.txt", "emails.txt", "resolving_typosquats.txt"}
    removed = []
    for path in output_dir.iterdir():
        if not path.is_file():
            continue
        owned = path.name.endswith(("_recon.json", "_recon.md", "_recon.html", "_recon.pdf")) or path.name in exports
        if owned:
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink()
                    removed.append(path)
            except OSError as exc:
                LOGGER.warning("Could not expire an old report", extra={"target": path.name, "error_type": type(exc).__name__})
    return removed


def write_reports(result: ReconResult, output_dir: Path, make_pdf: bool = False, retention_days: int = 30):
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    cleanup_old_reports(output_dir, retention_days)
    stem = report_stem(result.target_domain)
    result.security_posture = build_security_posture(result)
    result.advisor_recommendations = build_advisor_recommendations(result)

    json_path = output_dir / f"{stem}_recon.json"
    with open(json_path, "w") as f:
        json.dump(asdict(result), f, indent=2, default=str)
    restrict_file_permissions(json_path)
    print(f"[+] JSON report written: {json_path}")

    md_path = output_dir / f"{stem}_recon.md"
    with open(md_path, "w") as f:
        f.write(build_markdown(result))
    restrict_file_permissions(md_path)
    print(f"[+] Markdown report written: {md_path}")

    write_html_report(result, output_dir)
    write_flat_exports(result, output_dir)

    if make_pdf:
        write_pdf_report(result, output_dir)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def reverse_dns(ip: str) -> List[str]:
    """Reverse DNS (PTR) lookup for an IP — same lookup a browser does when
    you visit a host by IP, not a scan."""
    if not HAVE_DNSPYTHON:
        return []
    try:
        import dns.reversename
        rev = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(rev, "PTR", lifetime=5)
        return [str(r.to_text()).rstrip(".") for r in answers]
    except Exception:
        return []


def run_ip_recon(args) -> ReconResult:
    """Lightweight IP-only recon: reverse DNS + InternetDB + optional fingerprint."""
    ip = args.ip.strip()
    result = ReconResult(target_domain=ip, company_name=args.company)
    result.notes.append("IP-target mode: only reverse DNS, InternetDB, and (optionally) a single "
                         "passive HTTP fingerprint were performed. WHOIS / crt.sh / subdomain modules "
                         "require a domain and were skipped.")
    print(f"[*] IP target: {ip}")
    ptrs = reverse_dns(ip)
    result.resolved_hosts = {ip: []}
    result.dns_records = {"PTR": ptrs}
    if ptrs:
        result.notes.append(f"Reverse DNS: {ip} -> {', '.join(ptrs)}")

    if args.internetdb or args.shodan_key or (args.censys_id and args.censys_secret):
        result.exposure_lookups = run_exposure_lookups(
            [ip], use_internetdb=args.internetdb,
            shodan_key=args.shodan_key,
            censys_id=args.censys_id, censys_secret=args.censys_secret,
            failures=result.provider_failures,
        )

    if args.fingerprint:
        hosts = ptrs or [ip]
        result.tech_fingerprint = fingerprint_hosts(hosts, failures=result.provider_failures)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if ptrs:
        hosts_path = out_dir / "hosts.txt"
        hosts_path.write_text(
            "\n".join(f"{ip}\t{h}" for h in ptrs) + "\n"
        )
        restrict_file_permissions(hosts_path)

    return result


def main():
    configure_logging()
    parser = argparse.ArgumentParser(
        description="Passive OSINT recon tool for authorized red team engagements.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--domain", help="Target domain, e.g. example.com")
    target_group.add_argument("--ip", help="Target IP address, e.g. 93.184.216.34 (runs reverse DNS + InternetDB + optional fingerprint)")
    parser.add_argument("--company", help="Company/org display name, e.g. 'Example Corp'")
    parser.add_argument("--names", nargs="*", help="Optional known employee full names for email pattern samples")
    parser.add_argument("--output", default="./osint_recon_out", help="Output directory for reports")

    # Core modules (on by default)
    parser.add_argument("--skip-whois", action="store_true")
    parser.add_argument("--skip-dns", action="store_true")
    parser.add_argument("--skip-subdomains", action="store_true")
    parser.add_argument("--skip-resolve", action="store_true", help="Skip resolving discovered subdomains to IPs")

    # Optional modules (off by default — heavier/noisier or third-party dependent)
    parser.add_argument("--wayback", action="store_true", help="Query the Wayback Machine CDX index for historical URLs")
    parser.add_argument("--typosquat", action="store_true", help="Generate lookalike domains and check which currently resolve")
    parser.add_argument("--fingerprint", action="store_true", help="Passive tech fingerprint (one GET per live host)")
    parser.add_argument("--internetdb", action="store_true", help="Free Shodan InternetDB lookup per resolved IP (no key needed)")
    parser.add_argument(
        "--security-posture",
        action="store_true",
        help="Review SPF, DMARC, CAA, and collected HTTP security headers",
    )
    parser.add_argument("--github-search", action="store_true", help="Search public GitHub code for domain mentions")
    parser.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN"), help="GitHub token (prefer GITHUB_TOKEN env var)")
    parser.add_argument("--shodan-key", default=os.environ.get("SHODAN_API_KEY"), help="Shodan API key (prefer SHODAN_API_KEY env var)")
    parser.add_argument("--censys-id", default=os.environ.get("CENSYS_API_ID"), help="Censys API ID (prefer CENSYS_API_ID env var)")
    parser.add_argument("--censys-secret", default=os.environ.get("CENSYS_API_SECRET"), help="Censys API secret (prefer CENSYS_API_SECRET env var)")
    parser.add_argument("--pdf", action="store_true", help="Also export the report as a PDF")
    parser.add_argument("--all", action="store_true", help="Enable every optional module (including security posture checks)")

    parser.add_argument("--retention-days", type=int, default=30,
                        help="Delete generated report artifacts older than N days (0 disables cleanup)")
    args = parser.parse_args()
    if args.retention_days < 0:
        parser.error("--retention-days cannot be negative")
    if not args.domain and not args.ip:
        parser.error("Provide either --domain or --ip")
    if args.domain:
        try:
            args.domain = normalize_domain(args.domain)
        except ValueError as exc:
            parser.error(str(exc))
    if args.ip:
        try:
            args.ip = str(ipaddress.ip_address(args.ip.strip()))
        except ValueError:
            parser.error(f"--ip must be a valid IPv4 or IPv6 address, got: {args.ip!r}")
    if args.all:
        args.wayback = args.typosquat = args.fingerprint = True
        args.internetdb = args.github_search = args.pdf = args.security_posture = True

    LOGGER.info("recon started", extra={
        "event": "recon_started",
        "target": args.ip or args.domain,
        "mode": "ip" if args.ip else "domain",
    })
    print("=" * 70)
    print(" OSINT Recon Tool — Passive Reconnaissance")
    print(" Use only against explicitly authorized, in-scope targets.")
    print("=" * 70)

    if args.ip:
        result = run_ip_recon(args)
        write_reports(result, Path(args.output), make_pdf=args.pdf, retention_days=args.retention_days)
        print("\n[+] IP recon complete.")
        print(f"    Reports saved to: {Path(args.output).resolve()}")
        LOGGER.info("recon completed", extra={
            "event": "recon_completed",
            "target": args.ip,
            "mode": "ip",
            "provider_failure_count": len(result.provider_failures),
        })
        return

    result = ReconResult(target_domain=args.domain, company_name=args.company)
    result.notes.append("All data sourced from public records (WHOIS/DNS/CT logs/Wayback/GitHub search) "
                         "and, where enabled, a single passive GET per live host. Email addresses are "
                         "UNVERIFIED pattern guesses, not harvested data — confirm through authorized "
                         "channels before use. This tool performs no port scanning, exploitation, or "
                         "brute forcing; hosts.txt/subdomains.txt are provided to hand verified in-scope "
                         "targets to a separately authorized active-testing stage.")

    if not args.skip_whois:
        result.whois = run_whois(args.domain)
        if result.whois.get("error"):
            result.provider_failures.append({"provider": "WHOIS", "error": "WHOIS lookup failed",
                                             "error_type": "LookupError", "retryable": True})
        time.sleep(0.3)

    if not args.skip_dns:
        result.dns_records = run_dns_enum(args.domain, include_security_records=args.security_posture)
        for record_type in result.dns_records.get("lookup_errors", {}):
            result.provider_failures.append({"provider": f"DNS {record_type}", "error": "DNS lookup failed",
                                             "error_type": "ResolverError", "retryable": True})
        time.sleep(0.3)

    if not args.skip_subdomains:
        result.subdomains = run_crtsh_subdomains(args.domain, failures=result.provider_failures)
        time.sleep(0.3)

    if not args.skip_resolve:
        result.resolved_hosts = resolve_hosts(result.subdomains, args.domain)
        write_hosts_txt(result.resolved_hosts, Path(args.output))

    if args.wayback:
        result.wayback_urls = get_wayback_urls(args.domain, failures=result.provider_failures)

    if args.typosquat:
        result.typosquat_domains = generate_typosquats(args.domain)

    if args.fingerprint:
        live_hosts = [h for h, ips in result.resolved_hosts.items() if ips] or [args.domain]
        result.tech_fingerprint = fingerprint_hosts(live_hosts, failures=result.provider_failures)

    if args.internetdb or args.shodan_key or (args.censys_id and args.censys_secret):
        all_ips = [ip for ips in result.resolved_hosts.values() for ip in ips]
        result.exposure_lookups = run_exposure_lookups(
            all_ips, use_internetdb=args.internetdb,
            shodan_key=args.shodan_key,
            censys_id=args.censys_id, censys_secret=args.censys_secret,
            failures=result.provider_failures,
        )

    if args.github_search:
        result.github_code_hits = search_github_code(args.domain, args.company, args.github_token, failures=result.provider_failures)

    email_data = generate_email_patterns(args.domain, args.names)
    result.email_patterns = email_data["patterns"]
    result.sample_emails = email_data["samples"]

    result.search_dorks = generate_dorks(args.domain, args.company)

    write_reports(result, Path(args.output), make_pdf=args.pdf, retention_days=args.retention_days)

    print("\n[+] Recon complete.")
    print(f"    Subdomains found: {len(result.subdomains)}")
    if result.resolved_hosts:
        live = sum(1 for ips in result.resolved_hosts.values() if ips)
        print(f"    Currently responding to DNS: {live}/{len(result.resolved_hosts)}")
    print(f"    Reports saved to: {Path(args.output).resolve()}")
    LOGGER.info("recon completed", extra={
        "event": "recon_completed",
        "target": args.domain,
        "mode": "domain",
        "subdomain_count": len(result.subdomains),
        "provider_failure_count": len(result.provider_failures),
    })


if __name__ == "__main__":
    try:
        main()
    except (OSError, IOError) as e:
        print(f"[!] Filesystem error: {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        sys.exit(130)
