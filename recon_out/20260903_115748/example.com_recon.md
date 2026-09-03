# OSINT Recon Report — example.com
_Generated: 2026-09-03T06:27:50.243472+00:00_

## WHOIS
```json
{
  "domain_name": "EXAMPLE.COM",
  "registrar": "RESERVED-Internet Assigned Numbers Authority",
  "creation_date": "1995-08-14T04:00:00+00:00",
  "expiration_date": "2027-08-13T04:00:00+00:00",
  "updated_date": "2026-08-14T08:01:43+00:00",
  "name_servers": [
    "ELLIOTT.NS.CLOUDFLARE.COM",
    "HERA.NS.CLOUDFLARE.COM"
  ],
  "emails": null,
  "org": null,
  "country": null,
  "status": [
    "clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited",
    "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
    "clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited"
  ]
}
```

## DNS Records
```json
{
  "A": [
    "172.66.147.243",
    "104.20.23.154"
  ],
  "AAAA": [
    "2606:4700:8d75:72db:f2a5:a67:ef6b:ff98"
  ],
  "MX": [
    "0 ."
  ],
  "NS": [
    "elliott.ns.cloudflare.com.",
    "hera.ns.cloudflare.com."
  ],
  "TXT": [
    "\"v=spf1 -all\"",
    "\"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9\""
  ],
  "SOA": [
    "elliott.ns.cloudflare.com. dns.cloudflare.com. 2413856909 10000 2400 604800 1800"
  ],
  "CNAME": []
}
```

## Subdomains (10 found via crt.sh)
- AS207960 Test Intermediate - example.com — unresolved
- dev.example.com — unresolved
- example.com — 104.20.23.154, 172.66.147.243
- m.example.com — unresolved
- m.testexample.com — 13.248.169.48, 76.223.54.146
- products.example.com — unresolved
- subjectname@example.com — unresolved
- support.example.com — unresolved
- user@example.com — unresolved
- www.example.com — 104.20.23.154, 172.66.147.243

## Typosquat/Lookalike Domains (29 of 45 candidates currently resolve)
**Currently resolving (review for phishing infrastructure):**
- `e-xample.com` → 172.67.130.200, 104.21.9.2
- `eample.com` → 76.223.54.146, 13.248.169.48
- `eaxmple.com` → 202.181.103.212, 157.7.236.66
- `eexample.com` → 96.38.240.54
- `ex-ample.com` → 172.67.154.24, 104.21.32.188
- `examle.com` → 95.211.136.186
- `examlpe.com` → 54.243.117.197, 13.223.25.84
- `exammple.com` → 13.223.25.84, 54.243.117.197
- `examp-le.com` → 172.234.27.224, 172.239.193.217, 172.237.159.210
- `exampe.com` → 172.239.194.227, 172.238.172.116, 172.239.194.117
- `exampel.com` → 192.64.151.235
- `exampl.com` → 199.191.50.184
- `exampld.com` → 207.207.210.50, 207.207.210.36, 207.207.210.23
- `examplee.com` → 162.248.211.18
- `examplle.com` → 104.21.25.153, 172.67.134.87
- `examplr.com` → 103.224.182.244
- `examplw.com` → 103.224.182.244
- `exampple.com` → 15.197.148.33, 3.33.130.190
- `exanple.com` → 172.67.128.140, 104.21.1.52
- `exaple.com` → 104.247.81.99
- `exapmle.com` → 103.224.182.243
- `exmaple.com` → 104.18.75.230, 104.18.74.230
- `exmple.com` → 67.210.233.131
- `exsmple.com` → 54.243.117.197, 13.223.25.84
- `exxample.com` → 172.67.144.240, 104.21.10.82
- `fxample.com` → 164.138.218.107
- `rxample.com` → 13.223.25.84, 54.243.117.197
- `wxample.com` → 172.239.194.117, 172.239.194.227, 172.238.172.116
- `xample.com` → 23.227.38.65

## Technology Fingerprint (single passive GET per host)
### example.com
```json
{
  "url": "https://example.com/",
  "status_code": 200,
  "server": "cloudflare",
  "powered_by": "",
  "headers_of_interest": {},
  "title": "Example Domain",
  "generator": ""
}
```
### m.testexample.com
```json
{
  "error": "host did not respond over HTTPS or HTTP"
}
```
### www.example.com
```json
{
  "url": "https://www.example.com/",
  "status_code": 200,
  "server": "cloudflare",
  "powered_by": "",
  "headers_of_interest": {},
  "title": "Example Domain",
  "generator": ""
}
```

## Exposure Lookups (InternetDB / Shodan / Censys — existing indexed data)
### 104.20.23.154
```json
{
  "internetdb": {
    "found": true,
    "ports": [
      80,
      443,
      2052,
      2053,
      2082,
      2083,
      2086,
      2087,
      2095,
      2096,
      8080,
      8443,
      8880
    ],
    "hostnames": [
      "infrastructure-services.dock.tech"
    ],
    "cpes": [
      "cpe:/a:cloudflare:cloudflare"
    ],
    "vulns": []
  }
}
```
### 13.248.169.48
```json
{
  "internetdb": {
    "found": true,
    "ports": [
      80,
      443
    ],
    "hostnames": [
      "staffremote.paxconstruction.com",
      "sleep.heartsforhope.org",
      "a904c694c05102f30.awsglobalaccelerator.com"
    ],
    "cpes": [],
    "vulns": []
  }
}
```
### 172.66.147.243
```json
{
  "internetdb": {
    "found": true,
    "ports": [
      80,
      443,
      2052,
      2053,
      2082,
      2083,
      2086,
      2087,
      2096,
      8080,
      8443,
      8880
    ],
    "hostnames": [
      "www.example.com",
      "example.com"
    ],
    "cpes": [
      "cpe:/a:cloudflare:cloudflare"
    ],
    "vulns": []
  }
}
```
### 76.223.54.146
```json
{
  "internetdb": {
    "found": true,
    "ports": [
      80,
      443
    ],
    "hostnames": [
      "autodiscover.vdml.com",
      "a904c694c05102f30.awsglobalaccelerator.com",
      "www.ofinovardweb.nubiola.com"
    ],
    "cpes": [],
    "vulns": []
  }
}
```

## GitHub Code Search (0 hits)
- _query `"example.com"` failed: GitHub code search requires authentication — pass --github-token with a personal access token (no special scopes needed for public code search)_

## Email Patterns (unverified — for manual confirmation only)
**Generic patterns:**
- `first.last@example.com`
- `firstlast@example.com`
- `flast@example.com`
- `first.l@example.com`
- `first@example.com`
- `last.first@example.com`
- `f.last@example.com`

## Search Dorks (manual analyst review — not auto-executed)
### Google General
- `site:example.com`
- `site:example.com filetype:pdf`
- `site:example.com filetype:xlsx OR filetype:docx OR filetype:pptx`
- `site:example.com intitle:"index of"`
- `"example.com" "confidential"`
- `"example.com" "internal use only"`

### Code Repos
- `site:github.com "example.com"`
- `site:github.com "example.com" password OR secret OR api_key`
- `site:gitlab.com "example.com"`
- `site:pastebin.com "example.com"`

### Social And People
- `site:linkedin.com/in "example.com"`
- `site:linkedin.com/company "example.com"`
- `site:twitter.com "example.com"`
- `site:x.com "example.com"`

### Job Postings Tech Stack
- `"example.com" careers "we use" OR "tech stack"`
- `site:stackoverflow.com "example.com"`
- `"example.com" site:indeed.com`

### Breach And Exposure Awareness
- `"example.com" site:haveibeenpwned.com`
- `"example.com" "leaked" OR "breach"`

## Notes
- All data sourced from public records (WHOIS/DNS/CT logs/Wayback/GitHub search) and, where enabled, a single passive GET per live host. Email addresses are UNVERIFIED pattern guesses, not harvested data — confirm through authorized channels before use. This tool performs no port scanning, exploitation, or brute forcing; hosts.txt/subdomains.txt are provided to hand verified in-scope targets to a separately authorized active-testing stage.