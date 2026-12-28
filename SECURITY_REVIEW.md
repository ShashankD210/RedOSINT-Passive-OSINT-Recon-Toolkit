# Security and Engineering Review

Reviewed against the repository state on 2026-12-28.

## Scope and current design

RedOSINT is intentionally a passive reconnaissance utility. The current implementation uses public DNS, WHOIS, certificate-transparency, archive, GitHub, and third-party indexed-data sources. It does not implement port scanning, exploitation, or brute-force behavior. The local dashboard binds to loopback, checks the Host and Origin headers, requires a per-process token for scan requests, limits request size, serializes scans, applies a subprocess timeout, and removes temporary scan workspaces.

## Change made in this branch

- Make `--domain` and `--ip` a required mutually exclusive argparse group. Previously, supplying both silently selected the IP workflow and ignored the domain, which could produce a report for an unintended target.
- Add CLI regression tests for missing and conflicting target arguments.

## Recommendations

### High priority

1. **Keep the passive boundary enforceable.** Retain tests that assert the dashboard and CLI only invoke the documented passive workflows. Require explicit review for any future feature that adds direct host interaction, concurrency, or active probing.
2. **Add CI coverage for the dashboard's network boundary.** Extend tests to cover IPv4-mapped IPv6, IPv6 zone identifiers, unusual Host header casing/ports, malformed or duplicated Content-Length, and slow/incomplete request bodies. Consider a bounded request-thread policy if the dashboard is ever exposed beyond a single-user loopback workflow.
3. **Treat generated reports as sensitive.** Preserve restrictive file permissions, avoid logging credentials or full report contents, and document retention/deletion for local report directories.

### Medium priority

4. **Pin and review GitHub Actions.** Third-party actions are currently referenced by major version tags. For a stronger supply-chain posture, pin actions to reviewed full commit SHAs and automate update review.
5. **Add static checks.** Add Ruff (lint + import sorting) and Bandit or an equivalent targeted security scan, with narrow, reviewed suppressions rather than blanket exclusions.
6. **Improve dependency policy.** Keep the core lock and audit workflow. Review transitive dependency changes, and keep optional PDF dependencies isolated until the relevant advisory status and a real PDF-generation test are verified.
7. **Improve test portability.** Run the unit suite on Linux and Windows where supported, especially around file permissions, path handling, and local HTTP server behavior.

### Operational guidance

- Run only against assets covered by written authorization and scope.
- Keep the dashboard bound to 127.0.0.1; do not put it directly on a LAN or the public internet.
- Use environment variables or a secret manager for provider credentials, and never commit tokens or generated reconnaissance reports.
- Treat third-party exposure results and generated email patterns as unverified leads, not confirmed findings.
- Review dependency-audit and workflow results before merging; a passing scan is point-in-time evidence, not a guarantee of safety.

## Verification status

This review is based on source inspection. The GitHub connector can create the branch and commit, but this session has not executed the project's Python test suite or CI. The new tests should be confirmed by the repository's Actions run before merging.
