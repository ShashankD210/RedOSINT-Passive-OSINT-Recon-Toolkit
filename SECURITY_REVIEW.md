# Security and Engineering Review

Reviewed against the repository state on 2026-12-28.

## Implemented in this branch

- Require exactly one CLI target and cover missing/conflicting target flags.
- Harden dashboard HTTP framing: require a single decimal Content-Length, reject transfer-encoding ambiguity, apply socket read timeouts, and cap concurrent handler threads.
- Add dashboard tests for hostile Host headers, duplicate Content-Length, malformed Content-Length, authorization, and report-workspace cleanup.
- Pin GitHub Actions checkout/setup-python references to verified full commit SHAs.
- Add Ruff and Bandit CI checks.
- Run the Python test suite on Linux and Windows for Python 3.10–3.13.
- Add a 30-day default retention window for generated reports and exports. --retention-days 0 disables cleanup; unrelated files are not eligible for deletion.
- Standardize third-party failure metadata without recording request URLs, response bodies, or credential-bearing exception strings. Surface provider failures in reports.

## Additional integration coverage recommended

1. Add opt-in live-provider contract tests behind explicit credentials and network flags; keep default CI deterministic and mocked.
2. Add a scheduled provider smoke job that validates public schema/status behavior without treating rate limits or transient outages as regressions.
3. Consider macOS CI if macOS is a supported deployment target.

## Operational guidance

- Run only against assets covered by written authorization and scope.
- Keep the dashboard bound to 127.0.0.1; do not expose it directly to a LAN or the public internet.
- Use environment variables or a secret manager for provider credentials, and never commit tokens or generated reconnaissance reports.
- Treat third-party exposure results and generated email patterns as unverified leads, not confirmed findings.
- Review dependency-audit and workflow results before merging; a passing scan is point-in-time evidence, not a guarantee of safety.

## Verification status

Regression and mocked-provider integration tests have been added. The GitHub Actions matrix and static-analysis jobs must complete before merging. This session did not execute the Python test suite locally.


## Follow-up review on 2026-12-28

- Fixed the manual release workflow so the dispatch-provided tag is passed to shell commands through an environment variable rather than interpolated into a `run:` script. The workflow now validates strict `vMAJOR.MINOR.PATCH` syntax and the exact `VERSION` match, and checkout no longer persists its token credentials.
- Added a regression test to prevent reintroducing direct shell interpolation of the workflow-dispatch tag.
- Corrected the README's Wayback troubleshooting text so it no longer refers to a nonexistent `--skip-wayback` option.


## CI portability and provider contract follow-up on 2026-12-28

- Extended the deterministic Python 3.10–3.13 test matrix to macOS in addition to Linux and Windows.
- Added opt-in live contract tests for crt.sh, Wayback Machine, and Shodan InternetDB using fixed benign fixtures. Normal CI remains mocked and deterministic.
- Added a manually dispatched workflow with an explicit boolean confirmation before making external provider requests. No API credentials are required or stored.
- Live checks validate response shape and domain scoping; transient provider outages and rate limits can still cause a live run to fail and should be investigated separately from deterministic CI.


## Supply-chain and operations follow-up on 2026-12-28

- Added Gitleaks history scanning on pushes and pull requests to main, plus a weekly scheduled scan. GitHub secret scanning and push protection remain repository settings and must be enabled by an administrator where available.
- Added SPDX JSON SBOM generation for pull requests, main-branch pushes, and manual runs; workflow artifacts are retained for 30 days.
- Release workflow now builds a deterministic Git archive from the validated tag, generates an SPDX SBOM, and publishes SHA-256 checksums alongside both release assets.
- Added branch coverage reporting with a 50% minimum threshold for the CLI and dashboard modules.
- Expanded JSON logging with lifecycle events for CLI scans and dashboard startup/shutdown. Exception messages are suppressed from structured logs to avoid leaking URLs or credentials.
- Added documented encrypted backup, restore validation, and deletion procedures for local reconnaissance reports.
- Initial coverage measurement was 53% overall (48% for the CLI module and 74% for the dashboard); set the initial enforced floor to 50% and raise it as tests are added. The cross-platform matrix and remaining checks must pass before merging.


## Continuous-analysis follow-up on 2026-12-28

- Added scheduled and change-triggered CodeQL analysis for Python and GitHub Actions.
- Added pull-request dependency review that fails when a proposed dependency change introduces a high-severity advisory.
- CI now uploads the Cobertura XML coverage report for 14 days so reviewers can inspect the measured coverage rather than relying only on ephemeral job logs.
- GitHub branch protection and native secret-scanning/push-protection settings require repository administration permissions; the connected GitHub integration could not inspect or modify those settings. Verify them manually in repository Settings before treating enforcement as complete.


## CodeQL configuration correction on 2026-12-28

- The first advanced CodeQL workflow uploaded valid SARIF, but GitHub rejected processing because the repository's CodeQL default setup is enabled. GitHub does not allow advanced-configuration SARIF uploads while default setup is active.
- Removed the duplicate `.github/workflows/codeql.yml` workflow rather than disabling the repository's existing default setup. CodeQL coverage should be managed in GitHub's Security → Code scanning settings; avoid enabling both default and advanced configurations simultaneously.
- The failed run was a configuration conflict, not a confirmed source-code vulnerability. Python and GitHub Actions extraction completed, but results could not be processed by GitHub.


## Scheduled provider smoke-check follow-up on 2026-12-28

- Extended the existing opt-in live provider contract workflow with a weekly Monday schedule (07:17 UTC), retaining the explicit boolean confirmation for manual dispatch.
- The scheduled job uses only fixed public fixtures and read-only provider requests, has a 10-minute timeout, and requests only repository contents read permission.
- These checks remain outside pull-request CI to avoid flaky PR gates caused by third-party rate limits and outages. Treat scheduled failures as provider availability/schema signals and inspect provider status before attributing them to application regressions.


## Repository governance review on 2026-12-28

- Inspected the active repository ruleset `DGTS`: it targets all branches and currently enforces only deletion prevention and non-fast-forward prevention.
- The connected GitHub integration could not read the default-branch branch-protection endpoint (HTTP 403 due to its permission scope), so direct branch-protection state could not be verified. The readable ruleset does not require pull requests or required CI checks.
- Added `docs/REPOSITORY_GOVERNANCE.md` with a scoped `main` ruleset recommendation, suggested stable CI gates, native secret-scanning/push-protection steps, and post-change verification procedure.
- The connected GitHub integration provides ruleset reads but no ruleset-write operation. No server-side ruleset or secret-scanning setting was changed; a repository administrator must apply the server-side settings in GitHub Settings.
- Existing default CodeQL setup remains the intended configuration. Do not add a parallel advanced CodeQL workflow while default setup is enabled.


## CI queue optimization review on 2026-12-28

- The latest main-branch test run showed Linux and Windows matrix jobs progressing or passing while all four macOS/Python combinations remained queued.
- Reduced macOS coverage to a representative Python 3.12 job while retaining the full Python 3.10–3.13 matrix on Linux and Windows. This preserves a macOS compatibility signal while reducing queued runner demand from four jobs to one per run.
- The full CI suite, including the reduced macOS matrix, must pass on the pull request before merge. This is a runner-capacity optimization, not a relaxation of Linux/Windows version coverage.
