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

- Added pull-request dependency review that fails when a proposed dependency change introduces a high-severity advisory.
- CI uploads the Cobertura XML coverage report for 14 days so reviewers can inspect measured coverage.
- GitHub branch protection and native secret-scanning/push-protection settings require repository administration permissions; verify them manually in repository Settings before treating enforcement as complete.


## CodeQL configuration correction on 2026-12-28

- An advanced CodeQL workflow conflicted with GitHub's default code-scanning setup, so the duplicate advanced workflow was removed.
- Do not add an advanced CodeQL workflow while default setup is enabled. Verify the active setup and alerts under Security → Code scanning; the connected integration could not verify the current default-setup state in this review.


## Scheduled provider smoke-check follow-up on 2026-12-28

- Extended the opt-in live provider contract workflow with a weekly Monday schedule (07:17 UTC), retaining explicit confirmation for manual dispatch.
- The scheduled job uses fixed public fixtures and read-only provider requests, has a 10-minute timeout, and requests only repository contents read permission.
- These checks remain outside pull-request CI to avoid flaky PR gates caused by third-party rate limits and outages.


## Repository governance review on 2026-12-28

- Inspected active repository ruleset `DGTS`: it targets all branches and enforces only deletion prevention and non-fast-forward prevention.
- The readable ruleset does not require pull requests or required CI checks. Direct branch-protection state could not be verified because the integration's branch-protection read returned HTTP 403.
- Added `docs/REPOSITORY_GOVERNANCE.md` with the recommended main-only ruleset, approval policy, stable required checks, native secret-protection steps, CodeQL verification, and post-change test procedure.
- The integration does not expose ruleset-write or native security-settings mutation operations. No server-side ruleset or secret-scanning setting was changed; a repository administrator must apply these settings in GitHub Settings.


## CI queue optimization review on 2026-12-28

- Reduced macOS coverage to a representative Python 3.12 job while retaining the full Python 3.10–3.13 matrix on Linux and Windows.
- This preserves a macOS compatibility signal while reducing queued runner demand from four jobs to one per run.


## Governance verification update on 2026-12-28

- PR #26 merged into `main` as `8a725f02f3478a215f1082b09a2345f7b3c0efe5`; no merge conflicts were reported.
- PR #26 verification completed successfully: the Linux/Windows Python 3.10–3.13 matrix, macOS Python 3.12, Ruff/Bandit, coverage threshold, PR dependency review, and aggregate `CI gate (required)` all succeeded (test run `52216517148`).
- PR #26 Gitleaks, dependency audit, SBOM, and Pillow security-watch workflows also completed successfully. The exact recommended required-check contexts `Gitleaks`, `audit`, and `CI gate (required)` are therefore confirmed on a successful PR run.
- The subsequent main push run `52216742571` has successful coverage, Ruff/Bandit, and completed Linux/Windows Python matrix jobs; its representative macOS Python 3.12 job remained queued at the latest check. Main-push Gitleaks, dependency audit, and SBOM workflows succeeded.
- The active `DGTS` ruleset remains present. Its configuration still needs administrator review to scope it to `refs/heads/main` and enable PR/status-check requirements. Native secret scanning/push protection and CodeQL default setup remain unverified and were not changed by this integration.
- The governance runbook now distinguishes the fully successful PR #26 evidence from the still-pending macOS job on the main push.


## Latest governance and post-merge verification (2026-12-28)

- PR #27 merged into `main` as `c275fa270c408feff42c7c254a45d85695caae5d`; GitHub reports the merge commit signature as verified.
- Direct ruleset inspection confirms `DGTS` is active, targets all branches (`~ALL`), and enforces only deletion and non-fast-forward prevention. No bypass actors are configured.
- The `main` branch API reports classic branch protection disabled, with required status-check enforcement off and no required contexts. PR reviews and required CI checks therefore remain unenforced by the observed GitHub controls.
- The latest main-push run completed Gitleaks, dependency audit, SBOM, Ruff/Bandit, coverage, all Linux/Windows matrix jobs, and CodeQL analysis for Python and GitHub Actions successfully. The Python 3.12 macOS runner remained queued at the latest observation; do not mark the aggregate test gate green until it completes.
- Native secret scanning and push protection are not verified by the Gitleaks workflow and still require administrator inspection.
- No server-side ruleset/security settings were changed because the connected integration has no corresponding write operation.
