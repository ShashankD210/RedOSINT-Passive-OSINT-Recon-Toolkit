# Repository governance and security settings

This checklist complements the repository's CI workflows. Workflow files can test code, scan dependencies, and detect committed secrets, but they cannot replace GitHub's server-side repository controls.

## Current observed configuration

Reviewed on 2026-12-28:

- The repository has an active branch ruleset named `DGTS`.
- Its target is all branches (`~ALL`).
- It currently enforces branch deletion prevention and non-fast-forward prevention.
- The observed ruleset does **not** require pull requests or required status checks.
- The connected GitHub integration cannot read the default-branch branch-protection endpoint (HTTP 403 due to its permission scope), so direct branch-protection state could not be verified.
- CodeQL is managed through GitHub's default code-scanning setup. Do not add an advanced CodeQL workflow unless default setup is deliberately disabled first.
- Gitleaks runs in Actions, but native secret scanning and push protection are separate repository security settings.

These observations are a point-in-time snapshot; re-check the settings after any administrator changes.

## Recommended ruleset for `main`

In **Settings → Rules → Rulesets**, create or update a ruleset targeted only at `refs/heads/main` (avoid applying stricter merge gates to every branch unless that is intentional).

Recommended configuration:

1. Enforcement status: **Active**.
2. Require a pull request before merging.
   - Require at least one approval where a second maintainer is available.
   - Dismiss stale approvals when new commits are pushed.
   - Require approval of the most recent reviewable push where supported.
3. Require status checks to pass before merging. After the CI-gate workflow below has run successfully on a pull request, configure the exact job check contexts:
   - `CI gate (required)` — aggregates the complete Python 3.10–3.13 Ubuntu/Windows matrix, the representative macOS Python 3.12 job, Ruff/Bandit, coverage, and PR dependency review.
   - `Gitleaks` — secret scanning workflow job.
   - `audit` — dependency audit workflow job.
4. Treat the following as useful evidence/artifacts but not mandatory merge gates unless maintainers explicitly choose to require them:
   - `Generate SPDX SBOM` — SBOM artifact generation.
   - `Check for a fixed Pillow release` — advisory watch, not a code validation gate.
   - Weekly live provider contract checks — third-party availability checks, intentionally separate from PR gating.
5. Require branches to be up to date before merging if the team can tolerate the additional CI reruns.
6. Block force pushes and branch deletion.
7. Do not grant broad bypass permissions. Keep bypass actors empty or narrowly limited to a documented emergency role.
8. Keep the existing default-setup CodeQL scanning enabled and review alerts under **Security → Code scanning**.

Use the exact check names shown on a successful pull request. The aggregate `CI gate (required)` is designed to provide one stable required check for the internal test, quality, coverage, and dependency-review jobs. Do not require a guessed context or an entire workflow name if GitHub displays a different check context.

## Native secret protection

Under **Settings → Code security and analysis**:

- Enable secret scanning, if available for this repository.
- Enable push protection for supported secret types.
- Enable validity checks where available and appropriate.
- Keep the Gitleaks workflow enabled as an independent repository-history and pull-request check.

If a credential is exposed, revoke or rotate it immediately. Removing it from Git history does not invalidate it.

## Dependency and automation controls

- Keep Dependabot version updates and security updates enabled.
- Review dependency update PRs instead of auto-merging without tests.
- Keep GitHub Actions pinned to reviewed full commit SHAs.
- Grant workflows only the permissions they need; use read-only defaults and add write permissions only to jobs that publish artifacts or releases.
- Keep release publishing scoped to protected tags and validate tag/version equality.
- Review the weekly provider smoke run separately from deterministic PR CI because public providers can rate-limit or become unavailable.

## Verification after configuration

After an administrator applies the settings:

1. Re-open the ruleset and confirm its target is `refs/heads/main`.
2. Confirm the PR requirement and exact required check contexts are active.
3. Open a test PR and verify that merging is blocked until `CI gate (required)`, `Gitleaks`, and `audit` pass and approval requirements are met.
4. Confirm a direct push to `main` is rejected for ordinary contributors.
5. Confirm native push protection blocks a test secret pattern using GitHub's documented safe test procedure; never use a real credential.
6. Review the CodeQL alert page and ensure the default setup reports analysis for the intended languages.

## Access limitation

The connected GitHub integration used for this review can read repository rulesets but does not expose an administrative ruleset-write operation. The existing ruleset was not modified by this change. An owner or administrator must apply the server-side settings in GitHub's UI.
