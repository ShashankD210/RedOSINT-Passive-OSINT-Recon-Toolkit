# Repository governance and security settings

This checklist complements the repository's CI workflows. Workflow files can test code, scan dependencies, and detect committed secrets, but they cannot replace GitHub's server-side repository controls.

## Current observed configuration

Reviewed on 2026-12-28:

- The repository has an active branch ruleset named `DGTS`.
- Its include pattern is `~ALL` (all branches), with no exclusions.
- It enforces only branch deletion prevention and non-fast-forward prevention.
- It has no PR requirement, required status checks, or bypass actors (`current_user_can_bypass: never`).
- The latest GitHub branch endpoint reports `main` as protected but classic branch protection is disabled (`enabled: false`); required status-check enforcement is off and no contexts are configured there. The separate `DGTS` ruleset is active, but does not provide PR or required-check enforcement.
- CodeQL's default setup state could not be verified through the available integration. Do not add an advanced CodeQL workflow while default setup may be enabled; GitHub does not support running both configurations simultaneously.
- Gitleaks runs in Actions, but native secret scanning and push protection are separate repository security settings.

These observations are a point-in-time snapshot; re-check the settings after any administrator changes.

## Recommended ruleset for `main`

In **Settings → Rules → Rulesets**, edit the existing `DGTS` ruleset (or replace it with an equivalent ruleset) targeted only at `refs/heads/main`. Avoid applying stricter merge gates to every branch unless that is intentional.

Recommended configuration:

1. Enforcement status: **Active**.
2. Target branch include pattern: `refs/heads/main`; remove `~ALL`.
3. Require a pull request before merging.
   - Require at least one approval only if a second eligible maintainer/reviewer is available. A sole maintainer cannot satisfy a self-approval requirement.
   - Dismiss stale approvals when new commits are pushed.
   - Require approval of the most recent reviewable push where supported.
4. Require status checks to pass before merging. Use the exact check contexts from a successful pull request:
   - `Gitleaks` — verified successful on PR #25.
   - `audit` — verified successful on PR #25.
   - `CI gate (required)` — stable aggregate check covering the test matrix, Ruff/Bandit, coverage, and PR dependency review. **Verified successful on PR #26** (workflow run `52216517148`, including the macOS Python 3.12 job and the aggregate gate).

The three recommended required contexts (`Gitleaks`, `audit`, and `CI gate (required)`) have now each completed successfully on PR #26. They can be selected as required checks in the `DGTS` ruleset after confirming the exact displayed context names in GitHub Settings.
5. Treat the following as useful evidence/artifacts but not mandatory merge gates unless maintainers explicitly choose to require them:
   - `Generate SPDX SBOM` — SBOM artifact generation.
   - `Check for a fixed Pillow release` — advisory watch, not a code validation gate.
   - Weekly live provider contract checks — third-party availability checks, intentionally separate from PR gating.
6. Require branches to be up to date before merging if the team can tolerate the additional CI reruns.
7. Block force pushes and branch deletion.
8. Do not grant broad bypass permissions. Keep bypass actors empty or narrowly limited to a documented emergency role.

Use the exact check names shown on a successful pull request. A nonexistent required check can block all merges.

## Native secret protection

Under **Settings → Code security and analysis**:

- Enable secret scanning, if available for this repository.
- Enable push protection for supported secret types.
- Enable validity checks where available and appropriate.
- Keep the Gitleaks workflow enabled as an independent repository-history and pull-request check.

If a credential is exposed, revoke or rotate it immediately. Removing it from Git history does not invalidate it.

## CodeQL

Open **Security → Code scanning** and verify whether GitHub's default setup is enabled and reporting analysis for Python and GitHub Actions. Keep the default setup if it is already enabled. Only adopt advanced setup after deliberately disabling default setup and reviewing the migration; do not configure both at once. The connected integration could not verify the default-setup state during this review.

## Dependency and automation controls

- Keep Dependabot version updates and security updates enabled.
- Review dependency update PRs instead of auto-merging without tests.
- Keep GitHub Actions pinned to reviewed full commit SHAs.
- Grant workflows only the permissions they need; use read-only defaults and add write permissions only to jobs that publish artifacts or releases.
- Keep release publishing scoped to protected tags and validate tag/version equality.
- Review the weekly provider smoke run separately from deterministic PR CI because public providers can rate-limit or become unavailable.

## Verification after configuration

After an administrator applies the settings:

1. Re-open the ruleset and confirm its target is exactly `refs/heads/main`.
2. Confirm the PR requirement, approval policy, and exact required check contexts are active.
3. Open a test PR and verify that merging is blocked until `CI gate (required)`, `Gitleaks`, and `audit` pass and approval requirements are met.
4. Confirm a direct push to `main` is rejected for ordinary contributors.
5. Confirm native push protection blocks a test secret pattern using GitHub's documented safe test procedure; never use a real credential.
6. Review the CodeQL alert page and ensure the selected setup reports analysis for the intended languages.

## Access limitation

The connected GitHub integration used for this review can read repository rulesets but does not expose a ruleset-write or native security-settings mutation operation. The existing ruleset was not modified by this change. An owner or administrator must apply the server-side settings in GitHub's UI.


## Post-merge CI snapshot

Reviewed on 2026-12-28 for main commit `c275fa270c408feff42c7c254a45d85695caae5d`:

- `Gitleaks`, `audit`, and SPDX SBOM generation completed successfully on the main push.
- Coverage threshold, Ruff/Bandit, and the complete Linux/Windows Python 3.10–3.13 matrix succeeded.
- CodeQL analysis completed successfully for both GitHub Actions and Python.
- The representative Python 3.12 macOS job remained queued at the latest check. Treat the main-push test workflow and aggregate CI gate as pending until that job completes.


## Governance and CI re-verification after PR #27

Reviewed on 2026-12-28 against `main` commit `c275fa270c408feff42c7c254a45d85695caae5d`:

- PR #27 is merged; the merge commit signature is verified by GitHub.
- The active `DGTS` ruleset (`30625128`) targets all branches (`~ALL`), has no exclusions, and enforces only deletion prevention and non-fast-forward prevention. Bypass actors are empty and current-user bypass is `never`.
- The classic branch-protection endpoint reports `enabled: false`; required status checks enforcement is off and its context list is empty. There is currently no classic branch-protection required-check gate.
- On the main push, Gitleaks, dependency audit, SBOM, Ruff/Bandit, coverage, all Linux/Windows Python 3.10–3.13 jobs, and CodeQL analysis for Python and GitHub Actions completed successfully. Python 3.12 macOS remained queued at the latest observation, so the test workflow and aggregate CI gate are not yet confirmed green.
- Native GitHub secret scanning and push protection remain unverified; Gitleaks Actions success does not prove those settings are enabled.
- The integration exposes read operations for rulesets and branch protection but no ruleset-write or native security-settings mutation action. Server-side configuration remains an administrator task.
