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
3. Require status checks to pass before merging. Select the actual stable check names emitted by the latest successful CI run, including:
   - Tests (all required OS/Python matrix jobs).
   - Ruff and Bandit.
   - Coverage threshold.
   - Dependency review (pull requests).
   - Dependency audit and secret scanning where their check names are available and stable.
4. Require branches to be up to date before merging if the team can tolerate the additional CI reruns.
5. Block force pushes and branch deletion.
6. Do not grant broad bypass permissions. Keep bypass actors empty or narrowly limited to a documented emergency role.
7. Keep the existing default-setup CodeQL scanning enabled and review alerts under **Security → Code scanning**.

If GitHub reports a status context with a different name, use the exact check name displayed on a successful pull request. Do not guess required context strings: a nonexistent required check can block all merges.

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
3. Open a test PR and verify that merging is blocked until required checks pass and approval requirements are met.
4. Confirm a direct push to `main` is rejected for ordinary contributors.
5. Confirm native push protection blocks a test secret pattern using GitHub's documented safe test procedure; never use a real credential.
6. Review the CodeQL alert page and ensure the default setup reports analysis for the intended languages.

## Access limitation

The connected GitHub integration used for this review can read repository rulesets but does not expose an administrative ruleset-write operation. The existing ruleset was not modified by this change. An owner or administrator must apply the server-side settings in GitHub's UI.
