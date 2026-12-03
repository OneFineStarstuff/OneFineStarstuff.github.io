# Main-branch ruleset remediation

**Repository:** OneFineStarstuff/OneFineStarstuff.github.io  
**Ruleset:** #First Ruleset (ID 3073436)  
**Purpose:** record the intended GitHub-hosted protection configuration after the CI release gate is stable.

This document is a configuration runbook. It does not itself change GitHub-hosted ruleset settings.

## Required changes

1. **Target only the default branch.** Set the branch include pattern to `~DEFAULT_BRANCH`. Remove `~ALL` and any redundant literal `refs/heads/main` entry. Keep the default branch as the single protected target.
2. **Remove creation and update restrictions.** Keep deletion protection and non-fast-forward protection. The `creation` and `update` rules interfere with normal branch lifecycle and pull-request delivery.
3. **Keep linear history and signed commits.** Permit only `squash` and `rebase` merge methods; do not permit merge commits while linear history is required.
4. **Require one stable status check.** After a successful run on the target branch, add `GIEN Release Gate / release-gate` to required status checks and keep strict up-to-date-branch enforcement enabled.
5. **Remove unverified deployment requirements.** The current simultaneous `Production`, `Preview`, and `github-pages` requirements are not supported by a verified, consistently produced deployment contract. Reintroduce a deployment rule only after the actual environment names and promotion order are validated.
6. **Remove unconditional integration bypasses.** The observed ruleset had 215 bypass actors, all set to `always`, including 211 integrations. Remove those entries. Do not grant automation an unconditional bypass.
7. **Align review settings with the maintainer model.** Keep approval count at zero while this remains a single-maintainer repository. Set code-owner review to false until a real `CODEOWNERS` file and independent code owners exist. Keep stale-review dismissal and thread-resolution requirements. Revisit one approval when an independent reviewer is available.
8. **Remove unconfigured coverage thresholds.** The current coverage rule has both parameters null. Re-enable it only after coverage is collected and a defensible baseline/threshold is committed.
9. **Keep CodeQL scanning.** Retain the CodeQL rule at the existing high-or-higher security-alert threshold and error alert threshold, subject to confirming that the CodeQL result is available for the protected branch.

## Intended rule set

| Control | Target setting |
|---|---|
| Branch scope | `~DEFAULT_BRANCH` only |
| Prevent deletion | Enabled |
| Block force push | Enabled |
| Require linear history | Enabled |
| Require signed commits | Enabled |
| Require pull request | Enabled |
| Required approvals | 0 until independent reviewer exists |
| Dismiss stale approvals | Enabled |
| Require review-thread resolution | Enabled |
| Require code-owner review | Disabled until CODEOWNERS and independent owners exist |
| Merge methods | Squash, rebase |
| Required status check | `GIEN Release Gate / release-gate` |
| Strict status checks | Enabled |
| Required deployments | Disabled pending environment verification |
| Unconditional integration bypass | None |
| Coverage rule | Disabled pending measured baseline |

## Apply and verify

1. Open **Settings → Rules → Rulesets → #First Ruleset**.
2. Apply the target settings above and save.
3. Confirm the ruleset still reports **Active** and its branch include list contains only `~DEFAULT_BRANCH`.
4. Confirm the bypass list no longer contains blanket integration entries.
5. Confirm the `GIEN Release Gate / release-gate` check has completed successfully on the default branch before making it required.
6. Open a test pull request and verify that the required check blocks merging when it fails and permits merging when it succeeds.

## Evidence boundary

The connected GitHub integration used for this remediation can read the ruleset but does not expose a ruleset-update operation. Repository workflow and test files can be changed through the repository contents API; the hosted ruleset settings must therefore be applied in GitHub Settings by an authorized maintainer.

The application and governance artefacts in this repository are a fictional simulation. Passing these software checks does not establish regulatory compliance, independent assurance, or regulator approval.
