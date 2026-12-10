# PEAK hunt H1 - machine-user accounts pushing new branches that add or change workflows, composite actions or test files

> Limits: derived from the StepSecurity timeline blog (2026-12-08/09), Aikido Security (2026-12-07), HashiCorp HCSEC-2026-64 (2026-12-07, updated 2026-12-08) and BleepingComputer (2026-12-07). How the two HashiCorp bot credentials were first obtained is UNKNOWN; sources publish the bot logins, branch names, file names and the push-PR-delete pattern. GitHub audit-log field names below (`action`, `actor`, `repo`, `head_branch`) follow the enterprise audit-log stream; some exporters nest them under `data.`. Commands not run against a real org.

## Prepare

**Hypothesis.** If a long-lived machine-user token (PAT or bot password) in our GitHub org is stolen, the attacker will use it as HashiCorp's attackers did on 2026-12-05: push to a brand-new branch (never the default branch), add a `zz-`-prefixed workflow, a `zz_probe_*_test.go` file or edit a composite action, open a PR to trigger CI, then delete the branch and close the PR within minutes. Commits will be unsigned and the commit author name will be the bot's display name (HashiCorp: "Vault Automation", "HashiBot").

**ATT&CK.** T1078.004 (Valid Accounts: Cloud Accounts), T1195.001 (Compromise Software Dependencies and Development Tools), T1677 (Poisoned Pipeline Execution), T1070 (Indicator Removal).

**Data sources.** GitHub enterprise / org audit log (streamed to the SIEM), Sigma `../sigma/04_github_audit_probe_branch_or_machine_user_workflow_activity.yml`; endpoint file telemetry on runners and mirrors, Sigma `../sigma/03_workflow_or_go_test_file_with_probe_naming_written.yml`, KQL `../kql/k2_probe_workflow_files_and_terraform_lock_drift.kql`; YARA `../yara/hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar` on repo checkouts.

**Scope window.** 2026-11-01 to today for our own org (the attacker may test tokens before the noisy day); 2026-12-05 13:59-19:54 UTC for any interaction with the 12 affected hashicorp repos.

## Execute

1. Build the machine-user inventory: every account whose login matches bot naming (`bot`, `automation`, `ci`, `sync`, `release`) or that has no human owner. Record which repos and branches each one normally pushes to.
2. Pull 30 days of push / branch / PR / workflow-run events for those accounts:

```bash
# Author: Jarmi
# Org audit log via gh (requires admin:org / read:audit_log). Adjust phrase and pagination to your volume.
ORG=<your_org>
gh api -H "Accept: application/vnd.github+json" --paginate \
  "/orgs/$ORG/audit-log?phrase=actor:<bot_login>+created:>=2026-11-01&include=all&per_page=100" \
  | jq -r '.[] | [.["@timestamp"], .action, .actor, .repo, (.head_branch // .branch // .ref // ""), (.data.head_branch // "")] | @tsv'
```

3. Flag any event where the bot touched a branch outside its baseline, especially names matching `probe-\d+-`, `ci/envprobe-`, `ci/awsex-`, `ci/preview-env-`.
4. For each flagged branch, list the files changed in the commit (the branch may be deleted; the commit usually survives in PR refs):

```bash
# Author: Jarmi
gh api "/repos/$ORG/<repo>/pulls?state=closed&per_page=100" \
  | jq -r '.[] | select(.user.login=="<bot_login>") | [.number, .head.ref, .created_at, .closed_at, .merged_at] | @tsv'
gh api "/repos/$ORG/<repo>/pulls/<n>/files" | jq -r '.[].filename' \
  | grep -E '^\.github/(workflows|actions)/|_test\.go$|next\.config\.|scripts/'
```

5. Check commit signature status and author identity: `gh api /repos/$ORG/<repo>/commits/<sha> | jq '.commit.verification.verified, .commit.author'`. An unsigned commit from a bot that normally signs, or a first-seen author name, is a strong lead.
6. Run YARA over a fresh mirror of every repo the bot can write: `yara -r ../yara/hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar ./mirror/`.

## Expected results

- Benign: bot pushes only to its usual sync branches, PRs are merged or follow a release cadence, commits signed, no workflow or test-file changes outside release automation.
- Suspicious: new branch + workflow / composite action / `*_test.go` change + PR closed unmerged and branch deleted within the same hour; `zz-` / `ci-exfil-` file names; PR closed while the workflow run sat in `action_required`.

## False positives

- Dependabot-style or renovate bots legitimately open short-lived branches and close PRs; they rarely add workflow files.
- Docs-sync bots may legitimately touch `next.config.*` in docs repos (the dev-portal edit hid there too).

## Action on match

- Revoke the bot token immediately, disable the account, and convert the use case to a GitHub App with repo-scoped, short-lived installation tokens.
- Treat every secret reachable by workflows in the affected repos as exposed; continue with H2 (runner egress and logs) and H3 (OIDC federation abuse).

## Knowledge

A machine user is a human-shaped credential with no human watching it. The HashiCorp attackers never touched a default branch: branch protection did nothing, because CI on a PR branch already sees the secrets. Baseline what each bot normally does and alert on any deviation, not only on writes to main.
