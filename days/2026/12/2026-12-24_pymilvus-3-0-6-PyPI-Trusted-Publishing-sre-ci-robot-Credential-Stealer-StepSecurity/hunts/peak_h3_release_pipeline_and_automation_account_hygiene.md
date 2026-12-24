# PEAK hunt H3 - Release pipelines that one automation account can trigger alone

> Limits: how `sre-ci-robot` was compromised is unknown, and the incident is unattributed. This hunt looks for the same exposure in our own repositories. It is a configuration and baseline hunt, low confidence as an intrusion detector.

## Prepare

**Hypothesis.** If one of our automation accounts can push to a default branch and create a release, and a release event publishes a package without approval, then stealing that single account is enough to ship code to our users. No registry token is needed, because Trusted Publishing trusts the workflow, not the person.

**ATT&CK.** T1078.004, T1195.002.

**Data sources.** GitHub audit log (streamed), repository settings, workflow files, release list, PyPI project publisher settings. Content: `sigma/04`.

**Scope window.** Configuration: today. Activity: 90 days if the audit log is streamed. Without streaming, Git events are kept for seven days only.

## Execute

**Method.**

1. Find workflows that publish on a release event:

```bash
# Author: Jarmi
grep -rlE '^\s*release:' <add_repos_root>/*/.github/workflows/ | xargs -r grep -lE 'id-token:\s*write|gh-action-pypi-publish|twine upload|npm publish'
```

2. For each one, check whether the publish job names an `environment:` and whether that environment has required reviewers:

```bash
# Author: Jarmi
gh api repos/<add_owner>/<add_repo>/environments --jq '.environments[] | {name, protection: [.protection_rules[].type]}'
```

3. Check whether the default branch needs a pull request, and who can bypass that rule:

```bash
# Author: Jarmi
gh api repos/<add_owner>/<add_repo>/branches/<add_default_branch>/protection
gh api repos/<add_owner>/<add_repo>/rules/branches/<add_default_branch>
```

4. List who creates releases, then compare with who should:

```bash
# Author: Jarmi
gh api --paginate repos/<add_owner>/<add_repo>/releases --jq '.[] | [.created_at, .tag_name, .author.login] | @tsv'
```

5. List default branch commits that have no pull request or no verified signature, by automation account:

```bash
# Author: Jarmi
gh api --paginate "repos/<add_owner>/<add_repo>/commits?author=<add_automation_account>&since=<add_start_date>" --jq '.[] | [.sha, .commit.author.date, .commit.verification.verified] | @tsv' |
while IFS=$'\t' read -r sha when signed; do
  prs=$(gh api "repos/<add_owner>/<add_repo>/commits/$sha/pulls" --jq 'length')
  [ "$prs" = "0" ] && printf '%s\t%s\tsigned=%s\tNO_PR\n' "$sha" "$when" "$signed"
done
```

6. Look for the published sequence in our own history: fork by an automation account, a pull request opened and closed within minutes from a short-lived branch (`probe-inject` in this case), a direct push, a new release within an hour, then a revert.

## Act

**Expected benign.** Release bots that own the version bump and the release; merge bots whose commits come from pull requests; mirrors and documentation repositories with no published package.

**Escalation.**
- An automation account pushed directly to a default branch AND created a release it does not normally create: treat it as a compromise. Disable the account, stop the workflow, yank the release, compare the package with the last known good version.
- Publish path with no approval and a bypass for automation accounts: not an incident, but a high priority fix with a named owner.
- Automation account with an old long-lived token: rotate it and review its use.

**Hardening.**
- Require reviewers on the publishing environment, and bind the Trusted Publisher on PyPI to that environment name. Milvus added explicit approval after this incident.
- Remove automation accounts from branch protection bypass lists. Require pull requests and signed commits.
- Separate duties: the account that merges should not be able to create releases.
- As a consumer, enforce a minimum release age. Socket flagged 3.0.6 in about 3.5 minutes and PyPI removed it within about 35 minutes, so even a one day delay avoids this case.

## Knowledge

Trusted Publishing removes the stolen registry token problem and moves the trust to whoever can trigger the workflow. Protect the trigger as carefully as the old token.
