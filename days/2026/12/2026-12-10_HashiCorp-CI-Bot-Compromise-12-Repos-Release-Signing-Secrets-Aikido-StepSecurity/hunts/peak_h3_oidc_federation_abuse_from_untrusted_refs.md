# PEAK hunt H3 - GitHub OIDC federation used from untrusted branches, PRs or workflows (AWS, Azure, GCP, Vault)

> Limits: derived from the StepSecurity timeline blog (2026-12-08/09) and HashiCorp HCSEC-2026-64. StepSecurity reports that payloads requested GitHub OIDC tokens for AWS, Azure and HashiCorp's GCP workload identity pool, and a token for audience `ci-vault.hashicorp.services` used to log in at `auth/github-jwt/login` (roles `github-actions-job`, `default`) and walk `kv/github/hashicorp/<repo>`. Whether each cloud exchange succeeded is not fully published. Field names for the federated subject differ per log source; the KQL marks them as assumptions. Commands not run against a real environment.

## Prepare

**Hypothesis.** If any of our cloud or Vault trust policies accept a GitHub OIDC token based on repository or organisation alone (not on `ref`, `environment` or `job_workflow_ref`), a malicious workflow on a throw-away branch can mint a token and obtain cloud credentials or Vault secrets without ever touching a stored secret. Successful exchanges will show a federated subject with a branch or PR ref that is not part of the intended release path.

**ATT&CK.** T1078.004 (Valid Accounts: Cloud Accounts), T1550.001 (Application Access Token), T1528 (Steal Application Access Token), T1677 (Poisoned Pipeline Execution).

**Data sources.** Sentinel `AADServicePrincipalSignInLogs` and `AWSCloudTrail` via `../kql/k3_cloud_oidc_federated_signins_from_github_unexpected_subject.kql`; GCP audit logs for STS `ExchangeToken`; Vault audit device logs; GitHub audit log for the triggering workflow run (H1).

**Scope window.** 2026-12-05 onward for campaign activity; all time for the trust-policy review (it is configuration, not events).

## Execute

1. Inventory trust policies and check what they bind to:

```bash
# Author: Jarmi
# AWS: roles trusting GitHub's OIDC provider, and their sub conditions
for r in $(aws iam list-roles --query 'Roles[].RoleName' --output text); do
  aws iam get-role --role-name "$r" --query 'Role.AssumeRolePolicyDocument' --output json \
    | grep -q 'token.actions.githubusercontent.com' && \
    echo "$r: $(aws iam get-role --role-name "$r" --query 'Role.AssumeRolePolicyDocument.Statement[].Condition' --output json | tr -d '\n ')"
done
# Azure: federated credentials on app registrations
az ad app list --all --query '[].appId' -o tsv | while read -r a; do
  az ad app federated-credential list --id "$a" --query '[].{app:'"'$a'"',issuer:issuer,subject:subject}' -o tsv 2>/dev/null
done | grep githubusercontent
# GCP: workload identity pool providers and their attribute conditions
gcloud iam workload-identity-pools providers list --location=global --workload-identity-pool=<pool> --format='table(name,attributeCondition)'
# Vault: JWT roles and their bound claims
vault read -format=json auth/<github-jwt-mount>/role/<role> | jq '.data | {bound_claims, bound_subject, bound_audiences}'
```

2. Any trust that matches `repo:<org>/*` or `repo:<org>/<repo>:*`, a wildcard subject, or a Vault role without `bound_claims` on `ref` / `job_workflow_ref` is exploitable by the H1 technique. Mark it.
3. Run `kql/k3` for 14 days with `<add_known_github_orgs>` and `<add_known_oidc_allowed_refs>` filled in. Review every subject that is a `pull_request`, a `refs/pull/` ref or a non-release branch.
4. In Vault audit logs, search for logins on the GitHub JWT mount from roles named generically (`default`) and for KV list / read bursts under per-repo paths shortly after:

```bash
# Author: Jarmi
jq -c 'select(.request.path? | test("auth/.*jwt.*/login|^kv/.*/github/")) | {t:.time, p:.request.path, op:.request.operation, ip:.request.remote_address, role:.auth.metadata.role}' /var/log/vault/audit.log | head -200
```

5. Correlate each suspicious cloud or Vault session with the GitHub workflow run that minted the token (time, repo, branch) from H1.

## Expected results

- Benign: subjects limited to `ref:refs/heads/main`, release tags or protected `environment:` values; Vault roles bound to `job_workflow_ref` of a reviewed workflow.
- Suspicious: successful exchanges whose subject names a `probe-*` / `ci/*` branch or a PR ref; Vault `default` role logins from CI followed by KV enumeration; trust policies accepting the whole org.

## False positives

- Legitimate PR-preview environments that intentionally get low-privilege cloud credentials; confirm the role is read-only and isolated.
- Test workflows on feature branches in sandbox accounts.

## Action on match

- Tighten trust: bind `sub` to `ref` / `environment`, and where supported to `job_workflow_ref` of a single reviewed workflow; remove wildcard subjects and generic Vault roles.
- Revoke sessions and rotate anything the federated role or Vault policy could read; review CloudTrail / Activity / Vault audit for actions taken with the minted credentials.

## Knowledge

OIDC removes stored cloud keys, but it moves the trust decision into the federation policy. If the policy trusts "any workflow in this repo", then anyone who can push a branch can mint a production token. The claim that matters is which workflow, on which ref - not which repository.
