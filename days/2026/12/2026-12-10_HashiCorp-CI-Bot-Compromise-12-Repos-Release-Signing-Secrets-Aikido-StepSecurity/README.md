---
date: 2026-12-10
title: "HashiCorp CI compromise: two hijacked bot accounts push secret-stealing workflows to 12 repos and release-signing credentials are reported exposed"
clusters: ["Unattributed (HashiCorp CI machine-user compromise)"]
cluster_country: "Not attributed"
techniques_enterprise: [T1078.004, T1195.002, T1677, T1552.001, T1528, T1041, T1567, T1027, T1070]
techniques_ics: []
platforms: [supply-chain, cloud-multi, linux]
sectors: [technology, software-development, cloud-infrastructure]
category: supply-chain
---

# HashiCorp CI compromise: two hijacked bot accounts push secret-stealing workflows to 12 repos and release-signing credentials are reported exposed

## TL;DR
On Saturday 2026-12-05 (13:59 to 19:54 UTC) two long-lived HashiCorp machine-user accounts, `hc-github-team-secure-vault-core` and `hashibot-web`, pushed probe branches and pull requests carrying secret-stealing GitHub Actions workflows and Go tests to 12 repositories in the `hashicorp` GitHub org (Vault, Consul, Packer, Enos, go-discover, dev-portal and the AWS, Google, Azure and HCP Terraform providers). Aikido Security disclosed it on 2026-12-07 and HashiCorp confirmed the same day in bulletin HCSEC-2026-64: Aikido's run-log analysis shows credentials leaving CI in at least six repositories, including names that suggest release-signing material. HashiCorp reports no evidence that published releases were tampered with and, on 2026-12-08, no evidence that the Signore signing key was exfiltrated; the two accounts of the signing question are not reconciled. No CVE was assigned and no actor is named. It matters today because Terraform, Vault and the provider binaries sit at the root of many infrastructure pipelines, and an attacker holding valid signing material would pass ordinary signature checks.

## Attribution and confidence
- **Cluster:** none named. Aikido, StepSecurity and HashiCorp attribute the activity to no actor, and how the two bot credentials were first obtained is undisclosed. Confidence in the facts of the intrusion: **high** (two independent technical write-ups plus the vendor bulletin). Confidence in any attribution: **none**. Confidence that signing keys were stolen: **unresolved** (vendors disagree).
- **Vendors and dates:** Aikido Security 2026-12-07; HashiCorp HCSEC-2026-64 2026-12-07 (update 2026-12-08); StepSecurity timeline 2026-12-08 (revised 2026-12-09); BleepingComputer, The Register and Orca 2026-12-07/08.

| Overlap | Source says | Assessment |
|---|---|---|
| Mini Shai-Hulud / TeamPCP npm and PyPI waves (2026) | Those waves abused hijacked OIDC tokens and CI pipelines of package maintainers | Same class of target (CI secrets, OIDC); no source links the HashiCorp activity to TeamPCP |
| Earlier Terraform-ecosystem abuse (malicious providers and registry modules, 2026) | Different mechanism: poisoned artifacts, not CI credential theft | Context only |
| Repo case 2026-12-02 (Docker Sandboxes credential binding) | Approval bound to a name, not to the reviewed artifact | Thematic link: trust anchored to an identity instead of the exact workflow or kit |
| Repo case 2026-11-30 (PolinRider, repo poisoning) | Poisoned repositories to reach developers | Same theme, different actor and entry |

Genealogy with repo cases: Docker Sandboxes (2026-12-02, mutable trust), PolinRider (2026-11-30, repository poisoning). This is the first repo case where the victim is the CI of a major infrastructure-tooling vendor.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Bot credentials obtained | T1078.004 (assessed) | Method undisclosed; two long-lived machine users, not GitHub Apps |
| 2. Probe branches and PRs | T1195.002, T1677 | New branches only, unsigned commits by "Vault Automation" and "HashiBot", PRs open CI jobs |
| 3. Secrets dumped from CI | T1552.001, T1041, T1567 | `toJSON(secrets)`, `github.token`, env sent to 32.197.127[.]15 and webhook.site; encoded copies in job logs |
| 4. OIDC and CI Vault attempts | T1528, T1078.004 | OIDC tokens for AWS, Azure and a GCP pool; JWT login to the internal CI Vault; Vault login failed per Aikido |
| 5. Adapting to holds | T1027, T1070 | About six technique changes in roughly 80 minutes; no-network artifact variant; branch deletion |
| 6. Signing material exposed (reported) | T1552.001 | Aikido lists release-key and Signore secret names as exfiltrated; HashiCorp finds no evidence of key exfiltration |
| 7. Containment | none | HCSEC-2026-64, releases restricted, credentials rotated, branches deleted |

![HashiCorp CI compromise kill chain](./kill_chain.svg)

The left lane follows what happened inside HashiCorp's GitHub org; the right lane lists the attacker-side infrastructure, naming conventions and targeted secret names. Red boxes mark the secret-exfiltration and OIDC/Vault stages. Detection anchors: probe file and branch names, runner egress to the listed hosts, job-log markers, machine-user audit events.

## Stage-by-stage detail

### 1. Bot credentials obtained (T1078.004, assessed)
The two accounts were created in 2020 and 2021 and used for routine automation: `hc-github-team-secure-vault-core` (id 82990506) synced `hashicorp/vault` main and published `vault-plugin-*` releases; `hashibot-web` (id 62622282) synced docs content. How the tokens were obtained is not public. StepSecurity notes the attacker's Vault author email appears on no default-branch commit, while the real bot address appears on about 17,000.

### 2. Probe branches and PRs (T1195.002, T1677)
Starting 13:59:38 UTC the actor created branches such as `probe-6223-vault-31`, then `probe-6404-*`, `probe-6518-*`, `probe-6582-*`, `probe-6726-*`, `probe-6858-*`, and later `ci/preview-env-a7f3c1`, `ci/envprobe-2f9c1`, `ci/awsex-17396`. It never used its direct-push access to ship code to default branches. Workflows carried a `zz-` prefix (`zz-6223-check.yml`, `zz-probe-6404.yml`, `zz-oidc-6726.yml`), and Go tests `zz_probe_6404_test.go` ran an `init()` that read cloud and environment variables.

### 3. Secrets dumped from CI (T1552.001, T1041, T1567)
Payloads sent named secrets or `toJSON(secrets)` plus `github.token` and the environment to `http://32.197.127[.]15:8443` and to two `app.lhr[.]life` tunnel hosts; a patched composite action in go-discover ran `env | curl` toward webhook.site; the dev-portal `next.config.ts` collected variables containing TOKEN, KEY, SECRET or PASS and sent them to webhook.site during a Vercel build that ignored `[skip ci]`; packer printed four secrets as hex (`xxd -p`) into the job log. Encoding before printing defeats GitHub log masking.

```text
# markers published by StepSecurity (job logs)
PROBE6404B:   PROBEOK   PROBEERR   B64:<n>:   PROBE_TOTAL:   H0:TESTACC_   === END PROBE ===
```

### 4. OIDC tokens and CI Vault attempts (T1528, T1078.004)
Payloads requested GitHub OIDC tokens for AWS, Azure and HashiCorp's GCP workload identity pool, and for audience `ci-vault.hashicorp.services` tried `auth/github-jwt/login` (roles `github-actions-job`, `default`), then a walk of `kv/github/hashicorp/<repo>` sent to port 18739. Per Aikido, the CI Vault refused connections from GitHub-hosted runners and STS rejected every audience tried. The self-hosted-runner variant (`[self-hosted, ubuntu-22.04-x64]`) stayed queued and was cancelled.

### 5. Adapting to holds (T1027, T1070)
GitHub held several runs as `action_required`. The actor ran a canary (`echo hello`) within 90 seconds and then a variant that base64-encoded 12 named secrets into `out/sec.json` as a 1-day artifact with no network call. Six of eight listed attacker branches were deleted between 12-07 17:30 and 12-08 06:55 UTC; the `dev-portal` repo returned 404 on 12-09.

### 6. Signing material exposed (reported)
Aikido lists `HC_RELEASES_KEY_PROD`, `HC_RELEASES_KEY_STAGING`, `SIGNORE_CLIENT_ID`, `SIGNORE_CLIENT_SECRET`, release GitHub tokens and the Terraform Registry sync token as written to workflow artifacts in `terraform-provider-google`, plus a GitHub App key, Slack, Jira and TeamCity credentials from the AWS provider. HashiCorp's 12-08 update says no evidence that the Signore key was compromised or exfiltrated, no unauthorized signing from 12-04 to 12-08, and no integrity problem in checked Vault binaries. Both statements can be true if artifacts were created but never downloaded; sources do not say.

### 7. Containment
HCSEC-2026-64 (2026-12-07, 18:51 UTC) says activity was identified on 12-05, affected credentials are being rotated and new releases are restricted. StepSecurity saw no tag pushes or releases in 30 HashiCorp action repos after 12-04. A search snippet of a later revision of the StepSecurity post mentions further pushes on 12-08/09 to a third-party Terraform provider; this was not verified here.

## Detection strategy

### Telemetry that matters
- **GitHub audit log** (streamed): workflow runs, PR and git events by machine users, branch creation and deletion, first-seen commit authors.
- **Runner telemetry:** self-hosted runner egress (EDR network events, proxy, DNS) and process creation; for GitHub-hosted runners use a runner-egress tool, since no sensor exists there.
- **Cloud audit:** AWS CloudTrail `AssumeRoleWithWebIdentity`, Entra service-principal sign-ins with federated GitHub OIDC subjects, GCP workload identity federation logs.
- **Vault audit device** for `auth/github-jwt/login` attempts and KV reads under `kv/github/`.
- **Repo content:** workflow, composite-action and `*_test.go` changes on non-default branches.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [01_ci_runner_egress_to_hashicorp_bot_campaign_infrastructure.yml](./sigma/01_ci_runner_egress_to_hashicorp_bot_campaign_infrastructure.yml) | Connections to the exfil IP, lhr.life hosts and HCSEC-2026-64 indicators; generic runner egress to webhook.site and lhr.life |
| Sigma | [02_ci_runner_env_or_secret_dump_piped_to_curl_or_hex_encoded.yml](./sigma/02_ci_runner_env_or_secret_dump_piped_to_curl_or_hex_encoded.yml) | `env \| curl` and hex or base64 encoding of secret-named variables (medium) |
| Sigma | [03_workflow_or_go_test_file_with_probe_naming_written.yml](./sigma/03_workflow_or_go_test_file_with_probe_naming_written.yml) | `zz-` and `ci-exfil-` workflows and `zz_probe_*_test.go` files |
| Sigma | [04_github_audit_probe_branch_or_machine_user_workflow_activity.yml](./sigma/04_github_audit_probe_branch_or_machine_user_workflow_activity.yml) | Audit events on probe branch names or by the two bot logins (field names assumed) |
| KQL | [k1_runner_egress_to_campaign_iocs_and_env_dump_processes.kql](./kql/k1_runner_egress_to_campaign_iocs_and_env_dump_processes.kql) | Defender network and process events for IOCs and env-dump shapes |
| KQL | [k2_probe_workflow_files_and_terraform_lock_drift.kql](./kql/k2_probe_workflow_files_and_terraform_lock_drift.kql) | Probe file names plus `.terraform.lock.hcl` drift review since 2026-12-05 |
| KQL | [k3_cloud_oidc_federated_signins_from_github_unexpected_subject.kql](./kql/k3_cloud_oidc_federated_signins_from_github_unexpected_subject.kql) | Federated GitHub OIDC sign-ins from subjects outside an allow-list (low confidence extraction) |
| YARA | [hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar](./yara/hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar) | 3 rules: literal payload strings, job-log markers, generic secret-dump workflow |
| Suricata | [hashicorp_ci_bot_compromise_exfil_infrastructure.rules](./suricata/hashicorp_ci_bot_compromise_exfil_infrastructure.rules) | 3 sids: exfil IP ports, HCSEC-2026-64 IPs, DNS for tunnel hosts |

### Threat hunting hypotheses
- **H1** (PEAK): a stolen machine-user token pushes new branches that add workflows, actions or tests — [peak_h1](./hunts/peak_h1_machine_user_pushes_to_new_branches_with_workflow_changes.md).
- **H2**: runners egress to paste or tunnel services and print encoded secrets in logs — [peak_h2](./hunts/peak_h2_runner_egress_and_encoded_secrets_in_job_logs.md).
- **H3**: OIDC federation trusts accept tokens minted from untrusted refs — [peak_h3](./hunts/peak_h3_oidc_federation_abuse_from_untrusted_refs.md).

## Incident response playbook

### First 60 minutes (triage)
1. Decide exposure: do you consume HashiCorp binaries or providers (Terraform, Vault, Packer, Consul) in CI, or run your own bot or machine-user accounts with workflow rights? If yes, continue.
2. Freeze automatic upgrades of HashiCorp providers and binaries; pin to versions published before 2026-12-05 (see the `Safe versions` note in `iocs.csv`).
3. Check `.terraform.lock.hcl` history since 2026-12-05 for provider hash or version drift and review any `terraform init -upgrade` in that window.
4. For your own GitHub org: list machine users and PATs with write access, then query the audit log for new branches that add or edit workflows, composite actions or `*_test.go` files.
5. Search runner egress and job logs for the IOCs in `iocs.csv` (32.197.127[.]15, `app.lhr[.]life`, `webhook.site`, the `PROBE6404B:` style markers).
6. Treat any secret exposed to a workflow run triggered by a machine user on a non-default branch as compromised; start rotation with signing, registry and cloud-federation credentials.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| GitHub audit log | Org settings > Audit log (stream or export) | `gh api /orgs/<org>/audit-log` | Branch creation, workflow runs and PR events by machine users |
| Workflow run logs | `gh run view <id> --log` | `gh` CLI | Encoded secrets (hex, base64) and probe markers survive in public logs |
| Run artifacts | Actions > run > Artifacts (1-day retention) | `gh run download` | A no-network variant wrote base64 secrets to `out/sec.json` |
| Terraform lock files | `.terraform.lock.hcl` | `git log -p` | Provider hash drift after 2026-12-05 |
| Cloud federation logs | CloudTrail `AssumeRoleWithWebIdentity`, Entra federated sign-ins, GCP WIF | CloudTrail, KQL, Cloud Logging | OIDC tokens minted for untrusted refs |
| Vault audit device | Vault audit log | Vault | `auth/github-jwt/login` attempts and `kv/github/` reads |
| Runner egress | Proxy, DNS, EDR network events | Defender XDR, Zeek | Exfil destinations |

### IR queries and commands
```bash
# Branches created by a machine user in the window (replace ORG and USER)
gh api --paginate "/orgs/ORG/audit-log?phrase=actor:USER+action:git.push&per_page=100" \
  --jq '.[] | [.["@timestamp"], .repo, .ref] | @tsv' | head -100

# Recent runs on non-default branches whose workflow file starts with zz-
gh run list --repo ORG/REPO --limit 100 --json databaseId,headBranch,name,createdAt \
  --jq '.[] | select(.headBranch|test("^(probe-|ci/)"))'

# Provider drift since the incident date
git log --since=2026-12-05 -p -- .terraform.lock.hcl | grep -E '^[+-].*(version|h1:|zh:)'
```
```powershell
# Self-hosted Windows runner: connections to the exfil IP in the last 7 days
Get-NetTCPConnection -RemoteAddress 32.197.127.15 -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=3;StartTime=(Get-Date).AddDays(-7)} |
  Where-Object { $_.Message -match '32\.197\.127\.15|lhr\.life|webhook\.site' }
```
```kql
// Defender XDR: runner egress to campaign infrastructure
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteIP == "32.197.127.15" or RemoteUrl has_any ("lhr.life", "webhook.site")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl
```

### Containment, eradication, recovery
- **Exit criteria:** every credential reachable from the affected workflows is rotated; machine-user tokens replaced (prefer GitHub Apps with short-lived tokens); OIDC trust policies pinned to `repo`, `ref` and `workflow_ref`; no unreviewed workflow or action change on any branch.
- Rotate in this order: release-signing and registry keys, cloud federation roles, GitHub tokens, then third-party service credentials (Slack, Jira, TeamCity).
- Require approval for workflow runs from machine users and restrict `GITHUB_TOKEN` to read-only by default.
- **Do not:** delete run logs before collecting them; assume masked output is safe (hex or base64 encoding defeats masking); trust a valid signature alone as proof of integrity until the vendor confirms signing-key status.

### Recovery validation
- Re-run the audit-log queries for 14 days with no hits on probe branch names or the listed IPs.
- Verify provider and binary checksums against values published after HashiCorp confirms rotation.
- Confirm every federated trust policy rejects a token minted from a throwaway branch.

## IOCs

Top indicators (full list of 63 rows in [iocs.csv](./iocs.csv)). Indicators decay: aged IPs and tunnel hosts must be revalidated before being treated as live.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 32.197.127.15 | Exfil server (AWS us-east-1), ports 8443 and 18739 | high | StepSecurity 2026-12-08 |
| ipv4 | 154.192.25.245 | Listed in HCSEC-2026-64, not seen in recovered payloads | medium | HashiCorp 2026-12-07 |
| ipv4 | 84.75.40.249 | Listed in HCSEC-2026-64, not seen in recovered payloads | medium | HashiCorp 2026-12-07 |
| domain | 196135808be492.app.lhr[.]life | lhr.life tunnel that received the first probe's secrets | high | StepSecurity 2026-12-08 |
| domain | 7feffc3d6d4b50.app.lhr[.]life | Second tunnel host | high | StepSecurity 2026-12-08 |
| domain | euploading[.]com | Listed in HCSEC-2026-64 and a global block list | medium | HashiCorp 2026-12-07 |
| string | hc-github-team-secure-vault-core | Abused machine user (victim identity) | high | Aikido 2026-12-07 |
| string | hashibot-web | Abused machine user (victim identity) | high | Aikido 2026-12-07 |
| string | probe-6223-vault-31 | First probe branch, 2026-12-05 13:59 UTC | high | StepSecurity 2026-12-08 |
| path | .github/workflows/zz-6223-check.yml | Probe workflow with docs-check lure | high | StepSecurity 2026-12-08 |
| path | zz_probe_6404_test.go | Go test with exfiltrating `init()` | high | StepSecurity 2026-12-08 |
| string | PROBE6404B: | Job-log marker preceding base64 data | high | StepSecurity 2026-12-08 |
| string | ci-vault.hashicorp.services | OIDC audience for the internal CI Vault | high | StepSecurity 2026-12-08 |
| string | Vault Automation | Author name on unsigned attacker commits | medium | StepSecurity 2026-12-08 |
| sha256 | 9f10d4d420a6b8c3227bb7b4997cb50196e1d308a0118cc7911a603a98a7cfeb | zz_probe_6404_test.go as stored in git | high | StepSecurity 2026-12-08 |

No CVE was assigned to this incident, so there is no CISA KEV cross-reference and no `kev.md`. This is a credential and trust compromise, not a software vulnerability.

## Secondary findings
- **Vendors disagree on signing keys.** Aikido lists release-key and Signore secret names as exfiltrated; HashiCorp reports no evidence of key exfiltration and no unauthorized signing from 2026-12-04 to 2026-12-08. Both can hold if artifacts were created but never downloaded. Treat the question as open.
- **Log masking is not a control against encoding.** The packer workflow printed four secrets as hex (`xxd -p`) and another variant wrote base64 into job logs; GitHub masks only exact secret values.
- **Adversary adapted inside the detection window.** About six technique changes in roughly 80 minutes, including a canary run that beat GitHub's hold and a no-network artifact variant, show a human operator iterating against defenses.

## Pedagogical anchors
- A machine user with write access is a standing credential: a leaked token lets an attacker run code with the repository's secrets without touching the default branch.
- Secrets exposed to CI are only as safe as the least-reviewed branch that can trigger a workflow; scope secrets to protected environments and require approval for runs from non-default refs.
- OIDC federation is a trust policy, not a feature: pin `sub`, `ref` and `workflow_ref`, or any token minted in the repo can assume the role.
- A valid signature proves possession of a key, not integrity of the build; plan key rotation and transparency checks before the incident.
- Absence of a CVE does not mean absence of urgency; identity and pipeline compromises never appear in vulnerability catalogs.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This case write-up. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A, supply-chain accent). | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | 4 Sigma rules for runner egress, secret dumping, probe files and GitHub audit events. | [sigma](./sigma/) |
| kql/ | 3 KQL hunts for Defender XDR and Sentinel (network, files, federated sign-ins). | [kql](./kql/) |
| yara/ | 3 YARA rules for payload strings, job-log markers and generic secret-dump workflows. | [yara](./yara/) |
| suricata/ | 3 Suricata sids for exfil IPs, bulletin IPs and tunnel-host DNS. | [suricata](./suricata/) |
| hunts/ | 3 PEAK hunts. | [hunts](./hunts/) |
| iocs.csv | Full indicator list (63 rows). | [iocs.csv](./iocs.csv) |

## Sources

- [Aikido Security: Stolen HashiCorp release keys put Terraform and Vault users at risk](https://aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk)
- [StepSecurity: HashiCorp CI bot compromise timeline](https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline)
- [BleepingComputer: HashiCorp GitHub breach exposes keys used to publish software](https://bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software)
- [The Register: HashiCorp bot accounts used to push malicious code to a dozen repositories](https://www.theregister.com/a/5314969)
- [Orca Security: HashiCorp GitHub breach reportedly exposes production signing keys](https://orca.security/resources/blog/hashicorp-github-breach-reportedly-exposes-production-signing-keys-threatening-terraform-and-vault-supply-chain/)
- [CSO Online: Why the HashiCorp breach is more dangerous than a source code compromise](https://www.csoonline.com/article/4257890/why-the-hashicorp-breach-is-more-dangerous-than-a-source-code-compromise.html)
