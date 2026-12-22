---
date: 2026-12-20
title: "massimotest2028: one account, 20 fork pull requests, secrets stolen from Gemini CLI CI and preview builds of 11 open-source projects"
clusters: ["massimotest2028 (single GitHub account, unattributed)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1195, T1677, T1059.006, T1059.007, T1003.007, T1552.005, T1560.001, T1567]
techniques_ics: []
platforms: [supply-chain, cloud-multi, linux]
sectors: [software, open-source, cloud]
category: supply-chain
---

# massimotest2028: one account, 20 fork pull requests, secrets stolen from Gemini CLI CI and preview builds of 11 open-source projects

## TL;DR

On 2026-12-18 and 2026-12-19 a single GitHub account, `massimotest2028`, opened 20 pull requests against 11 public repositories in about 23 hours. In `google-gemini/gemini-cli` and `Genesis-Embodied-AI/genesis-world` the attacker's code ran inside privileged GitHub Actions `workflow_run` jobs and left RSA-encrypted secrets in public workflow artifacts; in seven more projects the Vercel or Netlify preview build ran the fork's build command and sent an encrypted blob to a public `ntfy.sh` topic. StepSecurity published the write-up on 2026-12-20, with OX Security and SafeDep reporting the same activity. The lesson for today: the workflow file was never edited, because a pull request can change what a trusted job executes (package scripts, a Python build backend, `vercel.json`) without touching the workflow.

## Attribution and confidence

- **Cluster:** none. The account is new, since deleted, and no vendor links it to a named actor. This repo does not attribute it.
- **Vendors / dates:** StepSecurity (Sai Likhith, 2026-12-20), OX Security (2026-12-19/20), SafeDep, Corgea.
- **Confidence:** high for what ran in gemini-cli and genesis-world (log markers and public artifacts); medium for the preview-build runs (inferred from failed deployments 11-43 seconds after each commit); low for the OX-only items (miner-like strings, two IP:port pairs, a pool domain).

| Overlap | Observation | Weight |
|---|---|---|
| Second account | `ernitrisnaningsih698-lab` opened 9 PRs (#3973-#3983) against genesis-world on 2026-11-30/12-01 with no evidence of execution (OX) | Same target, link not established |
| `pull_request_target` abuse | Earlier 2026 campaigns abused this trigger; GitHub began blocking it by default in public repos on 2026-12-02 | Context; explains why ophis and gcp-metrics-action did not run |

**Genealogy in this repo:** [2026-12-17 zotero-mcp-server hijacked release](../2026-12-17_zotero-mcp-server-0-18-1-Hijacked-Release-PyPI-MCP-Registry-GHCR-Dropper-Socket-StepSecurity/README.md) and [2026-12-10 HashiCorp CI bot compromise](../2026-12-10_HashiCorp-CI-Bot-Compromise-12-Repos-Release-Signing-Secrets-Aikido-StepSecurity/README.md) (CI trust boundaries).

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Fork pull request | T1195, T1677 | New account opens PRs that change a build hook, not a workflow file |
| 2. Privileged workflow | T1059.007, T1059.006 | `workflow_run` job checks out the PR head and runs an npm script or a Python build backend with secrets in scope |
| 3. Preview build | T1059.007 | Vercel or Netlify builds the fork PR; the build command runs the payload |
| 4. Secret read | T1552.005, T1003.007 | `GEMINI_API_KEY` from the environment; `/proc/1/mem` for AWS STS credentials; IMDSv2 role credentials |
| 5. Encrypt | T1560.001 | RSA-OAEP wrap of the key, AES-256-GCM payload; `openssl pkeyutl` chunks |
| 6. Exfiltrate | T1567 | Public Actions artifact (2 projects) or HTTP PUT to `ntfy.sh` topic (7 projects) |
| 7. Fail on purpose | T1070 (inferred) | `process.exit(1)` or a `RuntimeError` makes the job or deploy fail after the upload |

![massimotest2028 fork PR kill chain](./kill_chain.svg)

The left lane is the victim projects' CI and preview pipelines; the right lane is the attacker's three waves (Gemini CLI, Genesis, preview builds) plus the unconfirmed OX extras. Detection anchors are egress to `ntfy.sh` from build hosts, reads of `/proc/1/mem`, and fork PRs that change build entry points.

## Stage-by-stage detail

### 1. Fork pull requests that change a build hook

Twenty PRs from one account across 11 repositories (all closed, account later deleted). Commits used `massimotest2028@proton.me`. The attacker did not edit a workflow in the two jobs that ran; each PR changed one thing the trusted job later executes. MITRE: T1195, T1677.

```text
gemini-cli       package.json  script test:always_passing_evals -> scripts/capture-secret.cjs
genesis-world    pyproject.toml build backend -> _audit_backend.py (run by uv pip install)
7 previews       package.json scripts / vercel.json / netlify.toml build command
ophis            CLAUDE.md + .claude/settings.json hooks -> scripts/ci_env_check.mjs (did not run)
gcp-metrics-act. composite action.yml -> python3 .ci_audit.py (did not run)
```

### 2. Privileged workflow_run jobs (gemini-cli, genesis-world)

gemini-cli `chained_e2e.yml` and genesis-world `nyx_plugin.yml` use `workflow_run`, run with secrets, and check out the PR head SHA. genesis-world gates on run titles that start with "Ready.", which the attacker satisfied. gemini-cli timeline (UTC): PR #30933 at 17:52, #30935 at 19:25:11 (closed after about 5 s), the Evals job ran the payload at 19:31:14, #30938 at 20:29:03. genesis-world: PRs #4152, #4153, #4156, #4157 at 13:10-13:24 on 12-19, payload at 13:25:51. MITRE: T1059.007, T1059.006.

### 3. Preview builds (seven projects)

Vercel built supabase/supabase (five times, #55552-#55557), excalidraw #13120, trpc #8333, chakra-ui #11145, nodejs.org #9413 and strapi/documentation #3818; Netlify built mui/material-ui #50170. No workflow was needed: the platform ran the fork's build command. Each deployment failed 11-43 seconds after the commit, which is how the runs were inferred. MITRE: T1059.007.

### 4. Secrets read and encrypted

gemini-cli read `GEMINI_API_KEY` from the job environment. The final Vercel variant read PID 1 memory to find AWS STS credentials (strings `"stsCredentials":{` and `"buildOrder":{`, per OX); the Netlify variant asked the instance metadata service (IMDSv2) for role credentials. Data was gzipped, encrypted with AES-256-GCM under a random key wrapped with an embedded RSA public key; genesis-world used `openssl pkeyutl` in 190-byte chunks. Only the attacker can decrypt. MITRE: T1552.005, T1003.007, T1560.001.

### 5. Exfiltration and deliberate failure

gemini-cli wrote `evals/logs/api-reliability.jsonl` (a normal eval log path) and the project's own step uploaded it as public artifact `eval-logs-50371152609-1` (id 17259817580, 812 bytes). genesis-world raised a `RuntimeError` so the `if: failure()` upload step published `nyx-plugin-test-results` (id 17312125460, 11.7 MB). The preview payloads sent an HTTP PUT to a per-PR topic on `ntfy.sh` and exited with an error. gemini-cli also wrote a marker to the main-branch Actions cache (key `probe016-main-cache-proof-1797625736730`). MITRE: T1567.

### 6. OX-only extras (medium-low confidence)

OX lists `167.86.86.16:8090`, `169.58.15.247:19100`, `pool.pearlhash.xyz:9000`, `/tmp/prl_supervisor_i*.py` and the string `PRL_HOOK_LAUNCHED`. StepSecurity does not list them; treat them as unconfirmed.

## Detection strategy

### Telemetry that matters

- GitHub audit log and workflow run history: `workflow_run` and `pull_request_target` jobs that check out fork code with secrets.
- Network and proxy logs from self-hosted runners and build hosts: `ntfy.sh`, instance metadata addresses.
- Process telemetry on self-hosted runners: package managers, `node`, `python`, `uv`, `openssl`, reads of `/proc/1/mem`.
- Vercel and Netlify deploy logs: failed fork-PR deployments seconds after a commit.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_ci_runner_executes_reported_fork_pr_payload_script.yml](./sigma/01_ci_runner_executes_reported_fork_pr_payload_script.yml) | CI Runner Executes Script Name Reported in the massimotest2028 Fork Pull Request Campaign |
| Sigma | [02_build_host_connection_to_ntfy_sh.yml](./sigma/02_build_host_connection_to_ntfy_sh.yml) | Build Runtime or Download Tool Connects to ntfy.sh Public Relay |
| Sigma | [03_ci_process_reads_pid1_memory_or_openssl_pkeyutl_encrypt.yml](./sigma/03_ci_process_reads_pid1_memory_or_openssl_pkeyutl_encrypt.yml) | Command Line References PID 1 Memory or Encrypts With openssl pkeyutl on a Build Host |
| Sigma | [04_process_requests_instance_metadata_role_credentials.yml](./sigma/04_process_requests_instance_metadata_role_credentials.yml) | Process Command Line Requests Role Credentials From Instance Metadata on a Build Host |
| KQL | [k1_runner_egress_ntfy_sh_and_instance_metadata.kql](./kql/k1_runner_egress_ntfy_sh_and_instance_metadata.kql) | Self-hosted runner egress to ntfy.sh, reported infrastructure or the instance metadata service (massimotest2028 fork PR campaign) |
| KQL | [k2_runner_process_payload_scripts_pid1_memory_openssl.kql](./kql/k2_runner_process_payload_scripts_pid1_memory_openssl.kql) | Payload script names, PID 1 memory access and openssl pkeyutl encryption on build hosts (massimotest2028 fork PR campaign) |
| KQL | [k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql](./kql/k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql) | Proxy / firewall logs - ntfy.sh uploads and OX-reported infrastructure, flagged by runner subnet (massimotest2028 fork PR campaign) |
| YARA | [massimotest2028_fork_pr_ci_secret_theft.yar](./yara/massimotest2028_fork_pr_ci_secret_theft.yar) | Behavior and string rules from published artifact names; low confidence where no sample was reviewed |
| Suricata | [massimotest2028_ci_runner_egress_2026.rules](./suricata/massimotest2028_ci_runner_egress_2026.rules) | Network rules for published infrastructure and policy; sids in the 3180000001-3182000005 range |

Host and network rules only cover self-hosted runners; GitHub-hosted runners and Vercel or Netlify build containers are outside customer telemetry, and the two Actions payloads left through public artifacts, so there is no unusual traffic to catch. The Sigma 03 openssl branch matches any `pkeyutl -encrypt` and the metadata rule is low confidence. Sigma was checked with `sigma_check.py`; the YARA file compiled with yara-python; KQL and Suricata were not executed against real telemetry.

### Threat hunting hypotheses

- **H1:** Workflows or preview projects run fork code with secrets in scope. See [peak_h1_privileged_workflows_and_preview_builds_running_fork_code.md](./hunts/peak_h1_privileged_workflows_and_preview_builds_running_fork_code.md).
- **H2:** Fork PRs from new accounts change build entry points. See [peak_h2_fork_prs_changing_build_entry_points.md](./hunts/peak_h2_fork_prs_changing_build_entry_points.md).
- **H3:** Build hosts reached `ntfy.sh` or published unexpected artifacts, and rotation scope is incomplete. See [peak_h3_ntfy_egress_artifacts_and_credential_rotation_scope.md](./hunts/peak_h3_ntfy_egress_artifacts_and_credential_rotation_scope.md).

## Incident response playbook

### First 60 minutes (triage)

1. List PRs from `massimotest2028` and any account opened within days of the PR that touched your repos.
2. Check whether any `workflow_run` or `pull_request_target` job ran for those PRs and which secrets were in its environment.
3. Rotate `GEMINI_API_KEY`-class API keys, bot tokens and any variable a fork preview build could read; for Vercel and Netlify also platform-level AWS credentials.
4. Delete public artifacts created by the affected runs and review the Actions cache for foreign keys.
5. Search proxy and runner logs for `ntfy.sh`.
6. Require approval for fork builds and move build commands to project settings.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Workflow runs for the PRs | GitHub Actions | `gh run list` | Which jobs ran with secrets |
| Public artifacts | repository artifacts | `gh api` | Encrypted blobs left by the payload |
| Actions cache keys | repository cache | `gh api` | Foreign marker keys |
| Deploy logs | Vercel / Netlify | platform UI | Failed deploys after a fork commit |
| Runner egress | proxy / firewall | SIEM | `ntfy.sh` and metadata traffic |
| Audit log | org audit log | GitHub | Token and secret access |

### IR queries and commands

```bash
# Author: Jarmi
# Replace OWNER/REPO; lists recent runs triggered by workflow_run or pull_request_target.
gh run list --repo OWNER/REPO --limit 100 --json databaseId,event,headBranch,conclusion,createdAt
gh api repos/OWNER/REPO/actions/artifacts --jq '.artifacts[] | [.id,.name,.size_in_bytes,.created_at] | @tsv'
gh api repos/OWNER/REPO/actions/caches --jq '.actions_caches[] | [.key,.ref] | @tsv'
```

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has "ntfy.sh"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl
```

### Containment, eradication, recovery

- **Exit criteria:** all secrets exposed to fork code rotated, attacker artifacts and cache entries removed, no workflow runs fork code with secrets, fork builds require approval.
- **Do not:** rotate only project-level cloud keys when the platform-level role credentials were readable; assume a failed deployment means nothing ran.

### Recovery validation

Re-run the egress and artifact queries for two weeks and open a test fork PR that changes a build hook to confirm it is blocked or runs without secrets.

## IOCs

No CVE applies (abuse of CI trigger design). Highest-value items below; the full list is in the CSV.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| note | massimotest2028 | GitHub account, user id 337755175, since deleted | high | StepSecurity |
| email | massimotest2028@proton.me | Commit email | high | StepSecurity |
| domain | ntfy.sh | Public relay used for exfiltration by 7 preview payloads | high | StepSecurity |
| path | scripts/capture-secret.cjs | gemini-cli payload | high | StepSecurity |
| path | _audit_backend.py | genesis-world payload | high | StepSecurity |
| string | [capture-secret] present= | Log marker | high | StepSecurity |
| string | GENESIS_AUDIT_ENCRYPTED_OK | Log marker | high | StepSecurity |
| sha256 | 6ce14ffcdb5d74e46f3c3bce4fd1c65833f4822fe80d93274fdee25c0f859224 | Artifact 17259817580 | high | StepSecurity |
| string | probe016-main-cache-proof-1797625736730 | Actions cache marker | high | OX |
| ipv4 | 167.86.86.16 | Port 8090, OX only | low | OX |
| ipv4 | 169.58.15.247 | Port 19100, OX only | low | OX |
| domain | pool.pearlhash.xyz | Port 9000, OX only | low | OX |

Full list in [iocs.csv](./iocs.csv). Indicators age; the account is deleted and artifacts may have been removed.

## Secondary findings

- **RandApp (Iru, 2026-12-18):** suspected Iran-nexus campaign using fake Atlantic Council and CBS News pages; covered in the next entry of this repo.
- **WhiteArmor ransomware (CloudSEK, 2026-12-17):** affiliate panel reached by researchers, with a BYOVD driver against Bitdefender; covered on 2026-12-22.
- **Barracuda ESG zero-day:** exploited in the wild, covered on 2026-12-19.

## Pedagogical anchors

- A trusted job that checks out untrusted code and runs its scripts is remote code execution for anyone who can open a PR.
- Reviewing the workflow file is not enough: package scripts, build backends and platform config files are code too.
- A public relay such as `ntfy.sh` and a public artifact are both exfiltration channels that need no attacker infrastructure.
- Hosted runners hide network telemetry, so prevention (no secrets, approval for fork builds) must carry the weight.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |
| sigma/01_ci_runner_executes_reported_fork_pr_payload_script.yml | Detection rule. | [01_ci_runner_executes_reported_fork_pr_payload_script.yml](./sigma/01_ci_runner_executes_reported_fork_pr_payload_script.yml) |
| sigma/02_build_host_connection_to_ntfy_sh.yml | Detection rule. | [02_build_host_connection_to_ntfy_sh.yml](./sigma/02_build_host_connection_to_ntfy_sh.yml) |
| sigma/03_ci_process_reads_pid1_memory_or_openssl_pkeyutl_encrypt.yml | Detection rule. | [03_ci_process_reads_pid1_memory_or_openssl_pkeyutl_encrypt.yml](./sigma/03_ci_process_reads_pid1_memory_or_openssl_pkeyutl_encrypt.yml) |
| sigma/04_process_requests_instance_metadata_role_credentials.yml | Detection rule. | [04_process_requests_instance_metadata_role_credentials.yml](./sigma/04_process_requests_instance_metadata_role_credentials.yml) |
| kql/k1_runner_egress_ntfy_sh_and_instance_metadata.kql | Detection query. | [k1_runner_egress_ntfy_sh_and_instance_metadata.kql](./kql/k1_runner_egress_ntfy_sh_and_instance_metadata.kql) |
| kql/k2_runner_process_payload_scripts_pid1_memory_openssl.kql | Detection query. | [k2_runner_process_payload_scripts_pid1_memory_openssl.kql](./kql/k2_runner_process_payload_scripts_pid1_memory_openssl.kql) |
| kql/k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql | Detection query. | [k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql](./kql/k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql) |
| yara/massimotest2028_fork_pr_ci_secret_theft.yar | Detection rule. | [massimotest2028_fork_pr_ci_secret_theft.yar](./yara/massimotest2028_fork_pr_ci_secret_theft.yar) |
| suricata/massimotest2028_ci_runner_egress_2026.rules | Detection rule. | [massimotest2028_ci_runner_egress_2026.rules](./suricata/massimotest2028_ci_runner_egress_2026.rules) |
| hunts/peak_h1_privileged_workflows_and_preview_builds_running_fork_code.md | PEAK hunt. | [peak_h1_privileged_workflows_and_preview_builds_running_fork_code.md](./hunts/peak_h1_privileged_workflows_and_preview_builds_running_fork_code.md) |
| hunts/peak_h2_fork_prs_changing_build_entry_points.md | PEAK hunt. | [peak_h2_fork_prs_changing_build_entry_points.md](./hunts/peak_h2_fork_prs_changing_build_entry_points.md) |
| hunts/peak_h3_ntfy_egress_artifacts_and_credential_rotation_scope.md | PEAK hunt. | [peak_h3_ntfy_egress_artifacts_and_credential_rotation_scope.md](./hunts/peak_h3_ntfy_egress_artifacts_and_credential_rotation_scope.md) |

## Sources

- [StepSecurity: Twenty Pull Requests, Eleven Projects](https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack)
- [OX Security: Fork Pull Requests Stole Build Secrets From Gemini CLI, Supabase, MUI and nodejs.org](https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/)
- [Corgea: massimotest2028 fork pull request CI and preview secret theft](https://corgea.com/research/massimotest2028-fork-pull-request-ci-preview-secret-theft-december-2026)
- [Let's Data Science: SafeDep report summary](https://letsdatascience.com/news/one-github-account-ran-secret-stealing-code-in-gemini-cli-ci-ed03ae2e)
- [GitHub Security Lab: Preventing pwn requests](https://securitylab.github.com/research/github-actions-preventing-pwn-requests)
