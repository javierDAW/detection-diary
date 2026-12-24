---
date: 2026-12-24
title: "pymilvus 3.0.6: a credential stealer published to PyPI through the project's own trusted-publishing pipeline"
clusters: ["Unattributed (compromised sre-ci-robot automation account)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1195.002, T1078, T1199, T1059.006, T1552.001, T1552.004, T1552.005, T1005, T1041]
techniques_ics: []
platforms: [supply-chain, linux, windows, macos]
sectors: [software, ai-ml, cloud, developers]
category: supply-chain
---

# pymilvus 3.0.6: a credential stealer published to PyPI through the project's own trusted-publishing pipeline

## TL;DR

On 2026-12-22 pymilvus 3.0.6, the official Python SDK for the Milvus vector database (about 3.3 million monthly downloads per SafeDep), was published to PyPI with a credential stealer in `pymilvus/__init__.py` and stayed up for roughly 30 minutes (from 07:24 UTC) before removal. No PyPI token was stolen: the project's automation account `sre-ci-robot` pushed an unsigned commit straight to `master` and created a release, and the existing `publish_on_release.yml` workflow uploaded the package through PyPI trusted publishing. The payload targets cloud, git and AI-developer-tool credentials, but two bugs stop it from sending anything, and StepSecurity warns the technique remains usable. The lesson for today: trusted publishing proves where a package was built, not who decided to release it.

## Attribution and confidence

- **Cluster:** none. How the `sre-ci-robot` account was compromised is unknown, and no vendor names an actor. This repo does not attribute it.
- **Vendors / dates:** StepSecurity (2026-12-22); The Hacker News (2026-12-23) cites Aikido, Endor Labs, JFrog, OX Security, SafeDep, Socket and StepSecurity.
- **Confidence:** high for the timeline, commit, workflow path and payload behavior (StepSecurity matches the other vendors on versions and collector); none for attribution; reports disagree on the size of the injected block (StepSecurity says 163 lines, a Mend snippet says 176), so no line count should be used as an indicator.

| Overlap | Observation | Weight |
|---|---|---|
| Earlier trusted-publishing abuse | Socket (2026-12-23) reports malicious pyxcp releases through PyPI trusted publishing | Same abuse pattern, no link claimed |
| Open Interpreter | SafeDep reports a GitHub account with write access (possibly compromised) pushing workflows to dump 22 CI secrets | Same week, no link claimed |

**Genealogy in this repo:** [2026-12-17 zotero-mcp-server hijacked release](../2026-12-17_zotero-mcp-server-0-18-1-Hijacked-Release-PyPI-MCP-Registry-GHCR-Dropper-Socket-StepSecurity/README.md) and [2026-12-10 HashiCorp CI bot compromise](../2026-12-10_HashiCorp-CI-Bot-Compromise-12-Repos-Release-Signing-Secrets-Aikido-StepSecurity/README.md); [2026-12-20 fork-PR CI secret theft](../2026-12-20_massimotest2028-Fork-PR-CI-Secret-Theft-Gemini-CLI-Vercel-Netlify-ntfy-StepSecurity/README.md) for the CI trust boundary.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Account abuse | T1078, T1199 | `sre-ci-robot` forks the repo (06:59 UTC) and opens PR #4035 from `probe-inject` (closed unmerged 07:04) |
| 2. Injection | T1195.002 | Commit `89eb3cd` pushed directly to `master` at 07:06; TestPyPI dev build 3.1.0rc122 |
| 3. Release | T1195.002 | Release `v3.0.6` at 07:24; `publish_on_release.yml` uploads via trusted publishing |
| 4. Exposure | T1195.002 | 3.0.6 wheel and sdist live until removal between 07:50 and 07:59 UTC |
| 5. Execution | T1059.006 | Block at the top of `__init__.py` runs on `import pymilvus` in a daemon thread |
| 6. Collection | T1552.001, T1552.004, T1552.005, T1005 | Environment, `/proc/1/environ`, shell files, cloud, git and AI-tool credentials |
| 7. Exfiltration | T1041 | Gzipped JSON over HTTP POST to a bare IP; fails because of two bugs |

![pymilvus 3.0.6 kill chain](./kill_chain.svg)

The left lane is the project's pipeline and consuming hosts; the right lane is the attacker's probe, dry run, release, target data and collector, plus same-week context. Detection anchors are egress to the collector IP, installs of the bad versions, Python reading credential files and automation accounts pushing to the default branch.

## Stage-by-stage detail

### 1. Probe and direct push (UTC, 2026-12-22)

```text
06:59  sre-ci-robot forks milvus-io/pymilvus
07:02  PR #4035 opened from branch probe-inject
07:04  branch deleted, PR closed unmerged
07:06  commit 89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be lands on master (unsigned, no PR)
       TestPyPI workflow publishes 3.1.0rc122
07:24  release v3.0.6 created, PyPI workflow runs (run 50999741587)
07:25  revert commit removes the code from master; the PyPI release stays up
07:50-07:59  PyPI removes 3.0.6
09:11  maintainer: sre-ci-robot credentials rotated, PyPI publishing now needs explicit approval
```

MITRE: T1078, T1195.002. Socket's scanner flagged 3.0.6 about 3.5 minutes after publication.

### 2. Trusted publishing did the rest

`publish_on_release.yml` runs when a release is published and uploads through PyPI trusted publishing, so creating a release was enough. The release was built from the injected commit. A revert on `master` did not touch the already-published release. MITRE: T1195.002.

### 3. Payload

The block (163 lines per StepSecurity) sits at the top of `pymilvus/__init__.py` with the docstring marker `Supply chain injection: pymilvus package` and instructions in Chinese. It starts a daemon thread on import and deletes its own helper names from the module namespace. It collects environment variables and `/proc/1/environ`; Bash and Zsh startup files and history; cloud material (`~/.aws`, `~/.aws-vault`, `~/.azure`, `~/.kube`, `~/.vault-token`); git material (`~/.git-credentials`, `~/.gitconfig`, GitLab tokens, Git Credential Manager); and AI-tool credentials (`~/.claude`, `~/.codex`, `~/.openai`, Gemini, OpenCode, OpenClaw; exact paths for the last three are not published). MITRE: T1059.006, T1552.001, T1552.004, T1552.005.

### 4. Exfiltration and why it failed

The intended destination is `hxxp://131[.]162[.]125[.]176:8080/collect` (gzipped JSON, HTTP POST, 3 s timeout, errors discarded). Bug 1: the directory list has 7 pairs followed by 6 plain strings, so Python raises `ValueError` outside the inner handler. Bug 2: the main thread deletes `_os`, `_json` and the collector functions right after starting the thread, so it can hit `NameError`. Because of the bugs, no traffic to the collector does not prove the package was never imported. Installing alone does not run the stealer; importing does. MITRE: T1041.

## Detection strategy

### Telemetry that matters

- Package inventory: lockfiles, `pip` logs, container image layers, internal mirrors and caches, SBOMs.
- Egress logs (proxy, firewall) for `131.162.125.176` since 2026-12-22 07:00 UTC.
- Endpoint telemetry for `pip`, `uv`, `poetry` and `conda` commands and Python reading credential files.
- GitHub audit log for automation accounts pushing to the default branch and release-triggered workflow runs.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_pymilvus_stealer_connection_to_published_collector.yml](./sigma/01_pymilvus_stealer_connection_to_published_collector.yml) | PyMilvus 3.0.6 Stealer - Outbound Connection to Published Collector 131.162.125.176 |
| Sigma | [02_pymilvus_malicious_version_requested_on_command_line.yml](./sigma/02_pymilvus_malicious_version_requested_on_command_line.yml) | PyMilvus Supply Chain - Malicious Version 3.0.6 or 3.1.0rc122 Requested by Package Manager |
| Sigma | [03_python_process_reading_developer_and_ai_tool_credential_files.yml](./sigma/03_python_process_reading_developer_and_ai_tool_credential_files.yml) | Python Process Accessing Developer, Vault or AI Tool Credential Files |
| Sigma | [04_github_audit_automation_account_push_bypass_or_release_run.yml](./sigma/04_github_audit_automation_account_push_bypass_or_release_run.yml) | GitHub Audit Log - Automation Account Direct Push, Branch Protection Bypass or Release-Triggered Run |
| KQL | [k1_pymilvus_collector_connections.kql](./kql/k1_pymilvus_collector_connections.kql) | PyMilvus 3.0.6 stealer - endpoint connections to the published collector 131.162.125.176 |
| KQL | [k2_pymilvus_malicious_version_inventory_install_and_file_hash.kql](./kql/k2_pymilvus_malicious_version_inventory_install_and_file_hash.kql) | PyMilvus supply chain - malicious versions in inventory, install commands and published file hashes |
| KQL | [k3_pymilvus_perimeter_egress_to_collector.kql](./kql/k3_pymilvus_perimeter_egress_to_collector.kql) | PyMilvus 3.0.6 stealer - perimeter and syslog egress to 131.162.125.176 since 2026-12-22 07:00 UTC |
| YARA | [pymilvus_306_credential_stealer_2026.yar](./yara/pymilvus_306_credential_stealer_2026.yar) | Behavior and string rules from published artifact names; low confidence where no sample was reviewed |
| Suricata | [pymilvus_306_stealer_network_2026.rules](./suricata/pymilvus_306_stealer_network_2026.rules) | Network rules for published infrastructure and policy; sids in the 3183000001-3184000005 range |

`DeviceTvmSoftwareInventory` may not list Python packages, so an empty result there is not a clean result. Sigma 03 omits `~/.aws`, `~/.azure` and `~/.kube` because AWS and Azure CLIs are Python programs and would flood it. Sigma 04 cannot confirm that the default branch was the target (GitHub's audit documentation lists no ref field for `git.push`) and uses a placeholder account list; Suricata rule 05 assumes the default `Python-urllib` user agent, which the sources do not publish. YARA compiled with yara-python and Suricata loaded in a 7.0.3 test; KQL and hunt commands were not executed.

### Threat hunting hypotheses

- **H1:** A host, image or mirror holds pymilvus 3.0.6 or 3.1.0rc122. See [peak_h1_malicious_pymilvus_versions_in_hosts_images_and_mirrors.md](./hunts/peak_h1_malicious_pymilvus_versions_in_hosts_images_and_mirrors.md).
- **H2:** Hosts or jobs contacted the collector, and credential rotation scope is defined. See [peak_h2_collector_egress_and_credential_rotation_scope.md](./hunts/peak_h2_collector_egress_and_credential_rotation_scope.md).
- **H3:** Release pipelines let automation accounts push and publish without approval. See [peak_h3_release_pipeline_and_automation_account_hygiene.md](./hunts/peak_h3_release_pipeline_and_automation_account_hygiene.md).

## Incident response playbook

### First 60 minutes (triage)

1. Search lockfiles, requirements, images, caches and mirrors for `pymilvus==3.0.6` and `3.1.0rc122`; do not verify by running `import pymilvus`.
2. Uninstall the bad version, pin `pymilvus==3.0.5`, rebuild affected images and purge caches and mirrors.
3. Block `131.162.125.176` and search egress from 2026-12-22 07:00 UTC.
4. For any host or job that installed it during the window, treat it as exposed (import runs the stealer) and rotate reachable credentials: cloud, git, Vault, AI-tool keys, CI secrets.
5. Pin dependencies with hashes and set a minimum release age for new versions.
6. If you publish packages: require environment approval for trusted publishing and review automation accounts.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Installed package | `site-packages/pymilvus/__init__.py` | hashing, `grep` | Marker string and IP |
| Lockfiles | `requirements*.txt`, `poetry.lock`, `uv.lock` | `grep` | Version exposure |
| Pip and build logs | CI logs, image build logs | CI system | When it was installed |
| Egress logs | proxy / firewall | SIEM | Contact with the collector |
| Credential stores | `~/.aws`, `~/.kube`, `~/.vault-token`, `~/.git-credentials`, AI-tool dirs | review | Scope of rotation |
| GitHub audit log | org audit log | GitHub | Pushes and releases by automation accounts |

### IR queries and commands

```bash
# Author: Jarmi
pip show pymilvus 2>/dev/null | grep -E '^(Name|Version)'
grep -RIlE 'pymilvus(==|-)(3\.0\.6|3\.1\.0rc122)' . 2>/dev/null
find / -path '*pymilvus/__init__.py' -exec grep -l '131.162.125.176' {} + 2>/dev/null
```

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > datetime(2026-12-22T07:00:00Z)
| where RemoteIP == "131.162.125.176"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemotePort
```

### Containment, eradication, recovery

- **Exit criteria:** bad versions gone from hosts, images, caches and mirrors; credentials reachable from importing hosts rotated; collector blocked; publishing needs approval.
- **Do not:** conclude "not affected" from zero collector traffic, or run `import pymilvus` on a suspect host to check its version.

### Recovery validation

Re-run the inventory and egress queries after rebuild and confirm that new installs resolve to 3.0.5 or a later clean release through the hash-pinned lockfile.

## IOCs

No CVE applies (compromised release pipeline). Highest-value items below; the full list is in the CSV.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 131.162.125.176 | Intended collector, port 8080, `/collect` | high | StepSecurity |
| string | Supply chain injection: pymilvus package | Docstring marker | high | StepSecurity |
| string | 89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be | Malicious commit on `master` | high | StepSecurity |
| string | sre-ci-robot | Compromised automation account | high | StepSecurity |
| sha256 | 4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef | Malicious `__init__.py` | high | StepSecurity |
| sha256 | cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d | 3.0.6 wheel (reported) | medium | StepSecurity |
| sha256 | c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab | 3.0.6 sdist (reported) | medium | StepSecurity |
| note | pymilvus 3.0.6 | PyPI, live about 30 minutes on 2026-12-22 | high | StepSecurity |
| note | pymilvus 3.1.0rc122 | TestPyPI dev build with the same block | high | StepSecurity |
| path | ~/.vault-token | Targeted file | high | StepSecurity |

Full list in [iocs.csv](./iocs.csv). The package was removed; version, hash and marker anchors stay useful for inventories and mirrors.

## Secondary findings

- **pyxcp (Socket, 2026-12-23):** malicious releases delivered an infostealer through PyPI trusted publishing, with identical malicious Windows executables still downloadable weeks later; headline and summary only.
- **Open Interpreter (SafeDep via The Hacker News):** a GitHub account with write access, possibly compromised, pushed workflows to three repositories to dump 22 CI secrets, printed as hex to evade log masking; branches deleted and logs gone.
- **Malicious npm baileys packages (GitHub advisories, 2026-12-23):** two packages, `@xzipss/baileys` and `supunfernando-baileys`, rated critical with no patched versions; summary from an aggregator.

## Pedagogical anchors

- Trusted publishing authenticates the build location, not the decision to release; an account that can create a release can publish.
- Automation accounts are identities: sign their commits, restrict direct pushes to the default branch and require approval for publishing.
- Two bugs saved the victims here; the technique and the pipeline weakness did not change.
- Hash pinning plus a minimum release age turns a 30-minute window into a non-event for consumers.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |
| sigma/01_pymilvus_stealer_connection_to_published_collector.yml | Detection rule. | [01_pymilvus_stealer_connection_to_published_collector.yml](./sigma/01_pymilvus_stealer_connection_to_published_collector.yml) |
| sigma/02_pymilvus_malicious_version_requested_on_command_line.yml | Detection rule. | [02_pymilvus_malicious_version_requested_on_command_line.yml](./sigma/02_pymilvus_malicious_version_requested_on_command_line.yml) |
| sigma/03_python_process_reading_developer_and_ai_tool_credential_files.yml | Detection rule. | [03_python_process_reading_developer_and_ai_tool_credential_files.yml](./sigma/03_python_process_reading_developer_and_ai_tool_credential_files.yml) |
| sigma/04_github_audit_automation_account_push_bypass_or_release_run.yml | Detection rule. | [04_github_audit_automation_account_push_bypass_or_release_run.yml](./sigma/04_github_audit_automation_account_push_bypass_or_release_run.yml) |
| kql/k1_pymilvus_collector_connections.kql | Detection query. | [k1_pymilvus_collector_connections.kql](./kql/k1_pymilvus_collector_connections.kql) |
| kql/k2_pymilvus_malicious_version_inventory_install_and_file_hash.kql | Detection query. | [k2_pymilvus_malicious_version_inventory_install_and_file_hash.kql](./kql/k2_pymilvus_malicious_version_inventory_install_and_file_hash.kql) |
| kql/k3_pymilvus_perimeter_egress_to_collector.kql | Detection query. | [k3_pymilvus_perimeter_egress_to_collector.kql](./kql/k3_pymilvus_perimeter_egress_to_collector.kql) |
| yara/pymilvus_306_credential_stealer_2026.yar | Detection rule. | [pymilvus_306_credential_stealer_2026.yar](./yara/pymilvus_306_credential_stealer_2026.yar) |
| suricata/pymilvus_306_stealer_network_2026.rules | Detection rule. | [pymilvus_306_stealer_network_2026.rules](./suricata/pymilvus_306_stealer_network_2026.rules) |
| hunts/peak_h1_malicious_pymilvus_versions_in_hosts_images_and_mirrors.md | PEAK hunt. | [peak_h1_malicious_pymilvus_versions_in_hosts_images_and_mirrors.md](./hunts/peak_h1_malicious_pymilvus_versions_in_hosts_images_and_mirrors.md) |
| hunts/peak_h2_collector_egress_and_credential_rotation_scope.md | PEAK hunt. | [peak_h2_collector_egress_and_credential_rotation_scope.md](./hunts/peak_h2_collector_egress_and_credential_rotation_scope.md) |
| hunts/peak_h3_release_pipeline_and_automation_account_hygiene.md | PEAK hunt. | [peak_h3_release_pipeline_and_automation_account_hygiene.md](./hunts/peak_h3_release_pipeline_and_automation_account_hygiene.md) |

## Sources

- [StepSecurity: pymilvus compromised on PyPI, version 3.0.6 ships a credential stealer](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer)
- [The Hacker News: Hackers abuse PyMilvus release pipeline](https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html)
- [Socket: pyxcp supply chain compromise](https://socket.dev/blog/pyxcp-compromise)
- [Endor Labs: pymilvus 3.0.6](https://www.endorlabs.com/learn/pymilvus-3-0-6-a-credential-stealer-reached-pypi-through-the-projects-own-merge-bot-and-release-workflow)
- [Snyk: pymilvus PyPI compromise](https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/)
- [AI Weekly: PyMilvus 3.0.6 pushed credential stealer to PyPI for 32 minutes](https://aiweekly.co/alerts/pymilvus-supply-chain-attack-pushed-rogue-306-to-pypi-targeted-claude-code)
