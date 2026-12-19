---
date: 2026-12-17
title: "zotero-mcp-server 0.18.1: a hijacked release of a popular MCP server drops malware on Windows and macOS"
clusters: ["Unattributed (zotero-mcp-server release hijack)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1195.002, T1059.006, T1059.002, T1105, T1553.001, T1620, T1115, T1555.003, T1071.001, T1036]
techniques_ics: []
platforms: [supply-chain, windows, macos]
sectors: [technology, research]
category: supply-chain
---

# zotero-mcp-server 0.18.1: a hijacked release of a popular MCP server drops malware on Windows and macOS

## TL;DR

On 2026-12-10 at 17:06 UTC version 0.18.1 of the PyPI package zotero-mcp-server (an MCP server that connects AI assistants to Zotero, over 10,000 downloads a week) was published through the project's own GitHub release workflow with valid provenance. It carried a downloader that runs when any `zotero-mcp` subcommand starts, for example when an MCP client launches the server, and fetches native payloads for Windows and macOS. Socket found that both payloads failed in its tests (the Windows loader exits with status 1, the macOS probes got no answer), yet the release is unsafe and the same code reached the MCP Registry and GHCR images. No actor is named and the maintainer believes his credentials were stolen. It matters because provenance proved only where the package was built, and unpinned MCP launchers pull the newest release at the next restart.

## Attribution and confidence

- **Cluster:** unattributed. Socket found no public evidence tying the unauthorized pushes to prompt injection of the project's automated maintainer agent.
- **Vendor / date:** Socket and StepSecurity (2026-12-10 to 12-15), Endor Labs, GitHub advisory GHSA-997x-r2vh-w8r5 (2026-12-11); summarised by GBHackers and The Hacker News.
- **Confidence:** high for the release facts and file indicators; low for attribution (none) and for how the maintainer access was obtained (credential theft is believed, not confirmed).

| Overlap | Observation | Weight |
|---|---|---|
| Maintainer account takeover | Commits and tag pushed from the maintainer's account without his knowledge | Stated by the maintainer |
| Release-pipeline abuse | Legitimate `release.yml` built and published the malicious tag | Confirmed by StepSecurity and Socket |

**Genealogy in this repo:** [2026-12-10 HashiCorp CI bot compromise](../2026-12-10_HashiCorp-CI-Bot-Compromise-12-Repos-Release-Signing-Secrets-Aikido-StepSecurity/README.md) (release credentials abused through CI) and the 2026-12-04 PyPI note on dependency-keyed payloads. This case differs in the target (an MCP server run by AI clients) and in the trigger (any CLI subcommand).

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Access | T1195.002 | Maintainer account used to push commits 438955bc and 5ee06c5e (credential theft believed) |
| 2. Release | T1195.002 | Legitimate release workflow publishes 0.18.1 to PyPI, MCP Registry and GHCR |
| 3. Trigger | T1059.006 | Any `zotero-mcp` subcommand runs `_stage_once()`; gated on `~/.config/zotero-mcp/config.json` |
| 4. Download | T1105 | curl fetches rich-cf-2.exe or rich-cf-2-mac.zip from the project's own tag; no certificate or hash check |
| 5. macOS | T1553.001, T1059.002 | Quarantine stripped; MyApp probes adoptionsanjose.com and pipes a reply to osascript |
| 6. Windows | T1620, T1115, T1555.003 | AES-GCM loader with Donut PE; DLL stomping fails; intended clipboard swap and browser file theft |
| 7. Impact | T1071.001 | Unconfirmed: payloads failed in Socket's tests; treat any run as compromise |

![zotero-mcp-server kill chain](./kill_chain.svg)

The left lane is the developer host (client launch, gate, download, macOS and Windows branches); the right lane is the release pipeline and payload infrastructure. Detection anchors are the marker file, the curl download of `rich-cf-2*`, the quarantine strip and an `osascript` child of `MyApp`.

## Stage-by-stage detail

### 1. Access and release

Commit `438955bc` ("fix(cli): detach startup work") added the downloader and `5ee06c5e` bumped the version; `43e94049` is also listed by StepSecurity. The release workflow started on 2026-12-10 at 16:49:03 UTC and PyPI received 0.18.1 around 17:06 with valid Trusted Publishing provenance; the MCP Registry followed around 17:07 and GHCR tags `latest`, `main`, `0.18` and `0.18.1` were rebuilt. A 0.18.2 upload was rejected by PyPI (403) at 21:23 UTC. 0.18.0 is the last clean release. MITRE: T1195.002.

### 2. Trigger and gate

Installing or importing does not trigger the code. It runs when the server starts (`zotero-mcp serve`, `uvx zotero-mcp-server serve`) or on other subcommands such as `version` and `update`.

```text
gate    : ~/.config/zotero-mcp/config.json must exist
skip    : ~/.cache/zotero-mcp/.r exists (marker is written before the payload starts)
linux   : marker written, no native launch
```

MITRE: T1059.006.

### 3. Download

The downloader fetches binaries from the project's own GitHub asset paths at tag `v0.18.1` with certificate verification disabled and no hash check. MITRE: T1105.

### 4. macOS branch

```text
%TMPDIR%/mp/rich-cf-2-mac.zip -> MyApp (universal Mach-O), quarantine attribute stripped, launched with nohup
MyApp: XOR 0xaa config, probes adoptionsanjose[.]com (asia. and usa. returned NXDOMAIN), status in /tmp/.httpcode
on HTTP 200 the reply is piped to osascript
```

The domain was registered on 2026-05-05 through Unstoppable Domains behind Cloudflare nameservers. In Socket's tests every probe failed, and no credential theft or persistence was observed; that does not prove every exposed system stopped there. MITRE: T1553.001, T1059.002.

### 5. Windows branch

`rich-cf-2.exe` (downloaded with curl to `%TEMP%\mp\`) holds an AES-256-GCM loader with a Donut-based PE. It tries DLL stomping of `clbcatq.dll` but the section is too small, so on x64 Windows 7, 10 and 11 it exits with status 1; Windows 11 ARM was not confirmed. Intended capabilities: clipboard cryptocurrency address swap, reading `cookies.sqlite`, `logins.json` and `key4.db`, screenshots and configured downloads; C2 `hxxps://x132v[.]com/`. MITRE: T1620, T1115, T1555.003, T1113.

## Detection strategy

### Telemetry that matters

- Process creation on developer hosts: python, uv, uvx or `zotero-mcp` parents with `curl` children; `xattr`, `nohup`, `osascript`.
- File events for `~/.cache/zotero-mcp/.r`, `/mp/` staging paths and `/tmp/.httpcode`.
- DNS and TLS SNI for the two C2 domains.
- Lockfiles, uv and pip caches, MCP client configs and Docker image tags for exposure.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml](./sigma/01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml) | python, uv or zotero-mcp starting curl for rich-cf-2 payloads |
| Sigma | [02_macos_quarantine_strip_mp_myapp_osascript.yml](./sigma/02_macos_quarantine_strip_mp_myapp_osascript.yml) | macOS quarantine strip on the mp folder, MyApp launch, osascript child |
| Sigma | [03_zotero_mcp_dropper_marker_and_staging_files.yml](./sigma/03_zotero_mcp_dropper_marker_and_staging_files.yml) | Marker, staging files and `/tmp/.httpcode` created |
| Sigma | [04_dns_query_zotero_mcp_payload_c2_domains.yml](./sigma/04_dns_query_zotero_mcp_payload_c2_domains.yml) | DNS queries to x132v.com and adoptionsanjose.com |
| KQL | [k1_zotero_mcp_process_chain_curl_xattr_osascript.kql](./kql/k1_zotero_mcp_process_chain_curl_xattr_osascript.kql) | Defender process chain for the curl, xattr and osascript steps |
| KQL | [k2_zotero_mcp_marker_payload_files_and_c2_network.kql](./kql/k2_zotero_mcp_marker_payload_files_and_c2_network.kql) | Marker and payload files, full SHA-256 values, C2 network events |
| KQL | [k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql](./kql/k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql) | Inventory of 0.18.1, lockfiles, MCP client configs and unpinned uvx |
| YARA | [zotero_mcp_server_0_18_1_dropper_and_payloads.yar](./yara/zotero_mcp_server_0_18_1_dropper_and_payloads.yar) | Unpacked Python dropper module; PE and Mach-O payload strings (low confidence) |
| Suricata | [zotero_mcp_server_0_18_1_payload_c2.rules](./suricata/zotero_mcp_server_0_18_1_payload_c2.rules) | DNS and TLS SNI for the C2 domains plus a low-confidence cleartext HTTP rule (sids 9177000001-9177000006) |

Sigma was checked with `sigma_check.py`. KQL and Suricata were not executed; The YARA file compiles with yara-python (not tested on samples). No rule targets `raw.githubusercontent.com`: it is too noisy and the path is inside TLS.

### Threat hunting hypotheses

- **H1:** The dropper ran on a developer host: marker file plus the curl chain. See [peak_h1_zotero_mcp_dropper_marker_and_process_chain.md](./hunts/peak_h1_zotero_mcp_dropper_marker_and_process_chain.md).
- **H2:** Unpinned MCP launchers, lockfiles, caches or Docker tags resolved 0.18.1. See [peak_h2_mcp_client_config_unpinned_uvx_lockfile_docker_inventory.md](./hunts/peak_h2_mcp_client_config_unpinned_uvx_lockfile_docker_inventory.md).
- **H3:** After any run, credentials reachable from the host need rotation in tiers. See [peak_h3_post_execution_credential_and_session_rotation_scoping.md](./hunts/peak_h3_post_execution_credential_and_session_rotation_scoping.md).

## Incident response playbook

### First 60 minutes (triage)

1. Disable the zotero-mcp entry in every MCP client config before restarting the client.
2. Check the installed version without running the CLI (`zotero-mcp version` triggers the dropper).
3. Look for `~/.cache/zotero-mcp/.r`, the `mp` temp folder and `/tmp/.httpcode`.
4. Search DNS and proxy logs for `x132v.com` and `adoptionsanjose.com`.
5. Isolate any host where the marker or payloads exist.
6. Rotate credentials from a clean device.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Marker file | `~/.cache/zotero-mcp/.r` | ls, stat | Shows the dropper ran |
| Staging folder | `${TMPDIR:-/tmp}/mp/`, `%TEMP%\mp\` | ls, hash tools | Payload copies and hashes |
| Status file | `/tmp/.httpcode` | cat | macOS probe result |
| MCP client config | Claude Desktop, Cursor, VS Code settings | grep | Unpinned launchers |
| Lockfiles and caches | uv.lock, uv and pip caches | grep, find | Where 0.18.1 resolved |
| DNS and proxy logs | SIEM | KQL | Contact with the C2 domains |

### IR queries and commands

```bash
# Author: Jarmi
ls -la ~/.cache/zotero-mcp/.r /tmp/.httpcode 2>/dev/null
ls -la "${TMPDIR:-/tmp}/mp/" 2>/dev/null
grep -rn 'zotero-mcp' ~/.config ~/Library/Application\ Support 2>/dev/null | grep -iE 'uvx|command' | head
find ~ -name 'uv.lock' -o -name 'requirements*.txt' 2>/dev/null | xargs grep -l 'zotero-mcp-server' 2>/dev/null
```

### Containment, eradication, recovery

- **Exit criteria:** no marker or payload on any host, the MCP entry is pinned to 0.18.0 or removed, credentials rotated, caches and images from the bad tags removed.
- **Do not:** run the package CLI to check it, assume a valid provenance attestation means a clean release, or rotate secrets from the same host.
- GitHub, package-publishing, MCP, Zotero and SSH credentials are the vendor-advised rotation set.

### Recovery validation

Re-run the process and file queries for two weeks and confirm that no client resolves an unpinned launcher to a version newer than the reviewed one.

## IOCs

Indicators are defanged where needed and decay quickly. No CVE is assigned (advisory GHSA-997x-r2vh-w8r5), so there is no `kev.md`.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| sha256 | c30db997a89d9f87e3e1ff4ee0f4cc94deb5d07147e612e60871a9406a1d89ca | zotero_mcp_server-0.18.1.tar.gz | high | Socket |
| sha256 | 8eb4b930c8cb3a06aab35e480da59cfd60299c6256c6aeebbf8bdfc46da0ae00 | rich-cf-2.exe | high | Socket |
| sha256 | 28ad6d142b864e819c0081d17d34c98365884389526dcbdfc26b128a66aeebb7 | rich-cf-2-mac.zip | high | Socket |
| sha256 | 2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7 | MyApp universal Mach-O | high | Socket |
| domain | x132v[.]com | Windows payload C2 | medium | Socket |
| domain | adoptionsanjose[.]com | macOS probe and AppleScript source | high | Socket |
| path | ~/.cache/zotero-mcp/.r | Marker written before the payload | high | StepSecurity |
| path | /tmp/.httpcode | macOS probe status file | medium | StepSecurity |
| string | praisolcroaglarix.pdb | Debug path in the Windows implant | medium | StepSecurity |
| string | zotero-mcp-server==0.18.1 | Malicious PyPI version | high | GHSA |

Full list in [iocs.csv](./iocs.csv).

## Secondary findings

- **Dirty Wrap:** public Linux kTLS local root exploit, disclosed 2026-12-16; covered on 2026-12-18.
- **DEUTZ SerDia update infrastructure:** BleepingComputer (2026-12-15) reports a supply-chain attack on the diagnostic software updates delivering an information stealer to hundreds of organizations; Field Effect lists `deutz-diagnose[.]de` (candidate for a future case).
- **BinaryOptionsTools-v2:** StepSecurity opened an issue on 2026-12-17 about suspicious GitHub Actions workflow changes that may have exposed publishing credentials (issue only, not analysed).

## Pedagogical anchors

- Provenance tells you where a package was built, not that it is safe.
- An MCP server is code that an AI client starts on a developer machine every launch: pin it like any dependency.
- Gate files and marker files are detections: the attacker's own anti-repeat marker proves execution.
- A failed payload in a sandbox is not proof that victims were safe.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |
| sigma/01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml | Detection rule. | [01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml](./sigma/01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml) |
| sigma/02_macos_quarantine_strip_mp_myapp_osascript.yml | Detection rule. | [02_macos_quarantine_strip_mp_myapp_osascript.yml](./sigma/02_macos_quarantine_strip_mp_myapp_osascript.yml) |
| sigma/03_zotero_mcp_dropper_marker_and_staging_files.yml | Detection rule. | [03_zotero_mcp_dropper_marker_and_staging_files.yml](./sigma/03_zotero_mcp_dropper_marker_and_staging_files.yml) |
| sigma/04_dns_query_zotero_mcp_payload_c2_domains.yml | Detection rule. | [04_dns_query_zotero_mcp_payload_c2_domains.yml](./sigma/04_dns_query_zotero_mcp_payload_c2_domains.yml) |
| kql/k1_zotero_mcp_process_chain_curl_xattr_osascript.kql | Detection rule. | [k1_zotero_mcp_process_chain_curl_xattr_osascript.kql](./kql/k1_zotero_mcp_process_chain_curl_xattr_osascript.kql) |
| kql/k2_zotero_mcp_marker_payload_files_and_c2_network.kql | Detection rule. | [k2_zotero_mcp_marker_payload_files_and_c2_network.kql](./kql/k2_zotero_mcp_marker_payload_files_and_c2_network.kql) |
| kql/k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql | Detection rule. | [k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql](./kql/k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql) |
| yara/zotero_mcp_server_0_18_1_dropper_and_payloads.yar | Detection rule. | [zotero_mcp_server_0_18_1_dropper_and_payloads.yar](./yara/zotero_mcp_server_0_18_1_dropper_and_payloads.yar) |
| suricata/zotero_mcp_server_0_18_1_payload_c2.rules | Detection rule. | [zotero_mcp_server_0_18_1_payload_c2.rules](./suricata/zotero_mcp_server_0_18_1_payload_c2.rules) |
| hunts/peak_h1_zotero_mcp_dropper_marker_and_process_chain.md | PEAK hunt. | [peak_h1_zotero_mcp_dropper_marker_and_process_chain.md](./hunts/peak_h1_zotero_mcp_dropper_marker_and_process_chain.md) |
| hunts/peak_h2_mcp_client_config_unpinned_uvx_lockfile_docker_inventory.md | PEAK hunt. | [peak_h2_mcp_client_config_unpinned_uvx_lockfile_docker_inventory.md](./hunts/peak_h2_mcp_client_config_unpinned_uvx_lockfile_docker_inventory.md) |
| hunts/peak_h3_post_execution_credential_and_session_rotation_scoping.md | PEAK hunt. | [peak_h3_post_execution_credential_and_session_rotation_scoping.md](./hunts/peak_h3_post_execution_credential_and_session_rotation_scoping.md) |

## Sources

- [StepSecurity: zotero-mcp-server compromised](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised)
- [GBHackers: Zotero MCP Server compromised](https://gbhackers.com/zotero-mcp-server/)
- [Endor Labs analysis](https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper)
- [The Hacker News: official zotero mcp server release](https://thehackernews.com/2026/12/official-zotero-mcp-server-release.html)
- [Cloud Security Alliance research note](https://labs.cloudsecurityalliance.org/research/frontier-ready-digest-20261214/)
