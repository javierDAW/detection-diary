---
date: 2026-11-23
title: "Operation ShadowCloud: GraphDoor and GitDoor backdoors use Microsoft Graph, SharePoint, GitHub and Ably as C2 against government networks in Asia and Africa"
clusters: ["Unattributed (Chinese-speaking, tool overlap with FamousSparrow and CopperTurtle)"]
cluster_country: "China-nexus (low-medium confidence, Kaspersky GReAT)"
techniques_enterprise: [T1219, T1105, T1574.002, T1027, T1027.007, T1102.002, T1071.001, T1056.001, T1113, T1057, T1059.003, T1090, T1572, T1055, T1003.001, T1555.003, T1187]
techniques_ics: []
platforms: [windows, cloud-multi]
sectors: [government, telecom]
category: espionage
---

# Operation ShadowCloud: GraphDoor and GitDoor cloud-service backdoors

## TL;DR

On 2026-11-17 Kaspersky GReAT published a two-part report on Operation ShadowCloud: two Windows backdoors, GitDoor and GraphDoor, that take commands and store stolen data in legitimate cloud services (GitHub issues and Ably for GitDoor; a Microsoft Graph application token and a SharePoint drive for GraphDoor) instead of a classic C2 server. Victims are government networks in Asia and Africa (one Taiwanese organization is described in detail). The initial access vector is unknown; in the cases described an earlier MeshCentral Agent dropped a legitimate signed host, a loader DLL and an encrypted `config.ini` side by side in `System32`. Kaspersky does not name a group and points to Chinese-speaking actors with tool overlap to FamousSparrow and CopperTurtle. It matters today because the traffic looks like normal Microsoft 365, GitHub or Ably use, so detection has to rest on which process talks to those services and on the staging files, not on domains.

## Attribution and confidence

- **Cluster:** no group named; Kaspersky says it lacks enough information for a definitive link.
- **Vendor and date:** Kaspersky GReAT (Saurabh Sharma, Noushin Shabab), 2026-11-17, parts 1 (GitDoor) and 2 (GraphDoor); Cyber Security News 2026-11-17 (secondary; carries the proxy IP list).
- **Confidence:** attribution **low-medium** (Chinese-speaking operators suggested by tooling and infrastructure overlap); technical mechanics **high** for the items quoted verbatim by the vendor, **medium** where only a summary of the page was available to this analysis.

| Overlap | Observation |
|---|---|
| FamousSparrow | A renamed Avast binary (`excint.exe`) sideloading `wtsapi32.dll` shares an RC4 key with a FamousSparrow sample according to ESET (via Kaspersky) |
| CopperTurtle | `pdfset.exe` in a PDF24 folder loaded PLEAD RAT one day before GitDoor appeared on the same host |
| Design family | Cloud-mailbox and cloud-drive C2 designs are also seen in other recent backdoors; Kaspersky states the overlap does not prove a direct link |
| Victimology | Government networks in Asia and Africa; Taiwanese organization with two MeshCentral Agent instances |

**Genealogy in this repo:** [2026-11-16 CopperDragon / Sparrow framework](../2026-11-16_CopperDragon-Sparrow-Framework-SilentDelivery-OceanGate-DarkWire-China-Nexus-Check-Point/README.md) covers the FamousSparrow lineage that Kaspersky overlaps with. No link between that case and ShadowCloud is claimed beyond the vendor's tool overlap.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Prior foothold | T1219, T1105 | MeshCentral Agent hard-coded to a remote C2 drops host, loader and `config.ini`; initial access unknown |
| 2. Sideload staging | T1574.002 | Legitimate signed host plus loader DLL plus encrypted payload in `System32` or `System32\dts\pc\apo4x` |
| 3. Loader and backdoor start | T1027, T1027.007 | Custom Base64 + RC4 + XOR decode, RWX memory, API hashing, named pipe, `ProgramData\Intel_Log` |
| 4. Cloud-service C2 | T1102.002, T1071.001 | Graph token and SharePoint drive (GraphDoor); GitHub issues plus Ably (GitDoor) |
| 5. Plug-in tasking | T1056.001, T1113, T1057, T1059.003 | Screenshot, process list, keylogger, `shell` and `adsmload` commands; GitDoor also injection and credential modules |
| 6. Proxies and follow-on | T1090, T1572 | Erfrp-derived reverse proxy, Ably channels, SOCKS5 over Ably WebSocket, Cobalt Strike beacons |

![ShadowCloud GraphDoor and GitDoor kill chain](./kill_chain.svg)

The single lane runs from the earlier foothold through staging, in-memory loading, cloud-service C2, tasking and proxy tunnels; red boxes are the sideload staging, the cloud C2 and the proxy tunnels. Detection anchors are the `Intel_Log` folder, `logs.dat`, a sideload host resolving cloud domains and the two SharePoint tenant names.

## Stage-by-stage detail

### 1. Prior foothold with MeshCentral Agent

Part 1 of the report states the entry point is unknown and that the evidence points to reuse of an earlier infection. A MeshCentral Agent (MD5 `74b025084026d8d9a64661bf995d835b`) hard-coded to a remote server dropped a legitimate sideload host, a malicious loader DLL and an encrypted payload file. MITRE: T1219, T1105.

```text
wss://27.102.66[.]162:443/agent.ashx
```

### 2. DLL sideload staging

Two instances were seen on one organization. Instance 1 placed the Sandboxie `start.exe`, the loader `sbiedll.dll` and the payload `config.ini` directly in `C:\windows\system32\`. Instance 2 used a Python application with its `python39.dll` loader in a deeper folder. Other host and loader names in the report: `javaw.exe`, `pythonw.exe`, `zoomit.exe` (run as a service), `jli.dll`, `WINMM.dll`, `libcef.dll`. MITRE: T1574.002.

```text
C:\windows\system32\start.exe   C:\windows\system32\sbiedll.dll   C:\windows\system32\config.ini
C:\Windows\system32\dts\pc\apo4x\dtsapo4service.exe   ...\apo4x\python39.dll   ...\apo4x\config.ini
```

### 3. Loader decode and backdoor start

The type 1 loader reads `config.ini` through native file APIs, decodes it with a custom Base64, then RC4, then XOR (sample-specific 16-byte keys), marks memory RWX and runs the backdoor; imports are resolved by CRC32 hash. GraphDoor hashes API names with DJB2 and deliberately triggers an exception handled by a vectored handler to run the call. It builds a pipe named from its PID and a working folder with a random GUID. MITRE: T1027, T1027.007.

```text
\\.\pipe\p%lu      C:\ProgramData\Intel_Log\<random GUID>
```

### 4. Command and control through cloud services

GraphDoor authenticates with a hard-coded application (client credentials) to `login.microsoftonline.com`, requests a token for `https://graph.microsoft.com/.default`, and uploads host data with a Graph PUT as `main.<8-char code>.js.map` into a SharePoint drive; commands and plug-ins are read from SharePoint lists. Allowed command file extensions are `.js`, `.swp`, `.tmp`, `.kmap`, `.pmap`, `.apmap`. GitDoor uses the GitHub API (issues titled `problem [GUID]` and the contents API, with a public repo for downloads and a private one for uploads) and Ably REST. Both use the commit message `commit from INSOMNIA`. The attacker app and the attacker SharePoint tenants are outside the victim's Microsoft tenant, so the victim's Entra logs will not show these sign-ins. MITRE: T1102.002, T1071.001.

```text
buildersemp[.]sharepoint[.]com   cskautogo[.]sharepoint[.]com   api.github.com   rest.ably.io
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.6261.96 Safari/537.36
```

### 5. Plug-in tasking

Plug-ins are small loaders followed by a COFF object with entry point `go`. `scr.ts` takes screenshots, `pr.ts` lists processes (enabling SeDebugPrivilege), `kl.ts` is a keylogger that is only fetched if `log.lock` already exists, and `moveDir.ts` relocates the backdoor files. Keystrokes go to an XOR-encrypted file in a certificate cache folder. Commands add `shell` (runs through `cmd.exe /C`) and `adsmload` (payload hidden as fake MAC address strings decoded with `RtlEthernetStringToAddressA`). GitDoor adds a file manager, process injection, a Mimikatz-derived module, browser cookie theft (CookieKatz) and PetitPotam. MITRE: T1056.001, T1113, T1057, T1059.003, T1055, T1003.001, T1555.003, T1187.

```text
%APPDATA%\Microsoft\SystemCertificates\Cache\logs.dat     log.lock
```

### 6. Proxy tunnels and follow-on

Three proxy plug-ins: an Erfrp-derived Go reverse proxy, an Ably channel client and a SOCKS5 relay over an Ably Pusher-compatible WebSocket. Because the proxy target arrives through the channel, the backdoor has no fixed C2 domain. Cobalt Strike beacons were seen on GraphDoor hosts; the news article lists proxy IPs, some with weak credentials in the vendor table, and two Cobalt Strike domains. These are second-hand and likely decayed. MITRE: T1090, T1572.

```text
twnic[.]top   ekmt[.]tw   103.106.230[.]33   123.58.205[.]105
```

## Detection strategy

### Telemetry that matters

- **Endpoint:** Sysmon EID 11 (file create), EID 22 (DNS query), EID 3 (network connection), EID 7 (image load); Defender XDR `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceImageLoadEvents`.
- **Network:** TLS SNI, DNS and proxy logs for the two SharePoint tenants, `rest.ably.io` and `api.github.com`, correlated with the originating process on the host.
- **Identity:** own-tenant Entra service principal hygiene only; the attacker app and tenants are not in your logs.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_file_creation_in_programdata_intel_log_or_keylogger_logs_dat.yml](./sigma/01_file_creation_in_programdata_intel_log_or_keylogger_logs_dat.yml) | files under `ProgramData\Intel_Log` or the `logs.dat` keylog path |
| Sigma | [02_sideload_staging_config_ini_with_loader_dll_in_system32_or_dts_apo4x.yml](./sigma/02_sideload_staging_config_ini_with_loader_dll_in_system32_or_dts_apo4x.yml) | `config.ini` and loader DLL names created under `System32` or `dts\pc\apo4x` |
| Sigma | [03_sideload_host_process_connecting_to_cloud_c2_services.yml](./sigma/03_sideload_host_process_connecting_to_cloud_c2_services.yml) | javaw, pythonw, zoomit, start.exe resolving Graph, SharePoint, GitHub or Ably |
| Sigma | [04_dns_or_connection_to_shadowcloud_sharepoint_tenants_or_meshagent_ip.yml](./sigma/04_dns_or_connection_to_shadowcloud_sharepoint_tenants_or_meshagent_ip.yml) | DNS for the two tenants and the Cobalt Strike domains |
| KQL | [k1](./kql/k1_intel_log_logs_dat_and_sideload_staging_files.kql) | file events for the staging and keylog paths |
| KQL | [k2](./kql/k2_non_browser_processes_to_graph_sharepoint_github_ably.kql) | non-browser processes reaching cloud C2 services, plus the MeshAgent IP |
| KQL | [k3](./kql/k3_loader_dll_names_loaded_from_non_standard_paths_by_sideload_hosts.kql) | loader DLL names loaded from unusual paths |
| YARA | [shadowcloud_graphdoor_gitdoor_strings.yar](./yara/shadowcloud_graphdoor_gitdoor_strings.yar) | two low-confidence rules from published strings; scan memory dumps or decrypted payloads, not `config.ini` |
| Suricata | [shadowcloud_graphdoor_gitdoor.rules](./suricata/shadowcloud_graphdoor_gitdoor.rules) | sids 9153001-9153004: MeshAgent IP, tenant SNI, second-hand IP list, `rest.ably.io` lead |

Everything is derived from vendor-published artifacts, written without a sample, and was not compiled or run on telemetry.

### Threat hunting hypotheses

- **H1** — non-browser processes talking to Graph, SharePoint, GitHub and Ably: [peak_h1_non_browser_processes_to_graph_sharepoint_ably_github.md](./hunts/peak_h1_non_browser_processes_to_graph_sharepoint_ably_github.md).
- **H2** — sideload staging in `System32` and MeshCentral Agent inventory: [peak_h2_sideload_staging_system32_config_ini_and_meshcentral_agent_inventory.md](./hunts/peak_h2_sideload_staging_system32_config_ini_and_meshcentral_agent_inventory.md).
- **H3** — own-tenant app review and egress to the two SharePoint tenants: [peak_h3_entra_app_only_tokens_and_sharepoint_tenant_egress_review.md](./hunts/peak_h3_entra_app_only_tokens_and_sharepoint_tenant_egress_review.md).

## Incident response playbook

### First 60 minutes (triage)

1. Search DNS, proxy and EDR network data for the two SharePoint tenants and `rest.ably.io` from servers and workstations; record the originating process.
2. Check `C:\ProgramData\Intel_Log\`, `%APPDATA%\Microsoft\SystemCertificates\Cache\logs.dat` and unexpected `config.ini` files next to loader DLLs in `System32`.
3. Inventory MeshCentral Agents (service, install folder, `.msh` file) and compare against approved remote-support tools.
4. Isolate any host with a hit at the network level; do not reboot (the backdoor runs in memory) before taking memory.
5. Capture the host memory image and the staging folder; hash the sideload host, loader and `config.ini`.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Memory image | host RAM | WinPmem / Velociraptor | decrypted backdoor, plug-ins, hard-coded app credentials |
| Staging files | `System32\config.ini`, `System32\dts\pc\apo4x\` | KAPE, `Get-FileHash` | loader, host and payload hashes |
| GraphDoor folder | `C:\ProgramData\Intel_Log\` | KAPE | GUID folder and plug-in leftovers |
| Keylog file | `%APPDATA%\Microsoft\SystemCertificates\Cache\logs.dat` | KAPE | scope of captured input |
| DNS and proxy logs | resolver / proxy | SIEM export | first and last contact with the tenants |
| Services and tasks | SCM, scheduled tasks | `Get-Service`, `schtasks` | how the sideload host starts |

### IR queries and commands

```powershell
# Author: Jarmi
Get-ChildItem 'C:\ProgramData\Intel_Log' -Recurse -Force -ErrorAction SilentlyContinue | Select FullName, Length, LastWriteTime
Get-ChildItem "$env:SystemRoot\System32\config.ini", "$env:SystemRoot\System32\sbiedll.dll" -ErrorAction SilentlyContinue | Get-FileHash -Algorithm SHA256
Get-ChildItem "$env:SystemRoot\System32\dts" -Recurse -Force -ErrorAction SilentlyContinue | Select FullName, LastWriteTime
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'zoomit|pythonw|javaw|dtsapo4service' } | Select Name, PathName, StartMode
```

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("buildersemp.sharepoint.com", "cskautogo.sharepoint.com", "rest.ably.io") or RemoteIP == "27.102.66.162"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteUrl, RemoteIP
```

### Containment, eradication, recovery

- **Exit criteria:** no cloud-service traffic from sideload hosts, staging files and `Intel_Log` removed from a reimaged or verified host, MeshCentral Agents inventoried and approved or removed, credentials reachable from the host rotated.
- **Do:** block the two tenants at the proxy where business need allows; rotate local and domain credentials and invalidate browser sessions on hosts where GitDoor credential or cookie modules could have run.
- **Do not:** block `login.microsoftonline.com`, `graph.microsoft.com`, `api.github.com` or `sharepoint.com` wholesale; do not treat a clean domain list as clean, because the C2 is hosted on legitimate platforms.

### Recovery validation

Re-run H1 and H2 for 30 days, confirm no new `config.ini` beside loader DLLs, confirm EDR sees no javaw, pythonw or zoomit process reaching the cloud domains, and review Cobalt Strike indicators on the same hosts.

## IOCs

Top entries; the full list is in [iocs.csv](./iocs.csv). Hashes are MD5 only (the vendor published no SHA-256). Indicators decay; re-validate before blocking.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| md5 | 14ec33ea808e697870d00c5e434c2952 | GraphDoor backdoor | high | Kaspersky GReAT |
| md5 | 552f0a9cc5fc3755721fa49be05e8035 | GitDoor backdoor | high | Kaspersky GReAT |
| md5 | 74b025084026d8d9a64661bf995d835b | MeshCentral Agent (foothold) | high | Kaspersky GReAT |
| ipv4 | 27.102.66.162 | MeshCentral Agent C2 (wss 443 `/agent.ashx`) | medium | Kaspersky GReAT |
| domain | buildersemp.sharepoint.com | attacker SharePoint tenant | high | Kaspersky GReAT |
| domain | cskautogo.sharepoint.com | second SharePoint tenant | medium | Kaspersky GReAT via Cyber Security News |
| domain | twnic.top / ekmt.tw | Cobalt Strike domains on GraphDoor hosts | medium | Cyber Security News |
| path | `C:\ProgramData\Intel_Log\` | GraphDoor working folder | high | Kaspersky GReAT |
| path | `%APPDATA%\Microsoft\SystemCertificates\Cache\logs.dat` | keylogger output | high | Kaspersky GReAT |
| string | `\\.\pipe\p%lu` | GraphDoor pipe pattern | high | Kaspersky GReAT |
| string | commit from INSOMNIA | commit message in GitHub and Graph uploads | high | Kaspersky GReAT |
| string | main.&lt;8-char code&gt;.js.map | file name pattern on SharePoint / Ably | high | Kaspersky GReAT |
| ipv4 | 10 proxy C2 IPs | second-hand list, likely decayed | low | Cyber Security News |

No CVE is involved, so there is no CISA KEV cross-reference for this case.

## Secondary findings

- **Team Cymru, China-nexus actors targeting financial services (2026-11-17):** per Cyber Security News, 64 ShadowPad and 115 Vshell C2 servers were tracked between 2026-01-01 and 2026-06-01, with CrowdStrike Panda cluster names (HOLLOW, GENESIS, MURKY PANDA) cited second-hand. No IPs, hashes or CVEs were published in the article read; the Team Cymru report itself was not read. Not covered in depth.
- **Palo Alto Unit 42, Screening Serpens (Iran, published 2026-05-22, updated 2026-06-11):** MiniUpdate and MiniJunk V2 with DLL sideloading and an AppDomainManager hijack against aerospace, defense and telecom targets. Too old to be today's case and only half of the page was read verbatim, so it was held back.
- **Candidate for a later espionage day:** Citizen Lab AdFection (ad-delivered mercenary spyware) is already in this repo under the Discover-Tech actor; the German lawmakers spyware warning of 2026-11-02 was not read.

## Pedagogical anchors

- When C2 rides on Microsoft 365, GitHub or Ably, the domain is not the indicator; the process that opens the connection is.
- Sideloading by dropping a signed host, a DLL and an encrypted blob together leaves a durable file-level pattern even when memory and network are clean.
- An attacker-owned Entra app with client credentials never appears in the victim tenant's sign-in logs; defend with egress and DNS, not identity telemetry.
- Treat vendor IOC tables as aging data: the proxy IPs here are second-hand and likely stale, while the staging paths and strings stay useful longer.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Single-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list with confidence and source. | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules (file, DNS). | [sigma/](./sigma/) |
| kql/ | Three Defender XDR hunting queries. | [kql/](./kql/) |
| yara/ | Two low-confidence string rules. | [yara/](./yara/) |
| suricata/ | Four Suricata rules (sids 9153001-9153004). | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunt plans. | [hunts/](./hunts/) |

## Sources

- [Kaspersky GReAT — Operation ShadowCloud part 2: GraphDoor](https://securelist.com/operation-shadowcloud-graphdoor/122005/)
- [Kaspersky GReAT — Operation ShadowCloud part 1: GitDoor](https://securelist.com/operation-shadowcloud-gitdoor/122004/)
- [Cyber Security News — GraphDoor, SharePoint backdoor](https://cybersecuritynews.com/graphdoor-sharepoint-backdoor/)
- [Cyber Security News — Chinese APT hackers target global banks (Team Cymru)](https://cybersecuritynews.com/global-banks/)
- [Palo Alto Unit 42 — Tracking Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
