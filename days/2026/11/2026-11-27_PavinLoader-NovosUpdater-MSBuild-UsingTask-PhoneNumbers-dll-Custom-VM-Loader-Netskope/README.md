---
date: 2026-11-27
title: "PavinLoader: MSBuild UsingTask loader with a trojanized phone-number library and a custom virtual machine"
clusters: ["PavinLoader (unattributed loader family; Loader-as-a-Service hypothesis)"]
cluster_country: "Unknown"
techniques_enterprise: [T1204.004, T1127.001, T1027, T1620, T1071.004, T1105, T1497.001, T1140]
techniques_ics: []
platforms: [windows]
sectors: [cross-sector, consumer, enterprise-endpoints]
category: malware-re
---

# PavinLoader: MSBuild UsingTask loader with a trojanized phone-number library and a custom virtual machine

## TL;DR

Netskope Threat Labs (Vini Egerland, 2026-11-19) dissected the November generation of PavinLoader, a multi-stage .NET loader tracked since early 2026 that fronts infostealers and backdoors. An Inno Setup installer drops a renamed, Microsoft-signed MSBuild, a tiny `.csproj` and a trojanized `PhoneNumbers.dll` (libphonenumber-csharp 8.12.38) into `%LocalAppData%`; MSBuild then runs the DLL through a `UsingTask`, and a custom 256-opcode VM resolves C2 over DNS-over-HTTPS and pulls a gzip stage. The stage (`Pegasus.Common`) is a sandbox gatekeeper that always beacons a fingerprint and delivers a payload only when the operator sends a task. Today matters because this build deliberately drops persistence and noisy steps, so detection has to anchor on structure (renamed MSBuild, DoH then HTTPS, a four-header signing scheme) instead of the rotating domains.

## Attribution and confidence

- **Cluster:** none named. Netskope describes a Loader-as-a-Service model with shared build kits; that is a hypothesis, not an attribution.
- **Vendors and dates:** Netskope Threat Labs 2026-11-19 (primary, read in full); derp.ca (March 2026) documented the chain; Malwarebytes (August 2026) named the family and linked it to Amatera Stealer and HijackLoader deliveries. Those two were read only as cited by Netskope.
- **Confidence:** `low` for any actor link; `high` for the technical behaviour of the analysed sample (single vendor, detailed host and network artefacts).

| Source | Claim | Overlap |
|---|---|---|
| Netskope | Per-brand build workspaces share one MSBuild skeleton and identical `NuGet.config`; the same `client_id` appears in two unrelated builds | Supports one build kit sold or shared to several operators |
| Netskope | Response envelope matches Emerging Threats sid 2071865 (GrizzlyLoader) | Signature match only, not family attribution |
| Malwarebytes / derp.ca (via Netskope) | Payloads vary by campaign: Amatera Stealer, HijackLoader, HellsUchecker | Loader is separate from the final payload |

**Genealogy in this repo:** no earlier PavinLoader case. The ClickFix delivery overlaps [2026-07-07 KongTuke / MTLBackdoor ClickFix](../../07/2026-07-07_KongTuke-Mistic-MTLBackdoor-IAB-ClickFix/README.md) and [2026-08-07 macOS ClickFix TDS / AMOS](../../08/2026-08-07_macOS-ClickFix-TDS-Fingerprinting-Gate-AMOS/README.md); this case covers the Windows loader side.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure | T1204.004 | ClickFix, fake software downloads, game installers; Dropbox-hosted ZIP variant |
| 2. Installer drop | T1204.004 | Inno Setup "NVMe Driver Helper Setup" drops three files under `%LocalAppData%` |
| 3. LOLBin execution | T1127.001 | Renamed MSBuild runs the project with `/nologo ... /nodereuse:false` |
| 4. Custom VM in the DLL | T1027, T1140 | Trojanized libphonenumber-csharp carries a 256-opcode VM and a 21.6 MB bytecode resource |
| 5. Stage retrieval | T1071.004, T1105 | DoH resolution, then HTTPS to `.blog` C2; 302 to a tokenised `/file/` path |
| 6. Reflective load | T1620 | `Pegasus.Common` 4.1.0.0 loaded inside the MSBuild process |
| 7. Gatekeeper and beacon | T1497.001 | SMBIOS/ACPI/HID/EDID scoring; JSON fingerprint beacon; payload only on operator task |

![PavinLoader kill chain](./kill_chain.svg)

The left lane is the victim host, the right lane is attacker infrastructure; red boxes mark the three stages that carry the most detection value (renamed MSBuild execution, the VM-carrying DLL, the gatekeeper). Dashed purple arrows are cross-lane traffic. Detection anchors are listed in the footer: renamed MSBuild from `%LocalAppData%`, DoH then HTTPS to a new `.blog` host, and the four `X-*` headers sent together.

## Stage-by-stage detail

### 1. Lure and delivery (T1204.004)

Three lure shapes are described: ClickFix (a fake CAPTCHA asks the user to paste a command into Run), fake software downloads and trojanized game installers. One November build arrived as `FileController.zip` from a public Dropbox share; it held a renamed MSBuild binary, `FileController.csproj` and a trojanized `Rebus.dll` with task class `Newtonsoft.Json.Utilities.CachedBuilder8`. The main analysed sample is an Inno Setup installer with fake Samsung branding. Earlier builds used MSI packages, `.wsf` scripts and `conhost.exe` (Malwarebytes, August 2026).

### 2. Installer drop (T1204.004)

```text
%LocalAppData%\9zvs7vuz\            (build-derived name, self-deletes)
  NovosUpdater.exe      renamed Microsoft-signed MSBuild 4.8.9032.0
  NovosUpdater.csproj   UsingTask -> PhoneNumbers.Internal.DelegatingHandler
  PhoneNumbers.dll      libphonenumber-csharp 8.12.38 + added types
```

### 3. LOLBin execution (T1127.001)

```text
NovosUpdater.exe /nologo <project>.csproj /nodereuse:false
```

The project declares a `UsingTask` with `AssemblyFile="PhoneNumbers.dll"` and calls the class from a `Default` target, so the Microsoft-signed host executes attacker code in-process. The November revision drops the older `MSBUILDENABLEALLPROPERTYFUNCTIONS=1` trick and goes straight from installer to MSBuild.

### 4. Custom VM in the trojanized library (T1027, T1140)

The library keeps the original libphonenumber types unchanged and adds new ones (29 in the text, 31 in a figure caption; Netskope does not reconcile this). A custom VM with 256 opcodes executes bytecode from a 21.6 MB embedded resource pinned to a BLAKE3 hash (value not printed). The bytecode implements HTTP, gzip, base64, a stream cipher, LZMA and `Assembly.Load`; strings are decrypted only at the moment of use.

### 5. Stage retrieval (T1071.004, T1105)

The loader resolves C2 through DoH (`1.1.1.1`, `1.0.0.2`, `45.11.45.11`) from a list of `.blog` domains with fallbacks, then:

```text
GET  /5C4NX/get/<name>.js              -> 302
GET  /5C4NX/file/<token16>/<name>.js   -> 200, 198,503 bytes gzip (octet-stream)
POST /5C4NX/event                      -> 200, beacon
```

Every request carries `X-Timestamp`, `X-Nonce`, `X-Signature` (32-byte MAC, assessed as BLAKE3-derived) and `X-Request-Context`. Other builds use prefixes `/fHJMp/`, `/8r0rb/`, `/7uVk3/`, `/eu7LA/`. User-Agents include `Windows-Update-Agent/10.0.19041.4522 Client-Protocol/2.47` (pool 2.31/2.47) and `Microsoft BITS/7.8`.

### 6. Reflective load (T1620)

The stage is decrypted in process and loaded by stage 1 inside MSBuild: a 915 KB .NET DLL, assembly `Pegasus.Common` 4.1.0.0, with decoy company metadata "Apex Data Solutions Inc.".

### 7. Gatekeeper and beacon (T1497.001)

Three paths run in sequence: PrincipalScope (SMBIOS and ACPI heuristics), PropertyNode (ACPI device tree with AWS IDs `AMZN0000`, `AMZN0030`, `AMZNC10C`, HID services, monitor EDID) and LeaseChannel (C2). A JSON fingerprint (`reason`, `subreason`, `detail`, `env`, `client_id`, `category`) is always beaconed. Netskope's sandbox scored 8 + 8 = 16; rewriting probe answers to force a clean score still returned an empty task, so server-side state or signature validation also gates delivery. No payload is identified for this build.

## RE notes

| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| Installer | `1c085b02...bddaa5` | Inno Setup | Inno | Drops the trio into `%LocalAppData%` |
| PhoneNumbers.dll | `a5331107...c853b` | .NET | none stated | libphonenumber-csharp 8.12.38 + custom VM |
| Pegasus.Common | `5b8ade10...3fe1a` | .NET | gzip + stream cipher | 915 KB gatekeeper, in-memory only |

Anti-analysis: VM-based string and logic hiding, strings decrypted at use, fake `.js` extension on a binary stage, per-request nonce and timestamp, DoH, rotating path prefixes, resolvers and User-Agents, and the sandbox gatekeeper. The EtherHiding BSC contract of earlier builds is still live but not used in this build.

## Detection strategy

### Telemetry that matters

- Sysmon EID 1 (process create, `OriginalFileName`), EID 11 (file create under `%LocalAppData%`), EID 3 and EID 22 (network, DNS); Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`.
- TLS-inspecting proxy or sandbox mirror for the HTTP-layer rules; plain NetFlow only sees DoH to public resolvers.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_renamed_msbuild_executing_csproj_from_user_writable_dir.yml](./sigma/01_renamed_msbuild_executing_csproj_from_user_writable_dir.yml) | Renamed MSBuild or msbuild-style command line from a user-writable path |
| Sigma | [02_pavinloader_csproj_dll_drop_in_localappdata.yml](./sigma/02_pavinloader_csproj_dll_drop_in_localappdata.yml) | csproj and DLL trio created under `%LocalAppData%` |
| Sigma | [03_msbuild_doh_or_blog_domain_network_connection.yml](./sigma/03_msbuild_doh_or_blog_domain_network_connection.yml) | MSBuild connecting to public DoH resolvers or `.blog` hosts |
| Sigma | [04_dns_query_pavinloader_blog_c2_domains.yml](./sigma/04_dns_query_pavinloader_blog_c2_domains.yml) | DNS queries for the published C2 domains (IOC, rotates) |
| Sigma | [05_proxy_pavinloader_c2_uri_and_spoofed_update_user_agent.yml](./sigma/05_proxy_pavinloader_c2_uri_and_spoofed_update_user_agent.yml) | C2 URI shape and spoofed Windows Update / BITS User-Agent |
| KQL | [k1_renamed_msbuild_csproj_user_writable_dir.kql](./kql/k1_renamed_msbuild_csproj_user_writable_dir.kql) | Renamed MSBuild running a project from a user directory |
| KQL | [k2_msbuild_doh_then_https_to_blog_domain.kql](./kql/k2_msbuild_doh_then_https_to_blog_domain.kql) | DoH then HTTPS to `.blog` from the same process |
| KQL | [k3_localappdata_drop_and_folder_self_delete.kql](./kql/k3_localappdata_drop_and_folder_self_delete.kql) | Drop of the trio and later folder deletion |
| YARA | [pavinloader_generic.yar](./yara/pavinloader_generic.yar) | UsingTask project file; trojanized PhoneNumbers.dll (2 rules) |
| Suricata | [pavinloader_c2_headers_paths.rules](./suricata/pavinloader_c2_headers_paths.rules) | URI staging pattern, X-* headers, spoofed UA, `.blog` SNI (sids 9195001-9195006) |

The KQL, YARA and Suricata rules were not run against real telemetry or compiled in this environment.

### Threat hunting hypotheses

- **H1:** a renamed MSBuild runs a `.csproj` from a user-writable path. See [peak_h1](./hunts/peak_h1_renamed_msbuild_csproj_usingtask_user_writable_dir.md).
- **H2:** a process resolves via DoH then talks HTTPS to a new `.blog` host with a spoofed update User-Agent. See [peak_h2](./hunts/peak_h2_doh_then_https_to_blog_with_spoofed_update_user_agent.md).
- **H3:** sandbox probing and a self-deleting `%LocalAppData%` folder. See [peak_h3](./hunts/peak_h3_sandbox_acpi_smbios_probing_and_localappdata_self_delete.md).

## Incident response playbook

### First 60 minutes (triage)

1. Identify hosts where MSBuild ran with an image name other than `MSBuild.exe`, or from `%LocalAppData%`.
2. Isolate those hosts; keep them powered on to preserve memory (stage 2 lives only in the MSBuild process).
3. Capture the MSBuild process memory and the parent chain (installer, browser, Run dialog).
4. Search proxy and DNS logs for the `.blog` domains, the `/<prefix>/get|file|event` shape and the four `X-*` headers.
5. Check whether a task was ever delivered: look for child processes or new persistence after the beacon.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Drop folder (if not yet deleted) | `%LocalAppData%\<random>\` | KAPE / Velociraptor | csproj and DLL for hashing |
| Prefetch for the renamed binary | `C:\Windows\Prefetch\NOVOSUPDATER.EXE-*.pf` | PECmd | Execution time and run count |
| MSBuild process memory | n/a | Velociraptor `Windows.Memory.Acquisition` | Stage 2 `Pegasus.Common` |
| Installer download evidence | Browser history, Zone.Identifier | Velociraptor | Delivery vector |
| Proxy and DNS logs | SIEM | KQL | C2 timeline |

### IR queries and commands

```powershell
Get-CimInstance Win32_Process |
  Where-Object { $_.CommandLine -match '/nodereuse:false' -and $_.CommandLine -match '\.csproj' } |
  Select-Object ProcessId, Name, ExecutablePath, CommandLine
Get-ChildItem "$env:LOCALAPPDATA" -Recurse -Include *.csproj,PhoneNumbers.dll -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
```

### Containment, eradication, recovery

- Exit criteria: no renamed MSBuild activity, no C2 resolution for 14 days, and no evidence of a payload task on any host.
- If a task was delivered, treat the endpoint as an infostealer victim: rotate browser-stored and session credentials.
- Do not block only the five published domains; they rotate per build. Do not block the public DoH resolvers wholesale without business review.

### Recovery validation

Re-run H1 to H3 for 14 days and confirm no further `UsingTask` projects execute from user-writable paths.

## IOCs

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| sha256 | `1c085b021de27fa330804e5add96e38db0dbe8c6c0f40cebc53f9cb196bddaa5` | Inno Setup installer | high | Netskope 2026-11-19 |
| sha256 | `a53311077a63b1799c8741a490f3dcc5590ea44aea2afd52a7d5c4e0f60c853b` | Trojanized PhoneNumbers.dll | high | Netskope 2026-11-19 |
| sha256 | `5b8ade10e284d1f0da7dab2b77059c9ef1bc2b0d8608566e9b21e52f4ea3fe1a` | Stage 2 Pegasus.Common | high | Netskope 2026-11-19 |
| sha256 | `179048190e35a748fe573bf8f4f20ce8a56b835463aeb20f2e6f005fee7cb481` | FileController.zip | high | Netskope 2026-11-19 |
| domain | `tewiascomp.blog` | C2 (185.53.179.136) | medium | Netskope 2026-11-19 |
| domain | `lourohamiv.blog` | C2 (185.53.179.136) | medium | Netskope 2026-11-19 |
| domain | `dafoogrupa.blog` | C2 | medium | Netskope 2026-11-19 |
| domain | `docardebiary.blog` | C2 | medium | Netskope 2026-11-19 |
| domain | `skeegulduz.blog` | Tier-2 beacon C2 | medium | Netskope 2026-11-19 |
| ipv4 | `185.53.179.136` | C2 address | medium | Netskope 2026-11-19 |
| ipv4 | `188.114.96.3` | Tier-2 beacon (shared edge range) | low | Netskope 2026-11-19 |
| path | `%LocalAppData%\9zvs7vuz\` | Build-derived drop folder | low | Netskope 2026-11-19 |
| string | `PhoneNumbers.Internal.DelegatingHandler` | UsingTask class | medium | Netskope 2026-11-19 |
| string | `Windows-Update-Agent/10.0.19041.4522 Client-Protocol/2.47` | Spoofed User-Agent | medium | Netskope 2026-11-19 |
| note | No CVE is involved, so there is no CISA KEV cross-reference for this case | Full IOC list is in the Netskope IOC repo folder PavinLoaderNov26 (not fetched) | high | Netskope 2026-11-19 |

Full list: [iocs.csv](./iocs.csv). Infrastructure rotates per build; do not treat these as live without re-validation.

## Secondary findings

- **PolinRider (DPRK-linked):** The Hacker News (2026-11) headline reports 7,600+ GitHub repositories poisoned to spread malware. Only the headline was seen; the article was not read. The repo already holds an unattributed GhostAction case with a naming overlap on PolinRider.
- **EggStreme variant:** The Hacker News (2026-11) headline reports a rebuilt EggStreme variant that evades security tools in government attacks. Headline only; not read.
- **BubbleLoader:** ReversingLabs published a Threat Researcher's Notebook on it. Headline only; not read; a candidate for a future malware-RE Friday.

## Pedagogical anchors

- A signed LOLBin is a trusted host: the signature proves nothing once the binary is renamed and pointed at an attacker project file.
- A benign open-source library (libphonenumber) with extra types is a good hiding place; compare shipped DLL size and type lists against the upstream package.
- Hunt the protocol structure (DoH then HTTPS, four signing headers, 302 then tokenised path) because domains rotate per build.
- Gatekeepers mean sandbox verdicts can be clean for a malicious sample; absence of a payload in detonation is not absence of risk.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Published hashes, domains, IPs, URLs and host artefacts. | [iocs.csv](./iocs.csv) |
| sigma/ | Five Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three Defender XDR hunting queries. | [kql/](./kql/) |
| yara/ | Two generic YARA rules. | [yara/](./yara/) |
| suricata/ | Six Suricata rules (sids 9195001-9195006). | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |

## Sources

- [Inside PavinLoader's New Chain - Netskope Threat Labs](https://threatlabs.netskope.com/blog/2026/11/inside-pavinloader)
- [Netskope IOC repository, PavinLoaderNov26](https://github.com/netskopeoss/NetskopeThreatLabsIOCs/tree/main/Malware/PavinLoaderNov26)
- [PavinLoader / HellsUchecker research - derp.ca](https://www.derp.ca/research/hellsuchecker-clickfix-etherhiding/)
- [Tracking PavinLoader across ClickFix and fake download campaigns - Malwarebytes](https://www.malwarebytes.com/blog/threat-intel/2026/08/tracking-pavinloader-across-clickfix-and-fake-download-campaigns)
- [EtherHiding in the Browser: ClickFix Chain Ends in Amatera - Netskope](https://threatlabs.netskope.com/blog/2026/08/etherhiding-in-the-browser-clickfix-chain-ends-in-amatera)
- [North Korea-Linked PolinRider Poisons Over 7,600 GitHub Repositories - The Hacker News](https://thehackernews.com/2026/11/north-korea-linked-polinrider-poisons.html)
- [New EggStreme Malware Variant Goes Silent - The Hacker News](https://thehackernews.com/2026/11/eggstreme-hackers-rebuild-malware-with.html)
- [Threat Researcher's Notebook: BubbleLoader - ReversingLabs](https://www.reversinglabs.com/blog/threat-researchers-notebook-bubbleloader)
