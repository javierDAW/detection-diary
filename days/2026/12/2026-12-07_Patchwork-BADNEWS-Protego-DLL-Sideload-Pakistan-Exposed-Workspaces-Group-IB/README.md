---
date: 2026-12-07
title: "Patchwork exposed workspaces: BADNEWS and Protego via password-protected RAR, LNK and DLL side-loading against Pakistan"
clusters: ["Patchwork"]
cluster_country: "India (India-nexus)"
techniques_enterprise: [T1566.001, T1566.002, T1204.001, T1204.002, T1059.001, T1059.003, T1053.005, T1574.001, T1036.004, T1036.005, T1027, T1070.004, T1140, T1620, T1553.004, T1110.003, T1110.004, T1190, T1505.003, T1071.001, T1105, T1090, T1082, T1614]
techniques_ics: []
platforms: [windows, network-edge]
sectors: [government, telecommunications, education, aerospace, energy, military]
category: espionage
---

# Patchwork exposed workspaces: BADNEWS and Protego via password-protected RAR, LNK and DLL side-loading against Pakistan

## TL;DR
Group-IB (2026-12-03) published "Patchwork Exposed", built on two operator workspaces the India-nexus group Patchwork left exposed. The material references 123 organizations, more than 100 of them in Pakistan (about three in five government, plus private sector, ISPs and telcos), and also Chinese universities, research institutes, aerospace and energy firms and Sri Lankan armed forces personnel. The intrusion chain is a phish from a compromised mailbox carrying a password-protected RAR, an LNK that runs obfuscated PowerShell, a scheduled task that fires every minute, and a signed or familiar executable that side-loads a DLL which decrypts the BADNEWS backdoor in memory. The workspaces also show how the operators get in: password spraying against webmail, Roundcube/Zimbra/Control Web Panel/GeoServer exploitation attempts, web shell uploads and abuse of exposed Cisco Smart Install. Why today: the report (and The Hacker News summary of 2026-12-07) gives defenders unusually complete tradecraft, file names and infrastructure for a long-running regional espionage actor. Dwell time is not stated in the sources.

## Attribution and confidence
- **Cluster:** Patchwork. **Aliases:** Chinastrats, Dropping Elephant, Louse, Operation Hangover, Quilted Tiger, Zinc Emerson.
- **Vendor / date:** Group-IB, "Patchwork Exposed: Revealing the Tradecraft and Operations", 2026-12-03 (authors Faraz Ali, Mansour Alhmoud); summarized by The Hacker News on 2026-12-07.
- **Confidence:** `medium` overall. The India-nexus label comes from the vendor and long tracking history; BADNEWS is described as used exclusively by Patchwork since 2015 (first documented by Forcepoint in 2016, MONSOON). Individual campaign-to-victim mapping is from operator files and lures, not from confirmed incident response.

| Overlap | Observation | Weight |
|---|---|---|
| Malware family | BADNEWS (used only by Patchwork per the sources) | strong |
| Tooling set | Quasar RAT, Brute Ratel C4, xRAT, NDiskMonitor, EyeShell, PGoShell, Protego, VajraSpy (Android) | consistent with known Patchwork kit (THN) |
| Targeting | Pakistan government/telecom, China academia/aerospace/energy, Sri Lanka military | consistent with prior regional focus |
| Not Patchwork | Bitter task `VerifiedUpdaterTaskMachine` (360 ATRI, 2026-10-28 to 2026-11-17) reported alongside by THN | separate actor, no rules built on it |

**Genealogy with previous repo cases:** no earlier Patchwork case in this repo. Nearest espionage cases are China-nexus and use different tooling: `2026-11-16` CopperDragon and `2026-11-23` GraphDoor/GitDoor (Operation ShadowCloud). Patchwork also targets Chinese organizations, so regional espionage cases should not be assumed to share victimology direction.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| Resource development | T1583.001, T1586.002, T1608.001 | Look-alike domains (pk-themed, Zong/Ufone lures); compromised legitimate mailboxes used as senders |
| Initial access | T1566.001, T1566.002 | Business-themed email; RAR attached or hosted, password in the body |
| Execution | T1204.002, T1059.001, T1059.003 | LNK launches obfuscated PowerShell (three launch variants); decoy PDF opened |
| Persistence | T1053.005, T1036.004 | Task named GoogleReport / MicrosoftEdgeUpdateTask / GoogleUpdateTask etc., runs the exe every minute |
| Defense evasion | T1574.001, T1036.005, T1070.004, T1620 | Side-loading of MinGW DLL by signed or familiar exe; LNK deleted by wildcard; in-memory payload |
| Command and control | T1071.001, T1105 | BADNEWS HTTPS POST to two-segment `.php` paths; uid= every 2.5 s, cuud=/couth= every 3.5 s |
| Collection | T1082, T1614 | Host name, machine GUID, firmware info, public IP and country lookup, screenshots, keylogging |
| Initial access (operator side) | T1110.003, T1110.004, T1190, T1505.003 | Password spray, webmail/CMS exploitation attempts, PHP/JSP web shells via PUT, WebDAV, forms |

![Patchwork BADNEWS kill chain](./kill_chain.svg)

The left lane follows the victim endpoint from the lure email to the in-memory implant; the right lane shows operator infrastructure and the exposed workspaces (spraying, exploitation, Smart Install). Detection anchors are the every-minute task, DLL loads from `C:\Users\Public` or `C:\Windows\Tasks`, and beacon paths and domains.

## Stage-by-stage detail
### 1. Delivery: password-protected RAR from a compromised mailbox
Emails come from compromised legitimate mailboxes and look like routine correspondence. The RAR (password in the message) is attached or hosted on a staging server. Campaign 1 posed as an annual general meeting submission for a Pakistani mobile operator (`Ufone_annual_2026.rar`, LNK, decoy PDF; downloads from `paksecure[.]org`). Campaign 2 used a real-looking fiber outage incident report of Zong (`ZONG.rar`, `ZONG.lnk`, `ZONG.pdf`). MITRE: T1566.001, T1566.002.

```text
Hosted staging URL shape: /download/fetch/list1/<digits>/view/<guid>   (pakonline.org, pakcop.org, pksecure.org; list6 on cas-edu.org)
```

### 2. LNK and obfuscated PowerShell
The LNK sets `$ProgressPreference` to `SilentlyContinue`, downloads and opens the decoy PDF, downloads an executable, a malicious DLL, `msvcp140.dll` and `vcruntime140.dll` to `C:\Users\Public` or `C:\Windows\Tasks`, creates the scheduled task and deletes the LNK by wildcard (`*6.?n?`, `*8.?n?`). Three launch variants are documented: (1) direct `powershell.exe`, sometimes `-w 1`, with cmdlets split by empty quotes (`iw''r`, `s''ap''s`, `&(g''cm sch*)`); (2) `cmd.exe` (sometimes via `conhost.exe`) using `where p*s*ll.?x?`, `wg''et` and padded extensions (`.ezxzez`, `.dylyly`, `.dzlzlz`) stripped with `-replace`; (3) proxy through `C:\Program Files\WindowsPowerShell\Modules\Pester\3.4.0\bin\Pester.bat`, alias `john` for wget, task `GoogleUpdateTask` repeating every minute for 365 days. MITRE: T1204.002, T1059.001, T1059.003, T1027, T1070.004.

### 3. Persistence by scheduled task
Task names seen: GoogleReport, MicrosoftEdgeUpdateTask, GoogleTaskMachineQ, GoogleUpdateTaskMachineBA, GoogleUpdateTask, GoogleErrorReport. Genuine updater tasks use other exact names and live under Program Files, so the exe path is the discriminator. MITRE: T1053.005, T1036.004.

### 4. DLL side-loading and in-memory payload
Pairs documented (exe / DLL / data file): cef_frame.exe (Tencent-signed) / cef_frame.dll / cef.md; cef_demo.exe / cef_frame.dll; NVIDIA_Share.exe / libcef.dll / Nvidia.png; Cortana.exe / cortana.dll; SystemSettings.exe / SystemSettings.dll / readme.DAT; dpapimig.exe / SAMLIB.dll / Cisco.lib; java.exe / jli.dll / Update.dat; vlc.exe / libvlc.dll / sys.ini; Fondue.exe / APPWIZ.cpl / editor.dat. Loaders are MinGW-built; `cef_frame.dll` exports `TbsAppInstance` and `libcef.dll` reuses Chromium Embedded Framework export names. Payload storage: encrypted inside the DLL (AES-256 via `CryptDecrypt`), appended after PNG data (XOR then RC4), or a separate data file. MITRE: T1574.001, T1036.005, T1140, T1620.

### 5. BADNEWS and Protego
BADNEWS gathers computer name, machine GUID and firmware information, resolves public IP via `myexternalip[.]com` and country via `api.iplocation[.]net`, then POSTs over HTTPS to a path of two random 12-character segments ending `.php`. Loop 1 sends `uid=` (six Base64 fields, custom separator) every 2.5 s; loop 2 sends `cuud=` and `couth=` every 3.5 s. Capabilities: `cmd.exe` execution, directory listing, file upload/download, running downloaded executables, screenshots, keylogging. Another build uses `api.ipify[.]org`/`ip2c[.]org`, Salsa20 and directory-style paths. Protego (`msdtc32.exe` with `msdtctm.dll` and `editor.dat`) collects public IP, hardware ID and installed software via WMI, shows the fake error "Optional update delivery is not working." and POSTs to `wtechnote[.]org`. After selection, one campaign installed a GoProxy root certificate and set a system proxy on port 8080. MITRE: T1071.001, T1105, T1082, T1614, T1553.004, T1090.

```text
secscience[.]org / graypark[.]org  /sXwc0Gznwd3F/C3gwzSFOY0YX.php
metaslate[.]org                    /uBF7J3Oasiut/pE7rAq5Rz02L.php
techmomentum[.]org                 /SqX55Z32TtCh/oA3gW185qmtI.php
techoption[.]org                   /tHjFCiMNw5Bs/H7OG7pFMzFh5.php
webmajic[.]org                     /A2Di9b0OMuxQ/fh4rfnHdEOr4.php
wtechnote[.]org (Protego)          /c019e2b6b055-48d2/a5c5a153b6caddd7.php
```

### 6. Operator workspaces: how access is gained
`creds_huge.txt` (1,200 passwords against 65 mailboxes) and `creds_focus.txt` (400 against 20) are mostly lowercase variations of organization names, i.e. password spraying. Workspace A holds `pk_pentest` (compiled Python), `fake_imap.py` (rogue IMAP on 143/993), `multi_target_attack.sh` (Roundcube `_host` abuse), `session_forgery.py` (Roundcube `roundcube_sessauth` cookies), `dump_all.sh` and `probe2.sh` to `probe64.sh`. Scripts target Roundcube, Zimbra, Control Web Panel, GeoServer, WordPress plugins and ASP.NET apps; PHP and JSP web shells are pushed with HTTP PUT, WebDAV and upload forms. A copy of GodPotato was present with no evidence of use. Cisco Smart Install (TCP 4786) was abused to obtain device configuration. No CVE IDs are published. MITRE: T1110.003, T1110.004, T1190, T1505.003.

## Detection strategy
### Telemetry that matters
- Sysmon EID 1 (process creation with parent and command line), EID 7 (image load: DLL path vs exe path), EID 11 (file create in `C:\Users\Public`, `C:\Windows\Tasks`).
- Security EID 4698 and TaskScheduler/Operational EID 106 for task creation (needed for `Register-ScheduledTask`); PowerShell 4104.
- Defender XDR: `DeviceProcessEvents`, `DeviceImageLoadEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents`, `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`.
- Webmail and edge logs: Roundcube `errors.log`, Zimbra audit/nginx, Control Web Panel, GeoServer access logs; network device logs for TCP 4786.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [sigma/01_patchwork_lnk_obfuscated_powershell_download_and_task.yml](./sigma/01_patchwork_lnk_obfuscated_powershell_download_and_task.yml) | Obfuscated PowerShell/cmd stager fragments, Pester.bat proxy, padded extensions |
| Sigma | [sigma/02_patchwork_scheduled_task_masquerade_public_or_tasks_path.yml](./sigma/02_patchwork_scheduled_task_masquerade_public_or_tasks_path.yml) | The six task names with a Public or Windows\Tasks path, minus Program Files updaters |
| Sigma | [sigma/03_patchwork_known_sideload_pairs_from_public_or_tasks.yml](./sigma/03_patchwork_known_sideload_pairs_from_public_or_tasks.yml) | Known exe/DLL pairs loading the DLL from the staging folders |
| KQL | [kql/k1_patchwork_network_sweep_c2_staging_domains_and_ips.kql](./kql/k1_patchwork_network_sweep_c2_staging_domains_and_ips.kql) | C2 and staging domains and IPs across network and DNS events |
| KQL | [kql/k2_patchwork_sideload_pairs_tasks_and_hash_sweep.kql](./kql/k2_patchwork_sideload_pairs_tasks_and_hash_sweep.kql) | Side-load pairs, task names, SHA256/SHA1 sweep |
| KQL | [kql/k3_patchwork_rar_lnk_lures_and_staging_urls_in_email.kql](./kql/k3_patchwork_rar_lnk_lures_and_staging_urls_in_email.kql) | RAR/LNK lure names, staging domains and URL shape in email |
| YARA | [yara/patchwork_badnews_protego_lnk_loader.yar](./yara/patchwork_badnews_protego_lnk_loader.yar) | 3 rules: LNK stager, MinGW loader DLL, BADNEWS/Protego strings (memory) |
| Suricata | [suricata/patchwork_badnews_network_iocs.rules](./suricata/patchwork_badnews_network_iocs.rules) | sids 9026700001-9026700006: DNS, SNI, beacon POST, staging URL, IPs, Smart Install |

Rules were not compiled or executed; headers say so. Hash-based and domain-based content ages quickly; behavior rules (task + path, side-load from user-writable folders) are the durable ones.

### Threat hunting hypotheses
- **H1:** a task that fires every minute and runs a binary from a user-writable folder exists on some host. See [hunts/peak_h1_endpoint_minute_tasks_and_sideloading_from_public_or_tasks.md](./hunts/peak_h1_endpoint_minute_tasks_and_sideloading_from_public_or_tasks.md).
- **H2:** password-protected RAR lures, staging URL shapes and 2.5 s / 3.5 s beacons are present in mail and flow logs. See [hunts/peak_h2_network_email_rar_lures_and_beacon_periodicity.md](./hunts/peak_h2_network_email_rar_lures_and_beacon_periodicity.md).
- **H3:** webmail spraying, Roundcube/Zimbra/CWP/GeoServer exploitation, web shells and exposed Smart Install precede the phishing from compromised mailboxes. See [hunts/peak_h3_identity_edge_webmail_spray_exploitation_and_smart_install.md](./hunts/peak_h3_identity_edge_webmail_spray_exploitation_and_smart_install.md).

## Incident response playbook
### First 60 minutes (triage)
1. Scope: list hosts with tasks from the six names or any task repeating every minute; check `C:\Users\Public` and `C:\Windows\Tasks` for exe + DLL + `msvcp140.dll` + `vcruntime140.dll`.
2. Isolate confirmed hosts but keep them powered on: the payload lives only in memory.
3. Acquire memory before any reboot; run the YARA memory rule on the dump.
4. Pull the original email (headers, sender mailbox) and the RAR; the sender mailbox is probably itself compromised, so notify that organization.
5. Block C2 and staging domains at DNS/proxy after re-validating them; hunt 90 days back in DNS and proxy logs.
6. Reset credentials for mailboxes hit by spraying; revoke webmail sessions.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Scheduled task definition | `C:\Windows\System32\Tasks\<task name>` | Velociraptor, `schtasks /query /xml` | Exe path, repetition interval |
| Staging folders | `C:\Users\Public`, `C:\Windows\Tasks` | KAPE/Velociraptor | Exe, DLL, data file (PNG, .dat, .md) |
| Prefetch / Amcache / Shimcache | `C:\Windows\Prefetch`, Amcache.hve | PECmd, AmcacheParser | Execution of side-load exe |
| Memory image | Full RAM | WinPmem, Velociraptor | Decrypted BADNEWS, config, C2 |
| Email and attachment | Mailbox, quarantine | Defender XDR, Purview | RAR, LNK, password, sender |
| Webmail and edge logs | Roundcube, Zimbra, CWP, GeoServer | Collection by SIEM | Spray, exploitation, web shells |

### IR queries and commands
```powershell
Get-ScheduledTask | Where-Object { $_.TaskName -match 'GoogleReport|MicrosoftEdgeUpdateTask|GoogleTaskMachineQ|GoogleUpdateTaskMachineBA|GoogleUpdateTask|GoogleErrorReport' } |
  Select-Object TaskName, TaskPath, @{n='Exe';e={$_.Actions.Execute}}, @{n='Args';e={$_.Actions.Arguments}}
Get-ChildItem C:\Users\Public, C:\Windows\Tasks -Force -Include *.exe,*.dll,*.cpl,*.dat,*.png,*.md -Recurse -ErrorAction SilentlyContinue |
  Get-AuthenticodeSignature | Select-Object Path, Status
```

```kql
DeviceProcessEvents
| where FolderPath startswith @"C:\Users\Public\" or FolderPath startswith @"C:\Windows\Tasks\"
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

### Containment, eradication, recovery
Exit criteria: no task from the list or repeating every minute pointing to a user-writable path; staging folders clean; no DNS/flow to the C2 set for 14 days; sender mailboxes and sprayed accounts reset. Eradication needs removing the task, exe, DLL and data file, then rebuilding hosts where a root certificate (GoProxy) or system proxy on 8080 was set. Do NOT delete the task and files before collecting them and a memory image; do NOT reboot first; do NOT assume the LNK is still on disk (it deletes itself).

### Recovery validation
Re-run the PowerShell inventory above and the Sigma/KQL rules for 14 days; check that the GoProxy root certificate is gone from the machine and user stores; verify that Smart Install (TCP 4786) is no longer reachable from outside (`no vstack` on devices that do not need it).

## IOCs
No CVE is named in the sources; KEV cross-reference is not applicable and no `kev.md` was generated. Indicators come from the 2026-12-03 report and age quickly: re-validate before blocking. Full list: [iocs.csv](./iocs.csv) (162 entries).

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| sha256 | 5dc55f319326417ef66a69045feee207a062b4120a74877e3f4f30eaf61ae5cf | BADNEWS implant | high | Group-IB 2026-12-03 |
| sha256 | 2e96a97fe4567644496707b21e8f56dab4d73ce2c233ae468dc9e51bb6bd7225 | cef_frame loader DLL | high | Group-IB 2026-12-03 |
| sha256 | 9e97ed6a733f9592bbd3d27af754967dd2c421b0ea4d0a17c0134e21e545f656 | libcef loader DLL | high | Group-IB 2026-12-03 |
| sha256 | be0a57397f20f03e642357dbb33ed0455d18cd999e94f8547bc3202e3d73d3ac | Malicious LNK | high | Group-IB 2026-12-03 |
| domain | secscience.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | graypark.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | metaslate.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | techmomentum.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | techoption.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | webmajic.org | BADNEWS beacon C2 | high | Group-IB 2026-12-03 |
| domain | wtechnote.org | Protego C2 | high | Group-IB 2026-12-03 |
| ipv4 | 162.216.241.163 | Origin of secscience.org and conteck.org | high | Group-IB 2026-12-03 |
| path | C:\Users\Public\ | Staging directory | medium | Group-IB 2026-12-03 |
| path | C:\Windows\Tasks\ | Staging directory (ZONG campaign) | medium | Group-IB 2026-12-03 |
| string | GoogleReport | Persistence task name | medium | Group-IB 2026-12-03 |

## Secondary findings
- **ViPNet supply path in Russia and Belarus:** Kaspersky (Securelist, 2026-12-03) ties EAGERBEE, ShadowRelay and PhantomNet to attacks via the ViPNet update folder, with attribution to the Chinese-speaking CoughingDown group only partial. Already covered in the repo on 2026-12-04.
- **Operation ShadowCloud command history:** Apiiro decoded more than 80,000 commands from public GitHub commit histories (SecurityWeek, 2026-12-03); the campaign itself is in the repo as 2026-11-23. Apiiro cautions that a command is not proof that anything happened.
- **Bitter against a Chinese organization:** 360 Advanced Threat Research Institute observed RDP access and a task mimicking OneDrive (`VerifiedUpdaterTaskMachine`) from 2026-10-28 to 2026-11-17, reported by THN; headline only, original report not opened.

## Pedagogical anchors
- A signed, legitimate-looking executable is only as trustworthy as the DLLs next to it: alert on where a DLL loads from, not on the exe name.
- Task names are free text. `GoogleUpdateTask` in the wrong folder is a stronger signal than any name list.
- Exposed operator workspaces are a gift for CTI: the same files show the initial access method (spraying, webmail exploitation) that the phishing chain hides.
- A compromised sender mailbox makes email reputation useless; filter on attachment type (password-protected archive + LNK) instead.
- Exposed management protocols such as Cisco Smart Install turn into configuration theft; hygiene findings belong in the same hunt as the malware.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list (162 entries). | [iocs.csv](./iocs.csv) |
| sigma/ | Three Sigma rules (stager, task masquerade, side-load pairs). | [sigma/](./sigma/) |
| kql/ | Three KQL hunts (network, endpoint, email). | [kql/](./kql/) |
| yara/ | Three YARA rules (LNK, loader DLL, memory strings). | [yara/](./yara/) |
| suricata/ | Six Suricata rules. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts (endpoint, network/email, identity/edge). | [hunts/](./hunts/) |

## Sources
- [Patchwork Exposed: Revealing the Tradecraft and Operations (Group-IB)](https://www.group-ib.com/blog/patchwork-exposed/)
- [Patchwork Hackers Target 123 Organizations in Espionage Campaigns Using BADNEWS Backdoor (The Hacker News)](https://thehackernews.com/2026/12/patchwork-hackers-target-123.html)
- [GitHub History Exposes Two Years of Chinese Espionage Orders (SecurityWeek)](https://www.securityweek.com/github-history-exposes-two-years-of-chinese-espionage-orders/)
- [Kaspersky links three backdoors to ViPNet attacks in Russia (Tech Times)](https://www.techtimes.com/articles/332233/20261205/chinese-speaking-hackers-kaspersky-links-three-backdoors-vipnet-attacks-russia.htm)
