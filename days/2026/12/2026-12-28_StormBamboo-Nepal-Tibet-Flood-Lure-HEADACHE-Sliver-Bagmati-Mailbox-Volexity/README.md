---
date: 2026-12-28
title: "StormBamboo: a hijacked Nepalese government mailbox sends flood-victim appeals that deliver the HEADACHE loader and a Sliver implant"
clusters: ["StormBamboo"]
cluster_country: "China-nexus"
techniques_enterprise: [T1566.002, T1566.001, T1586.002, T1584.004, T1204.002, T1553.005, T1027, T1574.002, T1105, T1071.001, T1547.001, T1189]
techniques_ics: []
platforms: [windows]
sectors: [government, civil-society]
category: espionage
---

# StormBamboo: a hijacked Nepalese government mailbox sends flood-victim appeals that deliver the HEADACHE loader and a Sliver implant

## TL;DR

Volexity (blog 2026-12-10, covered by The Hacker News on 2026-12-13) reports that the China-nexus group StormBamboo used the 2026-08-26 Nepal-Tibet floods as bait. About a week after the floods it sent urgent requests to verify casualties and missing persons to more than 200 targets, mostly Tibetan and Nepalese organizations, from a compromised Bagmati Provincial Government mailbox. The link led to a TAR.GZ on a hacked Indian site; inside was a ZIP that starts the HEADACHE loader, which fetches Donut-packed shellcode with the open-source Sliver implant and keeps beaconing to the same domain. The sender was real, so "check the sender" fails; detection has to rest on the file chain, the sideloads and the beacon. This is a high-volume StormBamboo campaign: Volexity counts at least five similar waves between 2026-03-26 and 2026-09-02, plus VShell and NIMPLANT chains in June and July.

## Attribution and confidence

- **Cluster:** StormBamboo (formerly StormCloud at Volexity). Public overlaps named in the press: Evasive Panda, Daggerfly, Bronze Highland. Active since at least 2012 per Volexity's assessment as relayed by The Hacker News.
- **Vendor / dates:** Volexity, Charlie Gardner and Paul Rascagneres, 2026-12-10. Coverage: The Hacker News 2026-12-13, Dark Reading, SecurityOnline.
- **Confidence:** high for the infrastructure and the delivery chain as reported; high (Volexity) that StormBamboo has adopted VShell and NIMPLANT; medium (Volexity) that HEADACHE is shared by several Chinese operators and that StormBamboo is one part of a larger organization with several working groups; low (Volexity) that bundling the Bitdefender GravityZone agent in one chain was deliberate.

| Overlap | Observation | Weight |
|---|---|---|
| HEADACHE / Roxwrapper | Earlier tied to Earth Longzhi, an APT41 (Winnti) sub-cluster, so the loader alone does not prove StormBamboo | Shared tooling, medium |
| Victimology | Tibetan and Nepalese organizations, plus Taiwan, Hong Kong, Macao and others over the years | Consistent with past StormBamboo targeting |
| Registration patterns | Volexity links the news-site and fake-VPN campaigns by domain registration patterns | Vendor-internal, not reproducible here |
| Repo genealogy | No earlier StormBamboo case in this repo. Other China-nexus cases: PLUME CASTLE (2026-12-14), GraphDoor / GitDoor (2026-11-23) | Context only, no link claimed |

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| Compromise a trusted sender | T1586.002 | A Bagmati Provincial Government (Nepal) mailbox is used to send the lure. Other waves used a Taiwanese government account and lookalike Dalai Lama office addresses. |
| Stage on real sites | T1584.004 | The archive sits on compromised Indian sites such as hr.aiimsraipur.edu[.]in (used for malware since 2026-03-27). |
| Phishing link | T1566.002 | Four subject variants about verifying Tibetan casualties and missing persons; link to Information on the deceased.tar.gz. |
| Nested archive | T1553.005, T1027 | TAR.GZ holds a ZIP. Volexity suspects the nesting avoids Mark of the Web when extracted with Windows Explorer. |
| Loader runs | T1204.002 | Extracting the ZIP launches HEADACHE (Roxwrapper), a DLL-based dropper and loader. |
| Fetch and run Sliver | T1105 | HEADACHE downloads Donut-packed shellcode from blog.tibetanmonasteries[.]com/?=21763 and runs it in memory. |
| Command and control | T1071.001 | Sliver on port 443 to the same domain, beacon 60 s, jitter 30 s. |
| Side-loaded alternatives | T1574.002, T1547.001 | July and June chains: MpDlpService.exe with mpclient.dll launches VShell (Run value MgsRegRoot); a signed NVIDIA binary with libcef.dll launches a Rust NIMPLANT. |

![StormBamboo kill chain](./kill_chain.svg)

The left lane follows the victim organization from the trusted-looking email to a running implant; the right lane shows what the operator prepared and what the other 2026 waves used. Detection anchors are the file-write of the lure archive, the `MpDlpService.exe` sideload, the `MgsRegRoot` Run value, and DNS or TLS contact with the C2 domain.

## Stage-by-stage detail

### 1. A real mailbox, a real disaster
One week after the floods of 2026-08-26 (sample observed 2026-09-02) the operator sent mail from a compromised Bagmati Provincial Government account. Bagmati is the Nepalese province where the flooding occurred. Volexity says it is rare to see a disaster exploited this directly. More than 200 recipients, primarily Tibetan and Nepalese organizations, with some international entities. The exact mailbox address and subject lines were not available to this analysis.

### 2. The link and the nested archive
```text
Link target : Information%20on%20the%20deceased.tar.gz   (hosted on hr.aiimsraipur.edu[.]in)
TAR.GZ      -> ZIP -> HEADACHE (DLL-based dropper/loader)
```
MITRE T1566.002, T1553.005. The names of the files inside the ZIP were not published in the sources used here.

### 3. HEADACHE and Sliver
HEADACHE is configured to download Donut-packed shellcode from `blog.tibetanmonasteries[.]com/?=21763`. The shellcode contains the Sliver implant, which runs in memory. Sliver uses port 443 on the same domain, with a 60 s beacon and 30 s jitter. MITRE T1105, T1071.001. Sliver was first seen from this actor in 2026 according to Volexity.

### 4. The same loader in other waves
Between 2026-03-26 and 2026-09-02, at least five phishing waves used HEADACHE and Sliver through compromised Indian government infrastructure and Taiwanese government email accounts. One Taiwan lure was a Word file posing as the CV of a Taipei City Hospital employee ("Personal Resume - Xu Yiqing"). A 1.74 MB OLE object (`oleObject1.bin`) extracts `Application Form.zip`, which writes HEADACHE. Other senders: itdalailama@proton[.]me, dalailamasoffice@proton[.]me, dalailamait@proton[.]me, abhishek.gaurav@echelonedge[.]com, b1788@tpech[.]gov[.]tw.

### 5. VShell and NIMPLANT chains
- **June 2026:** fake VPN site lantern.it[.]com delivered a Go backdoor and VShell next to a real Lantern installer and the Bitdefender GravityZone agent, by DLL side-loading.
- **July 2026:** a Tibetan news site was compromised and visitors were fingerprinted (the fake site tibet-library[.]shop loads `web_ip.php`). `video.zip` held a renamed `MpDlpService.exe` plus `mpclient.dll` that launched VShell, with the Run value `MgsRegRoot`. `Dilemma.rar` held a signed NVIDIA binary plus `libcef.dll` that launched a Rust NIMPLANT. VShell / NIMPLANT hosts: 92.38.178[.]53:65532, 38.180.190[.]94:55662, 13.215.177[.]53.
MITRE T1189, T1574.002, T1547.001.

## Detection strategy

### Telemetry that matters
- Mail gateway: sender, link host, attachment names, nested archive names (Volexity recommends email monitoring with attachment YARA scanning).
- Windows: Sysmon EID 1, 7, 11, 13, 22; Defender XDR `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`.
- Network: DNS, TLS SNI, proxy logs; flow data for the three VShell / NIMPLANT addresses.
- Defender XDR `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo` for the lure.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_stormbamboo_headache_sliver_c2_dns_and_domains.yml) | DNS lookup of the HEADACHE / Sliver domains and fake sites |
| Sigma | [02](./sigma/02_stormbamboo_lure_archive_and_docx_dropper_files.yml) | Lure archive or resume document written to disk |
| Sigma | [03](./sigma/03_stormbamboo_vshell_run_key_mgsregroot.yml) | Run value MgsRegRoot |
| Sigma | [04](./sigma/04_stormbamboo_mpdlpservice_sideload_outside_defender_paths.yml) | MpDlpService.exe outside Defender directories (medium confidence) |
| KQL | [k1](./kql/k1_stormbamboo_network_and_dns_contacts.kql) | Network and DNS contacts with domains and addresses |
| KQL | [k2](./kql/k2_stormbamboo_email_senders_attachments_and_urls.kql) | Published senders, attachment names, links to delivery hosts |
| KQL | [k3](./kql/k3_stormbamboo_endpoint_archives_runkey_sideload.kql) | Archives, Run value, Defender-binary sideload |
| YARA | [stormbamboo_headache_sliver_artifacts.yar](./yara/stormbamboo_headache_sliver_artifacts.yar) | 3 rules, all low confidence (HEADACHE config strings, large OLE in DOCX, lure container names) |
| Suricata | [stormbamboo_headache_sliver_network_2026.rules](./suricata/stormbamboo_headache_sliver_network_2026.rules) | 8 sids 3185000001-3185000008: DNS, SNI, host, URI, three addresses |

Syntax was reviewed and the YARA and Suricata files were loaded in test tools on synthetic data; no rule has run on live traffic or a real sample. No hashes are used because the source tables were not reachable here.

### Threat hunting hypotheses
- **H1:** a trusted government or NGO sender delivered a link to an archive on a real site: [peak_h1](./hunts/peak_h1_compromised_trusted_sender_and_lure_delivery.md).
- **H2:** a nested archive was extracted and an unsigned DLL or Defender-named binary ran from the extraction folder: [peak_h2](./hunts/peak_h2_nested_archive_headache_execution_and_sideloading.md).
- **H3:** a host beacons to one rare domain about every 60 s with 30 s jitter, or has the MgsRegRoot value: [peak_h3](./hunts/peak_h3_sliver_beacon_60s_jitter_and_vshell_persistence.md).

## Incident response playbook

### First 60 minutes (triage)
1. Search mail for the senders, subjects about casualties or missing persons, and links to the delivery hosts; list recipients and who clicked.
2. Search DNS and proxy logs for `blog.tibetanmonasteries.com` and the other domains and addresses in `iocs.csv`.
3. On each hit host, list files named like the lure archives and processes started from the folder they were extracted to.
4. Check the Run key for `MgsRegRoot` and for `MpDlpService.exe` or `libcef.dll` outside normal directories.
5. Isolate hosts with a confirmed Sliver, VShell or NIMPLANT contact; keep memory before reboot.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Extracted archive folder | user Downloads or Temp, wherever Explorer extracted it | KAPE / Velociraptor | Find HEADACHE and the inner ZIP |
| Process memory | running host | WinPmem / EDR memory dump | Sliver runs in memory from shellcode |
| Run keys | NTUSER.DAT `Software\Microsoft\Windows\CurrentVersion\Run` | RegRipper / RECmd | MgsRegRoot |
| Prefetch and Amcache | `C:\Windows\Prefetch`, `Amcache.hve` | PECmd, AmcacheParser | Execution of HEADACHE or the sideloaded binary |
| Mail items | mailbox export | Purview / Graph | Scope the lure |
| DNS and proxy logs | resolver, proxy | SIEM | Beacon timing |

### IR queries and commands
```powershell
# Author: Jarmi
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' | Select-Object MgsRegRoot
Get-ChildItem -Path $env:USERPROFILE -Recurse -Include 'Information on the deceased*','Application Form.zip' -ErrorAction SilentlyContinue
Get-Process MpDlpService -ErrorAction SilentlyContinue | Select-Object Id, Path
```
```bash
# Author: Jarmi
# Mail or proxy export: count beacons per minute to the C2 domain
grep -c 'blog.tibetanmonasteries.com' proxy.log
```

### Containment, eradication, recovery
- **Exit criteria:** no contact with the listed domains and addresses for 14 days after rebuild; Run value and sideload folders removed; credentials used on the host rotated.
- **Do NOT** block the compromised Indian sites as a whole without a business check: they are real sites. Block the exact archive URL and the C2 domains.
- **Do NOT** trust the sender because it is a government address; tell the real owner their mailbox may be compromised.
- Rebuild hosts with a confirmed implant; Sliver gives an interactive operator session.

### Recovery validation
Re-run k1 to k3 for 14 days and confirm zero hits; confirm the mailbox owner reset the sender account; review mail rules on any account that received the lure.

## IOCs

Top rows (full list in [iocs.csv](./iocs.csv)). Hosts are defanged here and were campaign infrastructure from 2026-03 to 2026-09; re-validate before using as live.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| domain | blog.tibetanmonasteries[.]com | HEADACHE download and Sliver C2 on 443 | high | Volexity 2026-12-10 |
| url | blog.tibetanmonasteries[.]com/?=21763 | Configured shellcode download | medium | Volexity 2026-12-10 |
| domain | hr.aiimsraipur.edu[.]in | Hosted the flood lure archive (real site) | high | Volexity 2026-12-10 |
| string | Information on the deceased.tar.gz | Flood lure archive | high | Volexity 2026-12-10 |
| string | Application Form.zip | Dropped by the resume DOCX | medium | Volexity 2026-12-10 |
| domain | cdn.cloudshare[.]sbs | Related infrastructure | medium | Volexity 2026-12-10 |
| domain | lantern.it[.]com | Fake Lantern VPN | high | Volexity 2026-12-10 |
| domain | tibet-library[.]shop | Fingerprinting script site | medium | Volexity 2026-12-10 |
| ipv4 | 92.38.178[.]53 | VShell / NIMPLANT, port 65532 | medium | Volexity 2026-12-10 |
| ipv4 | 38.180.190[.]94 | VShell / NIMPLANT, port 55662 | medium | Volexity 2026-12-10 |
| ipv4 | 13.215.177[.]53 | VShell / NIMPLANT, no port published | low | Volexity 2026-12-10 |
| email | b1788@tpech[.]gov[.]tw | Compromised Taiwanese government sender | medium | Volexity 2026-12-10 |
| regkey | HKCU\...\Run\MgsRegRoot | VShell persistence | medium | Volexity 2026-12-10 |
| path | MpDlpService.exe + mpclient.dll outside Defender | VShell sideload | medium | Volexity 2026-12-10 |
| note | No hashes | Volexity hash tables were not reachable here | high | Analyst note |

No CVE is involved in this case, so there is no KEV cross-reference and no `kev.md`.

## Secondary findings

- **TA393 (Bahamut overlap), Proofpoint 2026-12-16:** suspected hack-for-hire group running slow, relationship-led credential phishing against government, energy and finance targets in the UAE and Saudi Arabia, from 2025-11 to 2026-09. It relies on trust and conversation, not malware; Proofpoint saw no significant AI use.
- **Kryptos Logic and Intellexa (Amnesty International and Lighthouse Reports, December 2026):** the investigators accuse the US company of supplying zero-day exploits to the Predator spyware maker even after Intellexa was blacklisted. The company disputes the investigators' wording. This is an allegation, not a court finding.
- **Weekly roundups (Check Point 2026-12-21):** a supply-chain campaign through DEUTZ SerDia engine-diagnostic updates delivered a credential stealer to more than 1,000 Windows devices (headline only, not verified here).

## Pedagogical anchors

- A trusted sender is not a trusted message. A real government mailbox can be the delivery truck.
- Disasters are lures with a deadline: people open the mail because helping is urgent.
- Nested archives are a cheap way to lose Mark of the Web; detect on the execution and file chain, not the download warning.
- Open-source implants (Sliver) make attribution by malware weak; infrastructure habits, victimology and shared loaders carry more weight, and even those are shared.
- A signed Defender binary running from a user folder is a sideload until proven otherwise.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This case write-up. | [README.md](./README.md) |
| kill_chain.svg | Kill-chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | Four Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three KQL queries. | [kql/](./kql/) |
| yara/ | One YARA file with three low-confidence rules. | [yara/](./yara/) |
| suricata/ | One rules file, eight sids. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |

## Sources

- [Volexity: StormBamboo Exploits a Disaster in Nepal for Targeted Spear Phishing (2026-12-10)](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/)
- [The Hacker News: China-linked hackers use Nepal-Tibet flood lures](https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html)
- [Dark Reading: StormBamboo Nepali disaster phish Tibetans](https://www.darkreading.com/cyberattacks-data-breaches/stormbamboo-nepali-disaster-phish-tibetans)
- [SecurityOnline: StormBamboo Nepal flood spear phishing](https://securityonline.info/stormbamboo-nepal-flood-spear-phishing/)
- [Proofpoint: Killing Me Softly, TA393 hackers-for-hire](https://www.proofpoint.com/us/blog/threat-insight/killing-me-softly-ta393-hackers-hire-cultivate-gulf-targets-credential-phishing)
- [SecurityWeek: US security firm accused of arming Predator spyware maker](https://www.securityweek.com/us-security-firm-accused-of-arming-predator-spyware-maker-with-zero-days/)
- [Check Point Research: 21st December Threat Intelligence Report](https://research.checkpoint.com/2026/21st-december-threat-intelligence-report/)
