---
date: 2026-12-21
title: "RandApp: suspected Iran-nexus espionage uses fake Atlantic Council and CBS News pages to deliver DotNetAgent and a Windows backdoor"
clusters: ["Unnamed suspected Iran-nexus cluster (RandApp)"]
cluster_country: "Iran (suspected, moderate confidence)"
techniques_enterprise: [T1566.002, T1204.004, T1059.001, T1059.004, T1543.001, T1053.005, T1546.015, T1071.001, T1105, T1036]
techniques_ics: []
platforms: [macos, windows]
sectors: [think-tank, government, academia, media]
category: espionage
---

# RandApp: suspected Iran-nexus espionage uses fake Atlantic Council and CBS News pages to deliver DotNetAgent and a Windows backdoor

## TL;DR

Iru reported (The Hacker News, 2026-12-18) a suspected Iranian espionage campaign, named RandApp, that lures think-tank fellows, former officials and outside experts with lookalike Atlantic Council meeting pages and a CBS News guest-invitation form. A fake Cloudflare check tells the visitor to paste a command into Terminal (macOS) or the Run box (Windows); the Mac side installs the .NET Native AOT backdoor DotNetAgent under a LaunchAgent, the Windows side a C++ backdoor, `umpdc.dll`, with a scheduled task and a COM hijack. Activity dates from 2026-07-05; Iru flagged the Mac app on 2026-12-08, and no confirmed victims were identified as of 2026-12-14. The December Mac builds were clean on 59 VirusTotal engines on 2026-12-10, so persistence and egress detection matter more than hashes.

## Attribution and confidence

- **Cluster:** unnamed. Iru assesses with high confidence that the Windows and macOS backdoors belong to one campaign and with moderate confidence that it has an Iranian government link; it names no group. This repo does not attribute it to a named actor.
- **Vendor / dates:** Iru (report mid-December 2026; The Hacker News 2026-12-18, CyberScoop, Cyber Security News). The real Atlantic Council, CBS News and RAND were not compromised.
- **Confidence:** high for the infrastructure and file artifacts as reported; medium for Windows behavior (Iru could not confirm that the launched program loads the malicious DLL, and VirusTotal had no copy of `wsmsvc.b`); moderate for state attribution.

| Overlap | Observation | Weight |
|---|---|---|
| Naming | Download name RandApp and C2 `politicrand[.]org` borrow RAND; C2 domains name policy, news or politics | Audience targeting |
| Timing | July infrastructure registered 2026-02-17, days before the US-Israel attacks on Iran began (per The Hacker News) | Circumstantial |
| Prior Iran-nexus ClickFix and think-tank lures | Earlier Iranian clusters also ported Windows chains to macOS | Context only, no link claimed |

**Genealogy in this repo:** [2026-12-11 LawfulRAT macOS Rust RAT](../2026-12-11_LawfulRAT-macOS-Rust-RAT-Hidden-Virtual-Display-CDP-Git-Hooks-Jamf/README.md) (macOS backdoor delivery) and the Iran-nexus entries under `byActor/iran-nexus-unattributed`.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure | T1566.002 | Link to a lookalike meeting portal or CBS guest form aimed at policy experts |
| 2. ClickFix | T1204.004, T1059 | Fake Cloudflare check copies a command; target pastes it into Terminal or Run |
| 3. macOS install | T1059.004, T1105 | Command downloads RandApp, which installs DotNetAgent (.NET Native AOT) |
| 4. macOS persistence | T1543.001 | LaunchAgent `com.updatechecker.myrandapp`, StartInterval 300 s |
| 5. Windows install | T1059.001, T1105 | PowerShell runs stager `file2.t`, installs `umpdc.dll` (355,840 bytes) |
| 6. Windows persistence | T1053.005, T1546.015 | Task `Check System Updates` every 5 min; HKCU COM hijack to `comdll.dll` |
| 7. Tasking | T1071.001, T1036 | Fetch task, run command, return output, upload and download files |

![RandApp kill chain](./kill_chain.svg)

The left lane is the targeted expert's endpoint, split into the macOS and Windows chains; the right lane is the campaign infrastructure, December C2, operator tasks and Iru's assessment. Detection anchors are the LaunchAgent label, the `Check System Updates` task, the CLSID `InprocServer32` value and DNS to the lure and C2 domains.

## Stage-by-stage detail

### 1. Lure and ClickFix

`meet.atlanticcouncil[.]co` and `meet.atlanticcouncil[.]live` present a meeting portal with a bogus Cloudflare verification checkbox; `cbsnews[.]date` (used since 2026-07-05) hosts a fake guest invitation form. The checkbox copies a command to the clipboard and the page instructs the visitor to paste it. The command itself is not published. Iru assesses the audience as policy experts that news outlets ask for comment. MITRE: T1566.002, T1204.004.

### 2. macOS: RandApp and DotNetAgent

The pasted command downloads `RandApp`, which installs the backdoor DotNetAgent. Paths reported by Iru:

```text
~/app
~/Library/Application Support/updatecheckerApp/myrandapp
~/Library/LaunchAgents/com.updatechecker.myrandapp.plist   (StartInterval 300, random 60-120 s wait before each poll)
/tmp/updatechecker.out
/tmp/updatechecker.err
```

Polling uses `Cookie: xyt` and a Firefox-style User-Agent with the paths `/edr/pathG/` (task), `/edr/pathC/` (result), `/edr/pathD/` (download) and `/edr/pathU/` (upload). Iru confirmed shell execution and output return in its lab. MITRE: T1059.004, T1543.001, T1071.001.

### 3. Windows: stager, umpdc.dll and COM hijack

The portal stores `file2.t`, `aa.b`, `comdll.b` and `wsmsvc.b` in browser private storage; the ClickFix command copies the file to the user profile and runs it as PowerShell. The stager prints "Verifying..." and installs the backdoor (identified by size, 355,840 bytes). Iru believes `wsmsvc.b` carries `umpdc.dll` but could not confirm it. Persistence:

```text
Task:  Check System Updates   (every 5 minutes, runs DataExchangeHost.exe beside umpdc.dll; DLL sideloading suspected, unconfirmed)
Reg:   HKCU\Software\Classes\CLSID\{58FB76B9-AC85-4E55-AC04-427593B1D060}\InprocServer32 -> C:\ProgramData\comdll.dll
Files: C:\ProgramData\umpdc.dll, comdll.dll, aa.xml, DataExchangeHost.exe
```

The Windows backdoor shares no code with DotNetAgent but offers the same functions. MITRE: T1059.001, T1053.005, T1546.015.

### 4. Infrastructure

Lure domains: `atlanticcouncil[.]co`, `meet.atlanticcouncil[.]co`, `meet.atlanticcouncil[.]live`, `cbsnews[.]date`. C2: `politicsurvey[.]com` (December), `politicrand[.]org` (July); fallback names with a, b, c, d prefixes were unregistered when checked. IPs: `89.117.0[.]134` (shared hosting), `194.0.206[.]18`, `95.164.93[.]127` (staging), `77.239.120[.]155` (portal), `185.53.179[.]146` (shared parking). C2 paths sit under `/scf/api/`. Shared IPs alone do not prove compromise.

## Detection strategy

### Telemetry that matters

- macOS: file creation under `~/Library/LaunchAgents`, `launchd` loads, process creation from Terminal (Endpoint Security or Defender for Endpoint on macOS).
- Windows: Sysmon 1, 11, 12/13 (registry), 7; Defender `DeviceProcessEvents`, `DeviceRegistryEvents`, `DeviceFileEvents`; Task Scheduler 4698.
- DNS and web proxy logs for the lure and C2 domains and the `/edr/path*` and `/scf/api/` paths.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_randapp_dotnetagent_macos_launchagent_and_files.yml](./sigma/01_randapp_dotnetagent_macos_launchagent_and_files.yml) | RandApp DotNetAgent macOS LaunchAgent and Support Files Written |
| Sigma | [02_randapp_com_hijack_clsid_inprocserver32_programdata.yml](./sigma/02_randapp_com_hijack_clsid_inprocserver32_programdata.yml) | RandApp COM Hijack of CLSID 58FB76B9 InprocServer32 to ProgramData |
| Sigma | [03_randapp_check_system_updates_task_and_dataexchangehost_unusual_path.yml](./sigma/03_randapp_check_system_updates_task_and_dataexchangehost_unusual_path.yml) | RandApp Scheduled Task Check System Updates or DataExchangeHost Outside System Directories |
| Sigma | [04_randapp_clickfix_run_box_shell_copies_browser_or_profile_file.yml](./sigma/04_randapp_clickfix_run_box_shell_copies_browser_or_profile_file.yml) | RandApp ClickFix Style Shell From Explorer Using Browser Storage or User Profile File |
| KQL | [k1_randapp_windows_persistence_registry_files_task.kql](./kql/k1_randapp_windows_persistence_registry_files_task.kql) | RandApp - Windows persistence artifacts (COM hijack, ProgramData DLLs, scheduled task, published hashes) |
| KQL | [k2_randapp_lure_and_c2_network_contacts.kql](./kql/k2_randapp_lure_and_c2_network_contacts.kql) | RandApp - contact with lure domains, C2 domains, fallback names and published IP addresses |
| KQL | [k3_randapp_clickfix_paste_and_run_macos_windows.kql](./kql/k3_randapp_clickfix_paste_and_run_macos_windows.kql) | RandApp - ClickFix paste-and-run on macOS (Terminal) and Windows (Run box), plus DotNetAgent process traces |
| YARA | [randapp_dotnetagent_artifacts.yar](./yara/randapp_dotnetagent_artifacts.yar) | Behavior and string rules from published artifact names; low confidence where no sample was reviewed |
| Suricata | [randapp_dotnetagent_network_2026.rules](./suricata/randapp_dotnetagent_network_2026.rules) | Network rules for published infrastructure and policy; sids in the 3180000001-3182000005 range |

Rules that depend on cleartext HTTP (the `/edr/path` cookie rule and the `/scf/api/` rule) need TLS inspection; whether C2 is cleartext is unknown. YARA rules are low confidence because no sample was reviewed. Sigma was checked with `sigma_check.py`; Suricata rules were loaded in a scratch engine with temporary sids; KQL was not executed.

### Threat hunting hypotheses

- **H1:** Someone pasted and ran a command from a web page on macOS or Windows. See [peak_h1_clickfix_paste_and_run_macos_and_windows.md](./hunts/peak_h1_clickfix_paste_and_run_macos_and_windows.md).
- **H2:** The reported persistence (LaunchAgent, scheduled task, COM hijack) exists on an endpoint. See [peak_h2_persistence_launchagent_scheduled_task_com_hijack.md](./hunts/peak_h2_persistence_launchagent_scheduled_task_com_hijack.md).
- **H3:** DNS or proxy logs show lookalike policy domains or beaconing at a 300 s interval with jitter. See [peak_h3_lookalike_policy_domains_and_beacon_interval.md](./hunts/peak_h3_lookalike_policy_domains_and_beacon_interval.md).

## Incident response playbook

### First 60 minutes (triage)

1. Search DNS and proxy logs for the lure and C2 domains from the last six months (infrastructure dates from July).
2. On any hit, isolate the endpoint and check both platforms the user owns; Iru advises that a pasted command may have run on either.
3. macOS: look for the update-checker LaunchAgent and `myrandapp`. Windows: look for the `Check System Updates` task and unexpected files under `C:\ProgramData`.
4. Preserve the browser history, shell history and the clipboard-pasted command if still available.
5. Reset credentials and revoke sessions for the user's mail, cloud and messaging accounts.
6. Brief the user: no meeting or booking page should ask for a command to be pasted.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| LaunchAgent plist | `~/Library/LaunchAgents/com.updatechecker.myrandapp.plist` | `plutil`, KAPE-style copy | macOS persistence |
| DotNetAgent binary | `~/Library/Application Support/updatecheckerApp/myrandapp`, `~/app` | hashing, `codesign -dv` | Sample and hash |
| Scheduled task | `C:\Windows\System32\Tasks\Check System Updates` | `schtasks /query /xml` | Windows persistence |
| COM registration | `HKCU\Software\Classes\CLSID\{58FB76B9-...}` | `reg query` | COM hijack |
| ProgramData files | `C:\ProgramData\umpdc.dll`, `comdll.dll`, `aa.xml` | hashing | Samples |
| DNS and proxy logs | SIEM | KQL | Contact with lure and C2 |

### IR queries and commands

```powershell
# Author: Jarmi
schtasks /query /tn "Check System Updates" /xml
reg query "HKCU\Software\Classes\CLSID\{58FB76B9-AC85-4E55-AC04-427593B1D060}\InprocServer32"
Get-FileHash C:\ProgramData\umpdc.dll,C:\ProgramData\comdll.dll -Algorithm SHA256
```

```bash
# Author: Jarmi
ls -la ~/Library/LaunchAgents/com.updatechecker.myrandapp.plist ~/Library/Application\ Support/updatecheckerApp/ ~/app 2>/dev/null
launchctl list | grep -i updatechecker
shasum -a 256 ~/Library/Application\ Support/updatecheckerApp/myrandapp
```

### Containment, eradication, recovery

- **Exit criteria:** persistence removed on every platform the user runs, domains blocked, credentials and sessions reset, no further beacons at the 300 s cadence.
- **Do not:** clear the endpoint on one platform and ignore the other; treat a task name or a shared IP alone as proof.

### Recovery validation

Re-run the DNS hunt and the persistence checks for several weeks; confirm the endpoint EDR alerts on a LaunchAgent written outside installer processes.

## IOCs

No CVE is involved (social engineering). Top indicators below; the full list is in the CSV.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| domain | meet.atlanticcouncil.co | Fake meeting portal | high | Iru |
| domain | cbsnews.date | Lookalike CBS News, since 2026-07-05 | high | Iru |
| domain | politicsurvey.com | December C2 | high | Iru |
| domain | politicrand.org | July C2 (ends with rand.org) | high | Iru |
| ipv4 | 77.239.120.155 | Meeting portal host | medium | Iru |
| ipv4 | 95.164.93.127 | Staging | medium | Iru |
| sha256 | afa276e9e3539bf0ba3f946b837fff9013911693b70be4da7118b92f08c7e357 | December universal RandApp | high | Iru |
| sha256 | a161b00ecc60e4c53924921336d394f2fc44b2f8f5929738b3015e420ab0b03b | Windows umpdc.dll | high | Iru |
| sha256 | e1b8f23f390256f5e162c99a579c871cf2d215d932943fe4096e60c9e200a21f | Windows comdll.dll | high | Iru |
| path | ~/Library/LaunchAgents/com.updatechecker.myrandapp.plist | macOS persistence | high | Iru |
| regkey | HKCU\Software\Classes\CLSID\{58FB76B9-AC85-4E55-AC04-427593B1D060}\InprocServer32 | COM hijack | high | Iru |
| string | Check System Updates | Task name (weak alone) | medium | Iru |

Full list in [iocs.csv](./iocs.csv). Hashes of the December builds were undetected at test time; they are expected to age quickly.

## Secondary findings

- **massimotest2028 fork-PR CI attack (StepSecurity, 2026-12-20):** covered in the previous entry.
- **Silver Fox and ValleyRAT in Belarus (The Hacker News, 2026-12-21):** headline reports suspected Silver Fox targeting Belarus with ValleyRAT through Telegram phishing; only the headline was reviewed, so it is not analyzed here.
- **RandReaper pre-boot wiper (Cloud Security Alliance briefing, 2026-12-21):** the briefing describes a suspected Iran-aligned group using an unsigned UEFI wiper against an Israeli firm, said to be blocked by enforced Secure Boot with no bypass found; summary only, source article not reviewed.

## Pedagogical anchors

- ClickFix makes the victim the exploit: no vulnerability, no download warning, only a pasted command.
- A lookalike domain can contain the real name as a suffix (`politicrand.org` ends with `rand.org`), so suffix-only allowlists fail.
- A backdoor ported across platforms shares functions, not code, so hunt behavior and persistence, not one family's strings.
- When a hash scores 0 of 59 on the day, the persistence artifact and the beacon cadence are the durable detections.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |
| sigma/01_randapp_dotnetagent_macos_launchagent_and_files.yml | Detection rule. | [01_randapp_dotnetagent_macos_launchagent_and_files.yml](./sigma/01_randapp_dotnetagent_macos_launchagent_and_files.yml) |
| sigma/02_randapp_com_hijack_clsid_inprocserver32_programdata.yml | Detection rule. | [02_randapp_com_hijack_clsid_inprocserver32_programdata.yml](./sigma/02_randapp_com_hijack_clsid_inprocserver32_programdata.yml) |
| sigma/03_randapp_check_system_updates_task_and_dataexchangehost_unusual_path.yml | Detection rule. | [03_randapp_check_system_updates_task_and_dataexchangehost_unusual_path.yml](./sigma/03_randapp_check_system_updates_task_and_dataexchangehost_unusual_path.yml) |
| sigma/04_randapp_clickfix_run_box_shell_copies_browser_or_profile_file.yml | Detection rule. | [04_randapp_clickfix_run_box_shell_copies_browser_or_profile_file.yml](./sigma/04_randapp_clickfix_run_box_shell_copies_browser_or_profile_file.yml) |
| kql/k1_randapp_windows_persistence_registry_files_task.kql | Detection query. | [k1_randapp_windows_persistence_registry_files_task.kql](./kql/k1_randapp_windows_persistence_registry_files_task.kql) |
| kql/k2_randapp_lure_and_c2_network_contacts.kql | Detection query. | [k2_randapp_lure_and_c2_network_contacts.kql](./kql/k2_randapp_lure_and_c2_network_contacts.kql) |
| kql/k3_randapp_clickfix_paste_and_run_macos_windows.kql | Detection query. | [k3_randapp_clickfix_paste_and_run_macos_windows.kql](./kql/k3_randapp_clickfix_paste_and_run_macos_windows.kql) |
| yara/randapp_dotnetagent_artifacts.yar | Detection rule. | [randapp_dotnetagent_artifacts.yar](./yara/randapp_dotnetagent_artifacts.yar) |
| suricata/randapp_dotnetagent_network_2026.rules | Detection rule. | [randapp_dotnetagent_network_2026.rules](./suricata/randapp_dotnetagent_network_2026.rules) |
| hunts/peak_h1_clickfix_paste_and_run_macos_and_windows.md | PEAK hunt. | [peak_h1_clickfix_paste_and_run_macos_and_windows.md](./hunts/peak_h1_clickfix_paste_and_run_macos_and_windows.md) |
| hunts/peak_h2_persistence_launchagent_scheduled_task_com_hijack.md | PEAK hunt. | [peak_h2_persistence_launchagent_scheduled_task_com_hijack.md](./hunts/peak_h2_persistence_launchagent_scheduled_task_com_hijack.md) |
| hunts/peak_h3_lookalike_policy_domains_and_beacon_interval.md | PEAK hunt. | [peak_h3_lookalike_policy_domains_and_beacon_interval.md](./hunts/peak_h3_lookalike_policy_domains_and_beacon_interval.md) |

## Sources

- [The Hacker News: Suspected Iranian hackers use fake Atlantic Council and CBS News sites to deliver backdoors](https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html)
- [CyberScoop: Iranian hackers, fake CBS News and Atlantic Council, RandApp and DotNetAgent](https://cyberscoop.com/iranian-hackers-fake-cbs-news-atlantic-council-randapp-dotnetagent/)
- [Cyber Security News: Hackers use fake Atlantic Council meetings to infect computers](https://cybersecuritynews.com/fake-atlantic-council-meetings/)
- [SC Media brief: suspected Iranian campaign targets experts with fake news and think-tank portals](https://www.scworld.com/brief/suspected-iranian-cyber-espionage-campaign-targets-experts-with-fake-news-and-think-tank-portals)
- [SecNews: RandApp, fake CBS News and Atlantic Council lure policy experts](https://www.secnews.gr/en/760132/randapp-iraniki-kataskopeia-cbs-news/)
- [Cloud Security Alliance: CISO Daily Briefing 2026-12-21](https://labs.cloudsecurityalliance.org/research/alt-ciso-briefing-2026-12-21/)
