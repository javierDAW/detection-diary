---
date: 2026-12-13
title: "Inside an exposed RMM malware panel: Native AOT agent, hidden RDP and a Phone Link locker that hands over MFA codes"
clusters: ["Unattributed studiogalaktika RMM operator"]
cluster_country: "Unattributed (Cyderes assesses Russian-speaking developers or operators)"
techniques_enterprise: [T1059.001, T1105, T1036.005, T1547.001, T1562.001, T1497.001, T1082, T1518.001, T1071.001, T1219, T1021.001, T1136.001, T1112, T1056.001, T1115, T1113, T1125, T1555.003, T1111]
techniques_ics: []
platforms: [windows]
sectors: [cross-sector]
category: malware-re
---

# Inside an exposed RMM malware panel: Native AOT agent, hidden RDP and a Phone Link locker that hands over MFA codes

## TL;DR
On 2026-12-09 Cyderes Howler Cell published how weak authentication on an operator domain, `studiogalaktika[.]com`, let its researchers look inside a live remote-management malware panel. The panel listed more than 30,000 registered agents, but Cyderes counts only about 200 real infected Windows hosts in several countries; the rest were sandbox runs. The agent (`WindowsServiceHost.exe`, version 4.5.4) and its helper are .NET Native AOT builds that install under `C:\ProgramData\WinServiceCache`, add Defender exclusions, and give the operator hidden RDP, VNC, AnyDesk, Splashtop or RustDesk access, a keylogger and browser credential theft. A separate user-mode locker, `PhoneLinkSyncNotice.exe`, fakes a Phone Link sync error while the real Phone Link window stays on top, so the operator can read SMS codes and approve mirrored authenticator prompts. It matters today because the case shows panel forensics as CTI tradecraft (real victim counts versus sandbox noise) and an MFA bypass that needs no phishing page.

## Attribution and confidence
- **Operator:** unnamed. Cyderes ties the toolkit to one panel and one domain and assesses, from Russian-language strings, that Russian-speaking people built or ran it; it names no group.
- **Confidence:** **high** for the technical description (Cyderes saw the panel, the payloads and the command history); **low** for any actor or nationality.
- **Research context:** Cyderes researchers presented the work at AVAR 2026 (2026-12-02 to 2026-12-04, Hyderabad) before the blog post.
- **Initial access:** not described. The investigation started from an `rmm_update_<hex>.zip` file in `%TEMP%` on a compromised host.

| Question | What the sources say | Weight |
|---|---|---|
| How many victims? | 30,000+ registered agents including sandbox runs; about 200 real hosts | High (panel data read by Cyderes) |
| Commercial RMM abuse? | No: a custom agent and panel, not a renamed commercial product | High |
| Link to a known actor? | None given; Russian-language strings only | Low |

**Genealogy in this repository:** the repo has covered abuse of legitimate RMM tools in ransomware and e-crime cases; this is the first case built on the operator's own panel. It shares the CTI lesson of [Patchwork's exposed workspaces (2026-12-07)](../2026-12-07_Patchwork-BADNEWS-Protego-DLL-Sideload-Pakistan-Exposed-Workspaces-Group-IB/): operator mistakes give defenders their best data. The Phone Link trick sits next to the identity-bypass cases such as [device-code phishing (2026-12-09)](../2026-12-09_Huntress-Device-Code-Phishing-MH-Rogue-Entra-Devices-ROADtools-PRT-305-Orgs/).

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Foothold | (unknown) | `rmm_update_<hex>.zip` in `%TEMP%`; delivery not recovered |
| 2. Install | T1059.001, T1105, T1036.005, T1562.001 | Panel-generated PowerShell downloads `agent.zip`, extracts to `C:\ProgramData\WinServiceCache`, adds Defender exclusions, runs `WindowsServiceHost.exe --silent` hidden |
| 3. Persist | T1547.001 | HKCU Run entries rewritten to point at `WindowsServiceHost.exe`; mutex `Global\RMMAgentSingleInstance`; watchdog restarts on missed heartbeats |
| 4. Check the host | T1497.001, T1082, T1518.001 | VM vendor strings, Defender and Tamper Protection, HVCI, Smart App Control, third-party AV via WMIC; keep the machine awake |
| 5. Register and poll | T1071.001 | `/api/agents/register`, `/api/agents/heartbeat`, `/api/agent/version`, `/api/agent/download?v=4.5.4` on `studiogalaktika[.]com` |
| 6. Hands-on access | T1219, T1021.001, T1136.001 | `hrdp_full`: enable RDP, concurrent sessions via `termsrv.dll` patch or RDP Wrapper, RDP user; TightVNC, AnyDesk auto-accept, Splashtop, RustDesk, HVNC |
| 7. Collect and bypass MFA | T1056.001, T1115, T1113, T1125, T1555.003, T1112, T1111 | `KEYLOG_JSON_V1` keylogging, clipboard, browser credentials, screen and webcam; Phone Link locker exposes SMS and authenticator prompts |

![Exposed RMM panel kill chain](./kill_chain.svg)

The left lane follows one infected Windows host from the dropped archive to MFA interception; red badges mark persistence, hidden access and the MFA step. The right lane is what the exposed panel revealed about the operator: domain, panel features, agent build, command set, real scale and attribution. Detection anchors are the `WinServiceCache` install path and Run-key rewrite, the four `/api/` paths, RDP enablement with a `termsrv.dll` change, and `DisableTaskMgr` set by a process that also keeps Phone Link on top.

## Stage-by-stage detail

### Stage 1 — Foothold
Cyderes started from this archive on a compromised host; how it got there is not stated.

```text
%TEMP%\rmm_update_27cf700c6b0d4d45873f47be7d9eaddd.zip
  sha256 baa5ac1a35a173ead70b522377a9809285036483305b3514371024466b9658d1
  contains WindowsServiceHost.exe, RMM.Agent.Console.exe and two other files
```

### Stage 2 — Install (T1059.001, T1105, T1036.005, T1562.001)
The panel has an "Agent Installation Commands" page that generates PowerShell. The script downloads `agent.zip`, extracts it, optionally adds Defender exclusions and starts the agent hidden. The name `WindowsServiceHost.exe` imitates a Windows component (masquerading).

```text
GET https://studiogalaktika[.]com/api/agent/download?v=4.5.4   -> agent.zip
C:\ProgramData\WinServiceCache\WindowsServiceHost.exe --silent
C:\ProgramData\WinServiceCache\appsettings.json   keys: Remote:AgentKey, ServerUrl
Defender exclusion path: C:\ProgramData\WinServiceCache
```

`--force` (alias `force_start_ignoring_existing_instance`) skips the single-instance check; a token parameter is passed when the agent runs hidden (name not published).

### Stage 3 — Persist (T1547.001)
The agent rewrites existing `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` values (for example one named `RMM.Agent.Console`) so they launch `WindowsServiceHost.exe`. A watchdog restarts the agent when heartbeats are missed and the panel lists "Persistence Recovery" and "Service Persistence" commands. Cyderes maps T1543.003 (Windows service) but does not publish a service name, so this case does not invent one.

```text
Mutex   Global\RMMAgentSingleInstance
Key     HKCU\Software\Microsoft\Windows\CurrentVersion\Run  (value data -> ...\WinServiceCache\WindowsServiceHost.exe)
Log     rmm_agent_crash.log
```

### Stage 4 — Check the host (T1497.001, T1082, T1518.001)
The agent looks for VMware, VirtualBox, QEMU, Xen, Parallels or Hyper-V in manufacturer strings, checks Defender state and Tamper Protection, HVCI and Smart App Control, and asks WMIC for third-party antivirus. It disables the lock screen and screensaver and calls `SetThreadExecutionState` so the machine stays awake for remote sessions. The agent's sandbox checks did not stop sandboxes from registering: that is why the panel holds 30,000+ entries.

### Stage 5 — Register and poll (T1071.001)
```text
POST /api/agents/register     host details on first run
POST /api/agents/heartbeat    status, tasking returned in the reply
GET  /api/agent/version       returned 4.5.4 during the research
GET  /api/agent/download?v=4.5.4
Fallback C2: studiogalaktika[.]com/api
```
The HTTP methods are not published; the paths are. Cyderes does not give IP addresses, a user agent or a port beyond web traffic.

### Stage 6 — Hands-on access (T1219, T1021.001, T1136.001)
The `hrdp_full` routine enables RDP, allows concurrent sessions, creates or checks an RDP user and prepares a `termsrv.dll` patch; `rdp_wrapper_update` pushes RDP Wrapper INI profiles and the agent touches the `TermService` and `RDPWService` services. On the operator side, batch files use `cmdkey` and `mstsc.exe` to open TCP 3389 sessions. Other commands install TightVNC (`vnc_setup`), AnyDesk with auto-accept (`anydesk_autoaccept`), Splashtop (`install_splashtop`), RustDesk and hidden-desktop browser sessions (HVNC).

### Stage 7 — Collect and bypass MFA (T1056.001, T1115, T1113, T1125, T1555.003, T1112, T1111)
`keylog_start` records typed text with process and window title as JSON tagged `KEYLOG_JSON_V1`; logs are pulled and cleared through the panel. The agent also takes clipboard data, browser credentials, screenshots, video and webcam images.

`PhoneLinkSyncNotice.exe` (sha256 `481fd55b...4a089`) is a user-mode .NET locker that needs no administrator rights:

- draws a fake "Phone Link sync error" window on every monitor;
- sets the `DisableTaskMgr` policy under HKCU and kills `Taskmgr` every 800 ms;
- swallows Ctrl+Shift+Esc, Ctrl+Esc, Alt+Tab, Alt+Esc, Win+R, Win+Tab and blocks Alt+F4;
- keeps the real Phone Link window on top;
- persists through an HKCU Run value and Windows Error Reporting restart (`RegisterApplicationRestart`).

Phone Link mirrors SMS messages, one-time codes and notification prompts from a paired phone to the PC. With remote control of the PC, the operator reads codes and can act on prompts shown there without a separate OTP stealer. Whether a given authenticator push can be approved from Phone Link depends on the app and phone; the source describes mirrored prompts, not a tested matrix.

## RE notes
| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| rmm_update_27cf700c6b0d4d45873f47be7d9eaddd.zip | baa5ac1a35a173ead70b522377a9809285036483305b3514371024466b9658d1 | archive | none | Initial archive in `%TEMP%` |
| WindowsServiceHost.exe | bd0593a07f3452242dcebd72e61088dfcc0befc1d8446e3ead45486febd43edc | C# | .NET Native AOT | Main agent, v4.5.4 |
| RMM.Agent.Console.exe | ac2245413ba4b97c38aba472a0dfa31236aa13aeca3295581a068badf287c1dd | C# | .NET Native AOT | Console variant; Run value name reused |
| PhoneLinkSyncNotice.exe | 481fd55b229b858aeb0569152019b764f0726c7436939f22f5f4d59bc674a089 | C# | none stated | Phone Link screen locker |

Native AOT compiles C# ahead of time into a native PE, so dnSpy-style decompilation and most .NET metadata are gone. Cyderes rebuilt types in Binary Ninja with custom WARP signatures and recovered strings at runtime ("string hydration"); static string matching on the agent is therefore weak, which is why the YARA file leans on hashes and on side files (`appsettings.json`, crash log, keylog JSON).

## Detection strategy

### Telemetry that matters
- Sysmon EID 1 (process), EID 11 (file), EID 13 (registry value set), EID 3 (network), EID 22 (DNS); Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`, `DeviceEvents`.
- Windows Security 4720 (user created), 4732 (added to Remote Desktop Users), 4624 type 10 (RDP logon); TerminalServices-LocalSessionManager operational log.
- Proxy or firewall logs with URL path; DNS logs; TLS SNI.
- Identity logs (`SigninLogs`): MFA completions that line up with remote sessions on the user's PC.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_windowsservicehost_from_winservicecache.yml) | Process start from `C:\ProgramData\WinServiceCache` or with the agent name outside System32 (high) |
| Sigma | [02](./sigma/02_hkcu_run_points_to_winservicecache_or_phonelink_locker.yml) | HKCU Run value pointing at the agent folder or the locker (high) |
| Sigma | [03](./sigma/03_defender_exclusion_for_winservicecache.yml) | Defender exclusion created for the agent folder (high) |
| Sigma | [04](./sigma/04_disabletaskmgr_set_by_user_process.yml) | `DisableTaskMgr` set to 1 under HKCU by a non-admin tool (medium) |
| Sigma | [05](./sigma/05_termsrv_patch_or_rdpwrap_ini_written.yml) | `termsrv.dll` written or `rdpwrap.ini` dropped (medium) |
| KQL | [k1](./kql/k1_rmm_agent_hash_path_and_run_key_sweep.kql) | Hash, path, Run-key and locker sweep |
| KQL | [k2](./kql/k2_studiogalaktika_network_and_api_paths.kql) | Domain and `/api/agent(s)` paths in network and proxy data |
| KQL | [k3](./kql/k3_hidden_rdp_enablement_with_remote_tools.kql) | RDP enablement, new RDP users and remote-tool installs on one host in 24 h |
| YARA | [rules](./yara/studiogalaktika_rmm_agent.yar) | File hashes (high); config and crash-log side files (high); keylog JSON (medium); locker strings (low) |
| Suricata | [rules](./suricata/studiogalaktika_rmm_c2.rules) | sids 902790001-902790006: DNS, SNI, four API paths |

### Threat hunting hypotheses
- **H1** — an agent sits in `WinServiceCache` with a rewritten Run key and a Defender exclusion: [peak_h1](./hunts/peak_h1_winservicecache_agent_persistence_and_exclusions.md).
- **H2** — RDP was switched on and widened (concurrent sessions, new user) next to other remote tools: [peak_h2](./hunts/peak_h2_hidden_rdp_and_stacked_remote_access_tools.md).
- **H3** — a Phone Link locker hid the desktop while MFA codes were used: [peak_h3](./hunts/peak_h3_phone_link_locker_and_mfa_interception.md).

## Incident response playbook

### First 60 minutes (triage)
1. Isolate the host with EDR network containment; keep it powered on.
2. From a clean device, revoke the user's sessions and refresh tokens, and reset passwords for accounts typed on the host (keylogger) and for saved browser credentials.
3. Unpair the user's phone from Phone Link on that PC and review recent MFA approvals and SMS-based resets for the user.
4. Block `studiogalaktika[.]com` at DNS and proxy; search for other hosts that resolved it (H1, `kql/k2`).
5. Capture memory before killing `WindowsServiceHost.exe`; the Native AOT agent keeps decoded strings only in memory.
6. List local users created and RDP settings changed since first contact.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Agent folder | `C:\ProgramData\WinServiceCache\` | KAPE, copy | Binaries, `appsettings.json` (AgentKey, ServerUrl) |
| Initial archive | `%TEMP%\rmm_update_*.zip` | KAPE | Delivery evidence, hashes |
| Crash log | `rmm_agent_crash.log` (agent base folder) | copy | Timeline of agent errors |
| Run keys | `NTUSER.DAT` `...\CurrentVersion\Run` | RECmd | Persistence and rewritten values |
| Policies | `NTUSER.DAT` `...\Policies\System\DisableTaskMgr` | RECmd | Locker activity |
| Defender exclusions | `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | RECmd | Tampering |
| RDP state | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` (`fDenyTSConnections`, `fSingleSessionPerUser`), `termsrv.dll` hash, `rdpwrap.ini` | RECmd, sigcheck | Hidden RDP |
| Event logs | Security, TerminalServices-LocalSessionManager, Defender Operational | EvtxECmd | New users, RDP logons, exclusions |
| Memory | Full dump | WinPmem / Velociraptor | Decoded strings, tasking, token |

### IR queries and commands
```powershell
# Author: Jarmi -- triage on a suspect host (run as admin, read-only)
Get-ChildItem 'C:\ProgramData\WinServiceCache' -Force -ErrorAction SilentlyContinue | Get-FileHash -Algorithm SHA256
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' | Format-List
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -Name DisableTaskMgr -ErrorAction SilentlyContinue
(Get-MpPreference).ExclusionPath
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' | Select-Object fDenyTSConnections, fSingleSessionPerUser
Get-AuthenticodeSignature C:\Windows\System32\termsrv.dll | Select-Object Status, SignerCertificate
Get-LocalUser | Sort-Object -Property LastLogon -Descending | Select-Object Name, Enabled, LastLogon
Get-ChildItem "$env:TEMP" -Filter 'rmm_update_*.zip' -ErrorAction SilentlyContinue
```
```kql
// Author: Jarmi -- fleet sweep for the published hashes and install path
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in ("baa5ac1a35a173ead70b522377a9809285036483305b3514371024466b9658d1",
                   "bd0593a07f3452242dcebd72e61088dfcc0befc1d8446e3ead45486febd43edc",
                   "ac2245413ba4b97c38aba472a0dfa31236aa13aeca3295581a068badf287c1dd",
                   "481fd55b229b858aeb0569152019b764f0726c7436939f22f5f4d59bc674a089")
     or FolderPath has @"\ProgramData\WinServiceCache"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName
```

### Containment, eradication, recovery
- Containment: host isolation, domain block, session and token revocation, Phone Link unpairing.
- Eradication: remove the agent folder, Run values, Defender exclusions, any RDP user the agent created, RDP Wrapper and its service; restore `termsrv.dll` from a trusted source (SFC or reimage); uninstall TightVNC, AnyDesk, Splashtop, RustDesk if not approved. Reimaging is the safer choice given unknown initial access.
- Exit criteria: no `WinServiceCache` folder or Run reference on any host, no DNS to the domain for an agreed period, RDP back to policy, credentials rotated.
- Do **not**: kill the agent before a memory capture; reuse passwords that were typed on the host; trust MFA prompts approved during the infection window.

### Recovery validation
Re-run `kql/k1` and `kql/k2` fleet-wide, confirm Defender exclusions are empty or approved, check `SigninLogs` for the user for new MFA methods registered during the incident, and confirm the phone is no longer paired with the old PC.

## IOCs
Top indicators below; full list in [iocs.csv](./iocs.csv). The domain may change; the paths, mutex and API paths are the durable pivots.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| domain | studiogalaktika[.]com | Panel, C2 and payload delivery | high | Cyderes 2026-12-09 |
| url | studiogalaktika[.]com/api/agents/register | Agent registration | high | Cyderes |
| url | studiogalaktika[.]com/api/agents/heartbeat | Heartbeat and tasking | high | Cyderes |
| url | studiogalaktika[.]com/api/agent/download?v=4.5.4 | Agent download (agent.zip) | high | Cyderes |
| sha256 | bd0593a07f3452242dcebd72e61088dfcc0befc1d8446e3ead45486febd43edc | WindowsServiceHost.exe | high | Cyderes |
| sha256 | ac2245413ba4b97c38aba472a0dfa31236aa13aeca3295581a068badf287c1dd | RMM.Agent.Console.exe | high | Cyderes |
| sha256 | 481fd55b229b858aeb0569152019b764f0726c7436939f22f5f4d59bc674a089 | PhoneLinkSyncNotice.exe | high | Cyderes |
| sha256 | baa5ac1a35a173ead70b522377a9809285036483305b3514371024466b9658d1 | rmm_update_27cf700c6b0d4d45873f47be7d9eaddd.zip | high | Cyderes |
| path | C:\ProgramData\WinServiceCache | Install folder and Defender exclusion | high | Cyderes |
| mutex | Global\RMMAgentSingleInstance | Single-instance mutex | high | Cyderes |
| string | KEYLOG_JSON_V1 | Keylogger output tag | high | Cyderes |
| string | hrdp_full | Hidden RDP command | high | Cyderes |
| regkey | HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr | Set by the locker | high | Cyderes |

No CVE is involved, so there is no `kev.md`.

## Secondary findings
- **HCP Terraform breach reaches customers:** HashiCorp's bulletin HCSEC-2026-64 was updated on 2026-12-11 to say a small subset of customers were affected; the hosted service stayed offline for days. This follows the CI bot compromise covered on [2026-12-10](../2026-12-10_HashiCorp-CI-Bot-Compromise-12-Repos-Release-Signing-Secrets-Aikido-StepSecurity/); rotate anything stored in HCP Terraform workspaces.
- **Airline data through a payment provider:** Ryanair said a breach at payment provider APEXX exposed data of about 500,000 passengers; Wizz Air and Jet2 also reported breaches the same week (Security Affairs); whether they share the processor is not stated. Booking references in criminal hands feed convincing airline-themed phishing.
- **Ledger Taproot signing flaw:** on 2026-12-11 Ledger told anyone who had sent bitcoin from a Taproot (`bc1p`) address with a Bitcoin app older than 2.6.0 (released 2026-11-12) to move funds that day; the older app's nonce generation for Taproot signatures could expose the private key, and some reused addresses were already drained.

## Pedagogical anchors
- Panel counts are not victim counts: sandboxes register too, and only operator-side data or careful filtering gives the real number.
- An operator's weak authentication is a CTI source; document what you saw and how, and keep it legal and proportionate.
- Native AOT moves analysis from decompilers to native RE; side files, paths and protocol paths become the stable detections.
- MFA mirrored to a PC is only as safe as that PC: remote control of the desktop defeats SMS and notification-based factors.
- Hidden RDP is a bundle (policy, concurrent sessions, new user, patched `termsrv.dll`): hunt for the bundle, not one setting.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This write-up | [README.md](./README.md) |
| kill_chain.svg | Host lane versus what the exposed panel revealed | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Domain, API paths, hashes, paths, mutex, commands | [iocs.csv](./iocs.csv) |
| sigma/ | Five Windows rules | [01](./sigma/01_windowsservicehost_from_winservicecache.yml), [02](./sigma/02_hkcu_run_points_to_winservicecache_or_phonelink_locker.yml), [03](./sigma/03_defender_exclusion_for_winservicecache.yml), [04](./sigma/04_disabletaskmgr_set_by_user_process.yml), [05](./sigma/05_termsrv_patch_or_rdpwrap_ini_written.yml) |
| kql/ | Three Defender XDR queries | [k1](./kql/k1_rmm_agent_hash_path_and_run_key_sweep.kql), [k2](./kql/k2_studiogalaktika_network_and_api_paths.kql), [k3](./kql/k3_hidden_rdp_enablement_with_remote_tools.kql) |
| yara/ | Hash, side-file and locker rules | [yar](./yara/studiogalaktika_rmm_agent.yar) |
| suricata/ | DNS, SNI and API path rules | [rules](./suricata/studiogalaktika_rmm_c2.rules) |
| hunts/ | Three PEAK hunts | [h1](./hunts/peak_h1_winservicecache_agent_persistence_and_exclusions.md), [h2](./hunts/peak_h2_hidden_rdp_and_stacked_remote_access_tools.md), [h3](./hunts/peak_h3_phone_link_locker_and_mfa_interception.md) |

## Sources
- [Cyderes Howler Cell: Inside an exposed RMM infrastructure](https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure)
- [AVAR 2026: Beyond the Implant, reverse engineering Native AOT malware](https://events.aavar.org/cybersecurity-conference/index.php/beyond-the-implant-reverse-engineering-native-aot-malware-and-exposing-a-30000-agent-operator-ecosystem/)
- [Brandefense: Native AOT RMM malware and the Phone Link MFA trap](https://brandefense.io/blog/native-aot-rmm-malware-phone-link-mfa/)
- [GBHackers: RMM malware steals passwords and bypasses MFA](https://gbhackers.com/rmm-malware-steal-passwords-windows/)
- [Cyber Press: RMM malware infrastructure with 30,000 registered agents exposed](https://cyberpress.org/massive-rmm-malware-infrastructure/)
- [The Hacker News: HashiCorp confirms HCP Terraform breach impacted customers](https://thehackernews.com/2026/12/hashicorp-confirms-hcp-terraform-breach.html)
- [BleepingComputer: Ryanair data breach at payment provider impacts 500,000 passengers](https://www.bleepingcomputer.com/news/security/ryanair-data-breach-at-payment-provider-impacts-500-000-passengers/)
- [The Block: Ledger confirms flaw in older Bitcoin app versions](https://theblock.co/news/business/2026-12-11-ledger-confirms-flaw-in-older-bitcoin-app-versions-urges-affected-taproot-users-to-move-funds-today-454711)
