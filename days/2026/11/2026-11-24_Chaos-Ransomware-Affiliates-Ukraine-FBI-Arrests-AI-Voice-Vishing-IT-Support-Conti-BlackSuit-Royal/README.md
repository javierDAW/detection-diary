---
date: 2026-11-24
title: "Chaos ransomware affiliates arrested in Ukraine: AI-voice vishing as IT support, VPN-lookalike phishing and 40.5M USD in ransoms"
clusters: ["Chaos ransomware affiliates (ex-Conti network, lineage Royal and BlackSuit per press)"]
cluster_country: "Ukraine, Kazakhstan, Russia (members); victims mainly US"
techniques_enterprise: [T1589, T1591, T1566.002, T1566.004, T1111, T1219, T1078, T1110.002, T1003.002, T1003.003, T1567, T1041, T1490, T1486, T1657]
techniques_ics: []
platforms: [windows, cloud-multi]
sectors: [energy, healthcare, manufacturing, logistics, finance]
category: ransomware
---

# Chaos ransomware affiliates arrested in Ukraine: AI-voice vishing as IT support, VPN-lookalike phishing and 40.5M USD in ransoms

## TL;DR

On 2026-11-18 the Ukrainian National Police, working with the FBI, announced the arrest of four suspected members of an international ransomware organization after a two-year investigation (66 simultaneous searches in Kyiv and 11 regions). The group has at least 27 members in Ukraine, Kazakhstan and Russia, a wider network of 60+ people in eight jurisdictions including former Conti members, and at least 28 victim companies paid more than 40.5M USD. Initial access was social engineering: callers posed as IT support, using a custom platform with AI-generated voice messages, and persuaded staff to hand over credentials or install remote access software; court records add VPN-lookalike phishing pages and a relayed 2FA code. It matters today because the playbook needs no exploit, so detection rests on remote-tool first-seen events, OTP-relay sign-ins and pre-encryption behavior, not on malware signatures. No hash, IP, domain or phone number was published, so every rule in this folder is a generic, low-confidence hunting clue.

## Attribution and confidence

- **Cluster:** affiliates of the Chaos ransomware, with press lineage Royal, then BlackSuit, then Chaos; Ukrainian authorities did not themselves label the four as ex-Conti members or as BlackSuit or Chaos affiliates. The ransomware name comes from court records reported by LeMagIT and relayed by BleepingComputer.
- **Vendor and date:** Ukrainian National Police and FBI statement 2026-11-18; BleepingComputer 2026-11-18; Help Net Security 2026-11-19; UkrMedia 2026-11-18; World Today Journal 2026-11-21 (secondary rewrite of Computer Weekly).
- **Confidence:** arrests, figures and the vishing method **high** (police statement, several outlets agree); ransomware family and victim list **medium** (court records through press, not verified by the outlets); technical tooling beyond TeamViewer and AnyDesk **not published**.

| Overlap | Observation |
|---|---|
| Conti | Police say former Conti members are in the wider network; the four arrested are not identified as ex-Conti |
| Royal / BlackSuit | Press lineage; BlackSuit claimed Maxxis International-USA in 2024-11, which court records attribute to the four |
| Chaos | Ransomware named in Ukrainian court records for the four suspects |
| Vishing playbook | Similar help-desk and IT-support pretext is covered in this repo for other clusters |

**Genealogy in this repo:** [2026-07-15 O-UNC-066 Pink vishing](../../07/2026-07-15_O-UNC-066-Pink-Entra-Passkey-Enrollment-Vishing/README.md) and [2026-10-20 SRG leaked chats](../../10/2026-10-20_SRG-Sleepless-Threat-Leaked-Chats-Vishing-Physical-Agents-3CX/README.md) cover vishing pretexts from other actors; no link to this case is claimed. A third-party profile of Chaos as Linux malware with SSH brute force (cveguru, relayed by World Today Journal) conflicts with the court-record picture and was not used.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Victim research | T1589, T1591 | Finances, assets, employees and IT weaknesses studied before each attack |
| 2. VPN-lookalike phishing | T1566.002, T1111 | Phishing pages for corporate VPN and remote-access interfaces; 2FA code obtained in the Warren Oil case |
| 3. Vishing with AI voice | T1566.004, T1219 | Fake IT-support calls, AI-generated voice platform, TeamViewer and AnyDesk (alleged) |
| 4. Valid accounts | T1078, T1110.002, T1003 | One member cracked hashes to get valid credentials; hash source not published |
| 5. Data theft | T1567, T1041 | 1.4 TB copied in one case; tool and destination not published |
| 6. Encryption and extortion | T1486, T1490, T1657 | Crypto ransom, publication threat; Chaos ransomware per court records |

![Chaos affiliates kill chain](./kill_chain.svg)

The single lane runs from research through phishing, the phone hand-off, credential use, data theft and encryption; red boxes are the vishing hand-off and the encryption stage. Detection anchors are a remote tool appearing for the first time after a call, same-user sign-ins from two countries within minutes, hive exports, backup tampering and large outbound transfers.

## Stage-by-stage detail

### 1. Victim research

Police state the group studied victims' finances, assets, employees and IT weaknesses before attacking, with sectors including oil and gas, pharma, manufacturing, logistics, finance and critical infrastructure. Court records describe roles: a phishing builder, a phishing operator, a hash cracker and a caller (paid per incident). MITRE: T1589, T1591.

### 2. VPN-lookalike phishing and OTP relay

Court records describe phishing pages impersonating corporate VPN services and remote-access interfaces. In the Warren Oil case (2024-08) an employee typed credentials into a phishing page, the attackers obtained a 2FA code and gained remote access. Page domains are not published. MITRE: T1566.002, T1111.

### 3. Vishing with AI voice

Callers posed as IT support and persuaded staff to hand over credentials or install remote access software; one member kept the employee on the phone while another broke in, using a custom platform with AI-generated voice messages and spoofed numbers. Court records name TeamViewer and AnyDesk (alleged). MITRE: T1566.004, T1219.

```text
Generic leads only (no published indicators):
remote tool first seen on a host within minutes of a helpdesk-style contact
TeamViewer / AnyDesk binary run from Downloads, Desktop, AppData, Temp, Users\Public
```

### 4. Valid accounts and credential cracking

One member cracked password hashes to obtain valid credentials (Warren Oil and Newpark, late 2024). How the hashes were obtained is not published; the generic clue is registry hive or NTDS exports before offline cracking. MITRE: T1078, T1110.002, T1003.002, T1003.003.

### 5. Data theft

In the Warren Oil case 1.4 TB was copied before encryption. The exfil tool and destination are not published. MITRE: T1567, T1041.

### 6. Encryption and extortion

Victims received crypto ransom demands with a publication threat. Court records: Warren Oil 84.5 BTC (about 5M USD) demanded, Newpark 1.5M USD paid (2024-12), Quantum Health 5M USD paid after a 15M demand (2026-06); a US company example in the police statement paid 5M USD of 10M demanded and the attack then spread to related companies. MITRE: T1490, T1486, T1657.

## Detection strategy

### Telemetry that matters

- Defender XDR `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`; Sysmon EIDs 1, 3, 11, 22.
- Entra ID `SigninLogs` and `AuditLogs` (MFA method and device registration); VPN gateway logs.
- Windows Security 4688 with command line; backup and VSS logs; egress NetFlow or proxy volume per host.
- Helpdesk ticket and call records to correlate unexpected "IT support" contact with remote tool installs.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | `sigma/01_remote_access_tool_executed_from_user_writable_path_after_vishing.yml` | TeamViewer or AnyDesk run from user-writable paths (generic) |
| Sigma | `sigma/02_remote_access_tool_binary_dropped_in_user_profile.yml` | Remote tool executable written into a user profile (low) |
| Sigma | `sigma/03_shadow_copy_and_backup_catalog_tampering_before_encryption.yml` | Shadow copy and backup deletion commands |
| Sigma | `sigma/04_credential_hive_or_ntds_export_for_offline_cracking.yml` | SAM, SECURITY, SYSTEM hive saves and ntdsutil ifm |
| KQL | `kql/k1_first_seen_remote_access_tool_and_user_initiated_sessions.kql` | First-seen remote tool per device and time to first connection |
| KQL | `kql/k2_otp_relay_two_geos_and_new_mfa_method_signins.kql` | Two-country sign-ins within 15 minutes plus new MFA method |
| KQL | `kql/k3_pre_encryption_staging_backup_tampering_and_mass_rename.kql` | Backup tampering, mass rename and large outbound per 10 minutes |
| YARA | `yara/chaos_affiliates_generic_rat_installer_and_extortion_note.yar` | Generic RAT vendor strings and generic extortion-note wording (2 rules) |
| Suricata | `suricata/chaos_affiliates_remote_access_tool_leads.rules` | DNS and SNI for AnyDesk and TeamViewer (sids 9154001-9154004; policy visibility, high FP) |

None of the rules is a signature for this group: nothing specific was published. Rules were not compiled or run against telemetry.

### Threat hunting hypotheses

- **H1:** a remote access tool appeared for the first time on a host shortly after a helpdesk-style contact. See [peak_h1](./hunts/peak_h1_remote_access_tool_first_seen_after_helpdesk_style_call.md).
- **H2:** a VPN-lookalike page led to relayed credentials and an OTP; look for two-country sign-ins and new MFA methods. See [peak_h2](./hunts/peak_h2_vpn_lookalike_phishing_and_otp_relay_signins.md).
- **H3:** pre-encryption staging shows as large outbound transfers, backup tampering and mass renames. See [peak_h3](./hunts/peak_h3_pre_encryption_staging_exfil_backup_tamper_mass_rename.md).

## Incident response playbook

### First 60 minutes (triage)

1. Ask the user who called and what was installed or typed; stop the call and record the number and time.
2. Isolate the host from the network (EDR containment), keep it powered on.
3. Revoke sessions and reset the credentials the user may have given; remove newly registered MFA methods and devices.
4. List remote access tools installed in the last 7 days across the fleet and compare with the approved list.
5. Check for backup tampering, hive exports and large outbound transfers from the host and from servers it can reach.
6. Warn the helpdesk and staff about the pretext; confirm your real helpdesk never asks for credentials by phone.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Remote tool logs | `%ProgramData%\AnyDesk`, `%AppData%\AnyDesk`, `%ProgramFiles%\TeamViewer\Logs` | KAPE, Velociraptor | Session times and remote ID |
| Prefetch and Amcache | `C:\Windows\Prefetch`, `Amcache.hve` | EZ Tools | First run of the tool |
| Sign-in and audit logs | Entra ID | Graph, KQL | OTP relay and MFA changes |
| VPN gateway logs | Appliance | Vendor export | Logins from phishing-relayed credentials |
| Security log | `Security.evtx` | EvtxECmd | 4688, 4624, 4672, 4698 |
| Proxy or NetFlow | Egress | SIEM | Volume of exfiltration |

### IR queries and commands

```powershell
Get-Process | Where-Object { $_.ProcessName -match 'AnyDesk|TeamViewer' } | Select-Object Id,ProcessName,Path
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=(Get-Date).AddDays(-7)} |
  Where-Object { $_.Message -match 'anydesk|teamviewer' } | Select-Object TimeCreated,Message
vssadmin list shadows
```

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("AnyDesk.exe","TeamViewer.exe")
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine
```

### Containment, eradication, recovery

- Exit criteria: no unapproved remote tool on any host, all exposed credentials and MFA methods rotated, no outbound transfer anomalies for 7 days, backups verified offline.
- Do NOT call the number back that the attacker used, do NOT reboot encrypted hosts before capturing memory, and do NOT pay or negotiate before legal and law-enforcement guidance.

### Recovery validation

Restore from an immutable or offline backup, confirm backup catalogs are intact, re-enroll MFA for affected users, and re-run H1 to H3 for 14 days.

## IOCs

No hashes, IPs, domains, phone numbers or note names were published. Table is the full set; see `iocs.csv`.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | TeamViewer | Remote tool named in court records (legitimate software) | medium | WindowsForum / LeMagIT |
| string | AnyDesk | Remote tool named in court records (legitimate software) | medium | WindowsForum / LeMagIT |
| string | Chaos | Ransomware named in court records | medium | BleepingComputer |
| note | Warren Oil 2024-08, 1.4 TB, 84.5 BTC | Victim from court records | medium | BleepingComputer |
| note | Newpark Resources 2024-12, 1.5M USD | Victim from court records | medium | BleepingComputer |
| note | Quantum Health 2026-06, 5M USD | Victim from court records | medium | BleepingComputer |
| note | Maxxis International-USA, BlackSuit claim 2024-11 | Victim from court records | medium | BleepingComputer |

No CVE is involved, so no `kev.md` was generated.

## Secondary findings

- **NVIDIA and The Gentlemen:** BleepingComputer 2026-11-19 reports The Gentlemen listed NVIDIA with a leak-site countdown to 2026-11-28; NVIDIA says it found no sign its systems were affected and is checking a third-party partner. Claim only, no technical detail; the group is already covered in this repo.
- **n0n extortion group:** a roundup (DuoCircle, secondhand) says n0n listed JPMorgan Chase, Visa and Mastercard and released data after a missed deadline, with third-party vendors involved; primary sources not read.
- **Optimizely supply-chain attack:** same roundup reports malicious code served to visitors of 178+ organisations via a signup-flow flaw; not verified here.

## Pedagogical anchors

- Social engineering by phone defeats MFA when the code is relayed; number-matching or phishing-resistant MFA breaks the relay.
- A legitimate remote tool is the payload: detect on first-seen, install path and the contact that preceded it, not on a signature.
- Offline hash cracking means credential stores were already read; hive exports and ntdsutil are worth an alert.
- Pre-encryption signals (large egress, backup tampering) give hours of warning that encryption itself does not.
- Arrests do not remove the playbook: the network is 60+ people and the roles are separable.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Single-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Indicator and context list (no technical IOCs published). | [iocs.csv](./iocs.csv) |
| sigma/ | Four generic Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three Defender XDR and Sentinel hunting queries. | [kql/](./kql/) |
| yara/ | Two generic YARA rules. | [yara/](./yara/) |
| suricata/ | Four visibility rules for remote tool traffic. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |

## Sources

- [Ukraine, FBI arrest ransomware gang members tied to 40M in ransoms - BleepingComputer, 2026-11-18](https://www.bleepingcomputer.com/news/security/ukraine-fbi-arrest-ransomware-gang-members-tied-to-40m-in-ransoms/)
- [Ukraine arrests key members of ransomware gang that extorted 40.5 million posing as IT support - Help Net Security, 2026-11-19](https://www.helpnetsecurity.com/2026/11/19/ukraine-ransomware-gang-arrests-fake-it-support-calls/)
- [The National Police and the FBI have uncovered hackers demanding a 40 million ransom - UkrMedia, 2026-11-18](https://ukrmedia.news/en/suspilstvo/natspolitsiia-fbr-khakery-40-mln-dolariv/)
- [Ukraine arrests ransomware suspects over AI voice help-desk scams - WindowsForum, 2026-11-18](https://windowsforum.com/news/ukraine-arrests-ransomware-suspects-over-ai-voice-help-desk-scams-windows-admin-defenses.453117/)
- [Ukraine arrests four Chaos ransomware affiliates tied to ex-Conti network - World Today Journal, 2026-11-21 (secondary)](https://world-today-journal.com/ukraine-arrests-four-chaos-ransomware-affiliates-tied-to-ex-conti-network)
- [NVIDIA investigating Gentlemen ransomware breach claims - BleepingComputer, 2026-11-19](https://www.bleepingcomputer.com/news/security/nvidia-investigating-gentlemen-ransomware-breach-claims/)
- [Ukrainian police arrest former members of Conti ransomware group - Computer Weekly (found by search, not read in full)](https://computerweekly.com/news/366654831/Ukrainian-police-arrest-former-members-of-Conti-ransomware-group)
