---
date: 2026-12-15
title: "Contracon: an exposed staging server shows 238 FortiGate firewalls with a self-restoring forticloud-sync admin and ESXi lockers"
clusters: ["Contracon affiliate (unattributed)"]
cluster_country: "Unknown (financially motivated; targets mostly in Asia)"
techniques_enterprise: [T1078, T1133, T1136.001, T1098, T1053.003, T1053.005, T1547.001, T1555, T1021.004, T1040, T1562.001, T1068, T1070.001, T1041, T1090.003, T1486, T1490, T1657]
techniques_ics: []
platforms: [network-edge, windows, linux, cloud-multi]
sectors: [manufacturing, retail, transportation, technology, business-services]
category: ransomware
---

# Contracon: an exposed staging server shows 238 FortiGate firewalls with a self-restoring forticloud-sync admin and ESXi lockers

## TL;DR
On 2026-12-10 SOCRadar (Faruk Sener) reported an unauthenticated Python `http.server` on 185.103.164.75 that exposed the working directory of a ransomware affiliate: 316 admin session cookie jars for 238 FortiGate devices in 27 countries (about 87% in Asia), 60 exported configurations, a set of vCenter, ESXi and Veeam scripts, and previously unreported "Contracon" encryptors for Windows and ESXi. The files date from 2026-10-03 to 2026-10-07. The entry vector to the firewalls is not published; the durable lesson is the persistence: a FortiOS Automation Stitch that recreates a `forticloud-sync` super_admin every day, so deleting the account does nothing. Nine target organizations were breached (six with internal access, three through VPN only), and one textile manufacturer had 14 ESXi hosts staged for encryption. Today it matters because any FortiGate that was ever exposed or administered with a stolen session needs its automation objects audited, not just its admin list.

## Attribution and confidence
- **Cluster:** unattributed affiliate using the private brand **Contracon**; no dedicated leak site was found, so SOCRadar assesses the name as the affiliate's own branding (possibly an emerging independent brand). Confidence: **medium** overall. SOCRadar rates the Contracon brand and the Krybit exfiltration tooling link as high, code reuse from The Gentlemen as high (39 of 39 functions match a published ESXi sample) and the EDR-driver overlap as medium; the Netrunner link rests on one shared victim and is **low**.
- **Vendor and date:** SOCRadar 2026-12-10 (primary); BleepingComputer 2026-12-10 and SC World as relays. Not independently reproduced.
- **Victimology (per the report):** 65 organizations identified, 9 breached; a Chinese textile manufacturer (ESXi kit, banner on 29 hosts), Main Place Mall in Malaysia (Krybit command prepared; listed by Krybit on 2026-10-24), an Indonesian airport operator (vCenter reached through a FortiGate port forward), a Colombian BPO listed earlier by The Gentlemen, plus VPN-only access at a Malaysian agro-industrial company, a US discount retailer and entities in the UAE, the Philippines and France.

| Overlap | Source says | Assessment |
|---|---|---|
| The Gentlemen RaaS | Contracon ESXi and Windows lockers are modified Gentlemen encryptors; six drivers match ESET's "GentleKiller" names | Code and tooling reuse; affiliate or source access, not proof of membership |
| Krybit | Exfiltration client `kry.exe`, a prepared upload command and a victim later on the Krybit leak site | Shared tooling and victim; high confidence per SOCRadar |
| Mora_001 (Forescout, March 2025) | Same `forticloud-sync` daily-resync pattern and look-alike admin names, SuperBlack ransomware | Same technique family; no evidence of the same operator |
| FortiBleed (SOCRadar, July 2026) | Mass FortiGate credential theft linked to INC and Lynx operations | Context only: a different campaign with the same asset class |

**Genealogy with previous repo cases:** first Contracon case. Related by asset and tradecraft to the Check Point management-server case (2026-12-03, edge appliance as the foothold), the Rhysida/OpenCode affiliate case (2026-12-01, Veeam targeting) and the SnowSoul lockers case (2026-12-08, multiple coexisting brands). Unlike those, the evidence here is an operator's own working directory, so what is known about tooling is strong and what is known about initial access is nothing.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Firewall admin access | T1078, T1133 | Entry vector unknown; 316 session cookie jars (`APSCOOKIE`, `ccsrftoken`) for 238 devices |
| 2. Rogue admin and config export | T1136.001, T1098, T1041 | `forticloud-sync` super_admin; 60 configs exported, 17 by the backdoor account |
| 3. Self-restoring persistence | T1098, T1136.001, T1053 | Stitch "Automatically Syncing", trigger "Forticloud-Sync", daily 15:30; variant fires one hour after any config change |
| 4. Secret decryption and VPN pivot | T1555, T1078, T1021 | `fg_decrypt_74.py` decrypts `ENC` values; VPN credentials reach Windows domains |
| 5. vCenter, ESXi, Veeam | T1021.004, T1040, T1555 | Root-hash overwrite in a VMDK, TSM-SSH enablement, packet capture on `vmk0`, Veeam stager on TCP 6170 |
| 6. Defense evasion | T1562.001, T1068, T1070.001 | `edr.exe` with 60 signed drivers; log, Amcache, Prefetch and SRUM clearing |
| 7. Exfiltration and encryption | T1041, T1090.003, T1486, T1490 | `kry.exe` upload to 65.108.233.211:8443 or Tor; Contracon locker, `.t3zkep`, `README-CONTRACON.txt` |

![Contracon FortiGate kill chain](./kill_chain.svg)

The left lane follows one victim estate from the firewall to the hypervisor and the Windows domain; red boxes are the stages that deserve a page-level alert. The right lane is the affiliate side, reconstructed from the exposed server: the staging VM, the webhook destination, tooling, victims, the Krybit service and the Contracon brand. Detection anchors are the account and stitch names on the firewall, the note and extension on the file systems, and the Krybit headers and endpoints on the wire.

## Stage-by-stage detail
### 1. Firewall admin access (T1078, T1133)
SOCRadar found no exploit or brute-force tooling on the server, so how the affiliate first obtained administrative access is **unknown**. Backdoor account names resemble Mora_001's, which led BleepingComputer to mention CVE-2024-55591 and CVE-2025-24472 (patched January and February 2025); that is an inference from naming, not a finding. What is observed: 316 cookie jars holding `APSCOOKIE` and `ccsrftoken` session tokens from 238 devices, collected 2026-10-03 to 2026-10-07, with configuration exports from early September to 2026-10-06.

### 2. Rogue admin and config export (T1136.001, T1098, T1041)
More than half of the analysed exports were made through a rogue account named `forticloud-sync` (17 of the 18 configs that carry the stitch; 34 of 59 reviewed per press quotes). One victim device had an automation webhook posting to `109.104.134.209` at `/exfil`; the same address appears as an address object named `PENTEST_SRC` on another device.

### 3. Self-restoring persistence (T1098, T1136.001, T1053)
The persistence is a FortiOS Automation Stitch named `Automatically Syncing` with a trigger named `Forticloud-Sync`, scheduled daily at 15:30. Its action runs a CLI script that creates the `forticloud-sync` admin with the `super_admin` profile and a static password; the trigger description copies Fortinet's own support wording. One device carried an aggressive variant that fires one hour after any admin configuration change, restores two super_admin accounts and re-enables WAN access for HTTPS, SSH, SNMP and FortiManager. Other stitches seen on a Mozambique device: `exfil-config` and `add-admin-user`. The published config header example shows `user=forticloud-sync` on an `FGT80F-7.0.18`.

### 4. Secret decryption and VPN pivot (T1555, T1078, T1021)
`fg_decrypt_74.py` decrypts `ENC` values with static FortiOS keys, exposing VPN and LDAP secrets. Those credentials were used to reach Windows domains; nine verified target intrusions were counted (six internal, three VPN only).

### 5. vCenter, ESXi and Veeam (T1021.004, T1040, T1555)
Against an Indonesian airport operator the affiliate used a FortiGate port forward to reach vCenter. Scripts on the server: `esxi_patch.py` (overwrites the root shadow hash inside a VMDK through HTTP Range/PUT on the datastore `/folder/` path), `vcenter_extract.py` and `ntfs_vcenter_extract.py` (parse ext4 and NTFS from datastore reads, aimed at a Secret Server jump host), `esxi_ssh_enable.py` (TSM-SSH through pyVmomi), `deploy_sniff.sh` (captures on `vmk0` every five minutes for LDAP, HTTP and DSM port 5000) and `stage_veeam.ps1` (fetches 37 ysoserial files, targets TCP 6170, referencing CVE-2024-40711 and CVE-2023-27532). `guest_exec.py` references CVE-2023-20867 with no evidence it ran; `exploit_syno.sh` (CVE-2024-10441) failed three times.

### 6. Defense evasion (T1562.001, T1068, T1070.001)
`edr.exe` is a 6.2 MB Go binary with 60 embedded signed drivers and about 410 target process names; six drivers share names with ESET's GentleKiller set (`eb.sys`, `nseckrnl.sys`, `vgk.sys`, `stpm_old.sys`, `stpm_new.sys`, `havoc.sys`). It is delivered as Base64 chunks by four PowerShell stagers, one using an NTFS alternate data stream. The Windows locker also clears event logs, Amcache, Prefetch, SRUM, ShimCache, BAM, TaskCache, ShellBags, UserAssist, RDP logs, jump lists and PowerShell history.

### 7. Exfiltration and encryption (T1041, T1090.003, T1486, T1490)
`kry.exe` (and Linux `krybit_x64`, `krybit_arm`) uploads to `65.108.233.211:8443` or a Tor onion on the same port, using `/get_token`, `/check`, `/upload` and `/heartbeat` with headers `X-Client-UID`, `X-Client-Name`, `X-Client-Domain`, `X-Token`, `X-Batch-ID`, `X-Total-Batches`, `X-Group` and `X-File-Count`. The Windows locker drops PsExec to `C:\Temp\psexec.exe`, creates tasks `contracon_system`, `UpdateSystem`, `UpdateUser`, sets Run values `GupdateS` (HKLM) and `GupdateU` (HKCU), kills 152 processes and disables 101 services. The ESXi locker persists as `/bin/.vmware-authd`, in `/etc/rc.local.d/local.sh` and through an `@reboot` cron entry, writes `README-CONTRACON.txt` (also to `/etc/motd`) and appends `.t3zkep`. The banner was pushed to 29 ESXi hosts and the encryptor staged on 14; the source does not confirm that encryption ran.

## RE notes
| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| locker_esxi | `470d681572ffde9b13e680d069be86bbba37120e4855e64efadc7aeb7cdf699d` | C (ELF, glibc) | stripped | 36,488 bytes; X25519 + ChaCha20, SHA-256 KDF; needs `--password` and `--path`; 8 threads; skips `.vmx .vmsd .nvram .lck`; matches The Gentlemen ESXi sample |
| locker_phw8up.exe | `bb626ee6b8d82368f9e4cf08903d2b61d386303aa2ccf979140ce1c79268aac8` | Go 4.2 MB | garble | flags `--gpo --spread --shares --system --wipe`; prints note with `Out-Printer -Copies 666` |
| kry.exe | `d99b72010c75b7cd1d90faee08c330d84364e9a846cc9f6232941cef4162c288` | C (PE32, MinGW-w64) | none stated | timestamp 2026-07-29; no-argument mode hides the console and self-deletes |
| krybit_x64 / krybit_arm | `51589e02...6fffd0` / `caa02afe...e0f3a` | C (ELF) | not stated | Linux Krybit clients; full values in `iocs.csv` |
| edr.exe | `14507130b07bba7199f96dc3da7aedfd230ec3bc3188378293cfb4c3314320c8` | Go 1.26.5 | embedded drivers | 60 signed drivers, about 410 targets, PoisonX sandbox loading |

All hashes are as listed by SOCRadar; no sample was analysed here. The ESXi extension and marker are documented for the ESXi build; whether the Windows build uses the same `.t3zkep` extension is assumed by the Windows rule and labelled medium.

## Detection strategy
### Telemetry that matters
- **FortiGate:** system event and configuration-change logs forwarded to a SIEM (CEF/syslog), plus periodic `show` output for admin, automation-stitch, trigger and action objects. Field names vary by firmware; the KQL marks mappings as assumptions.
- **ESXi and vCenter:** `hostd` and `shell.log`, vCenter audit events (root API logins that enable SSH), crontab and `rc.local.d` integrity.
- **Windows (Defender XDR):** `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents` (driver loads, service creation); Sysmon EID 1, 11, 12/13, 6, 7; Security 1102 and System 104.
- **Network:** DNS, TLS SNI and HTTP metadata to the three IPs and port 8443; loopback 9050 for local Tor.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | `sigma/01_contracon_windows_locker_run_values_gupdates_gupdateu.yml` | Run values `GupdateS` (HKLM) and `GupdateU` (HKCU) |
| Sigma | `sigma/02_contracon_ransom_note_or_t3zkep_extension_written_windows.yml` | `README-CONTRACON.txt` or `.t3zkep` written on Windows |
| Sigma | `sigma/03_contracon_psexec_c_temp_locker_flags_or_task_names.yml` | PsExec at `C:\Temp\psexec.exe`, locker flags, task names |
| Sigma | `sigma/04_linux_esxi_contracon_vmware_authd_note_or_t3zkep.yml` | `/bin/.vmware-authd`, note or extension on Linux/ESXi (ESXi coverage low) |
| Sigma | `sigma/05_krybit_kry_exe_published_flags_process_creation.yml` | Krybit client flag combination |
| KQL | `kql/k1_fortigate_forticloud_sync_stitch_persistence_and_config_export.kql` | Published account, stitch and trigger names in FortiGate logs |
| KQL | `kql/k2_contracon_windows_locker_krybit_edr_killer_hash_tasks_drivers_log_clearing.kql` | Hash sweep, tasks, Run values, driver loads from TEMP, log clearing |
| KQL | `kql/k3_contracon_krybit_network_staging_webhook_upload_and_tor_loopback.kql` | Staging, webhook and upload IPs, 8443, loopback 9050 |
| YARA | `yara/contracon_krybit_edr_killer_2026.yar` | Note contacts, six published hashes, staging script names (low), Krybit strings (low-medium) |
| Suricata | `suricata/contracon_fortigate_staging_krybit_clearnet_2026.rules` | sids 915010001-915010008: staging, webhook `/exfil`, upload server, Krybit headers, onion DNS leak |

### Threat hunting hypotheses
- **H1** — If the affiliate reached our FortiGates, an admin named `forticloud-sync` or a stitch named `Automatically Syncing` / trigger `Forticloud-Sync` exists, and config backups were taken by an unexpected admin: [peak_h1](./hunts/peak_h1_fortigate_persistence_automation_stitch_and_config_export_audit.md).
- **H2** — If VPN credentials led to the virtualization tier, vCenter or ESXi show root API logins that enable SSH, `tcpdump-uw` use, new `@reboot` cron lines and files under `/bin`: [peak_h2](./hunts/peak_h2_esxi_vcenter_staging_and_contracon_locker_tradecraft.md).
- **H3** — If a Windows host was prepared for encryption, drivers load from TEMP, logs are cleared and Krybit headers or loopback 9050 appear: [peak_h3](./hunts/peak_h3_windows_locker_krybit_exfil_and_gentlemenkiller_driver_chain.md).

## Incident response playbook
### First 60 minutes (triage)
1. Pull the FortiGate configuration and list admins, automation stitches, triggers and actions on every perimeter device; do not delete anything yet.
2. Check whether `forticloud-sync` exists, whether a stitch named `Automatically Syncing` exists and when the trigger fires.
3. Review management exposure: HTTPS, SSH, SNMP and FortiManager on WAN interfaces; restrict to a management network.
4. Search VPN and directory logs for logins from firewalls' local users and look-alike names (real user plus a trailing digit).
5. On vCenter/ESXi, list recent root API logins, SSH enablement and crontab changes; confirm lockdown mode and `execInstalledOnly`.
6. Snapshot or copy backups' admin credentials status; assume Veeam credentials are exposed if the domain was reached.
7. Preserve evidence: config backups, logs and, on Windows, memory before reboot.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| FortiGate config and logs | device (`show full-configuration`), syslog archive | CLI / SIEM | Admins, stitches, triggers, actions, config-backup events |
| ESXi shell and crontab | `/var/log/shell.log`, `/var/spool/cron/crontabs/root`, `/etc/rc.local.d/local.sh` | SSH / vm-support | Persistence and staging |
| ESXi dropped files | `/bin/.vmware-authd`, `/etc/motd` | SSH | Locker persistence copy and note |
| vCenter audit | vCenter events | PowerCLI / SIEM | Root API logins, SSH enablement |
| Windows tasks and Run keys | `C:\Windows\System32\Tasks`, `HKLM/HKCU ...\Run` | KAPE / Velociraptor | `contracon_system`, `UpdateSystem`, `UpdateUser`, `GupdateS/U` |
| Driver and service events | Sysmon EID 6, System 7045 | EvtxECmd | Kernel services from TEMP |
| Network telemetry | proxy, firewall, DNS | SIEM | 185.103.164.75, 109.104.134.209, 65.108.233.211:8443 |

### IR queries and commands
```text
# FortiOS (verify syntax on your firmware)
show system admin
show system automation-stitch
show system automation-trigger
show system automation-action
```
```bash
# ESXi (verify on your build)
grep -E "enabled SSH|TSM-SSH|root" /var/log/shell.log | tail -n 100
cat /var/spool/cron/crontabs/root
ls -la /bin | grep -E '\.vmware-authd'
```
```powershell
# Author: Jarmi
Get-ScheduledTask | Where-Object { $_.TaskName -in 'contracon_system','UpdateSystem','UpdateUser' } | Select-Object TaskName,TaskPath,State
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' | Select-Object GupdateS
Get-ChildItem C:\Temp\psexec.exe -ErrorAction SilentlyContinue
```
Full KQL is in `kql/`.

### Containment, eradication, recovery
- **Exit criteria:** every FortiGate that showed the account or stitch is rebuilt from a known-good image, not cleaned; all admin, VPN, LDAP and Veeam credentials rotated; VPN certificates reissued; management interfaces off the internet; ESXi reimaged or verified clean and vCenter credentials rotated.
- **What NOT to do:** do not just delete `forticloud-sync` (the stitch recreates it, and a change can trigger the one-hour variant); do not reboot Windows hosts before memory capture; do not trust a firewall configuration restored from a backup taken after compromise.

### Recovery validation
No `forticloud-sync`, no automation stitch you did not create, config-backup events only from named admins for 30 days; no Contracon artifacts on endpoints or hypervisors; backups verified offline and restorable.

## IOCs
Top entries (full list in `iocs.csv`; indicators are October 2026 data and may be stale):

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 185.103.164.75 | Staging VM (AlexHost), ports 8888 and 8080 | medium | SOCRadar 2026-12-10 |
| ipv4 | 109.104.134.209 | FortiGate webhook destination `/exfil` | medium | SOCRadar 2026-12-10 |
| ipv4 | 65.108.233.211 | Krybit upload server, TCP 8443 | medium | SOCRadar 2026-12-10 |
| domain | dl.moldlab.xyz | Later resolved to the staging IP | low | SOCRadar 2026-12-10 |
| sha256 | 470d681572ffde9b13e680d069be86bbba37120e4855e64efadc7aeb7cdf699d | Contracon ESXi locker | high | SOCRadar 2026-12-10 |
| sha256 | bb626ee6b8d82368f9e4cf08903d2b61d386303aa2ccf979140ce1c79268aac8 | Contracon Windows locker | high | SOCRadar 2026-12-10 |
| sha256 | d99b72010c75b7cd1d90faee08c330d84364e9a846cc9f6232941cef4162c288 | Krybit client `kry.exe` | high | SOCRadar 2026-12-10 |
| sha256 | 14507130b07bba7199f96dc3da7aedfd230ec3bc3188378293cfb4c3314320c8 | EDR killer `edr.exe` | high | SOCRadar 2026-12-10 |
| email | contraconsu@proton.me | Ransom note contact | high | SOCRadar 2026-12-10 |
| string | forticloud-sync | Rogue FortiGate super_admin | high | SOCRadar; Forescout 2025 |
| string | Automatically Syncing / Forticloud-Sync | Stitch / trigger names | high | SOCRadar 2026-12-10 |
| string | README-CONTRACON.txt | Ransom note | high | SOCRadar 2026-12-10 |
| string | .t3zkep | Encrypted extension | high | SOCRadar 2026-12-10 |
| path | /bin/.vmware-authd | ESXi locker persistence | high | SOCRadar 2026-12-10 |
| cve | CVE-2024-40711 | Veeam; targeted by `stage_veeam.ps1`, execution not confirmed | medium | SOCRadar 2026-12-10 |

**KEV status:** 5 of the 6 CVEs referenced are on the CISA KEV list (CVE-2024-55591 and CVE-2025-24472 Fortinet, CVE-2024-40711 and CVE-2023-27532 Veeam, CVE-2023-20867 VMware Tools), all with remediation dates long past and ransomware use marked Known for four of them; CVE-2024-10441 is not listed. None is confirmed as this operation's initial access (the Fortinet pair is suspected by naming only). Analyst note: the KEV cache is catalogVersion 2026.10.16 and the live catalog could not be fetched, so absence from KEV is not verified against the live list. See [kev.md](./kev.md).

## Secondary findings
- **Veeam Service Provider Console exploitation:** the Canadian Centre for Cyber Security reported in early December 2026 that two critical flaws in Veeam Service Provider Console, patched in August, are being exploited, with ransomware use cited by secondary write-ups; the recovery layer is again an attacker objective (candidate #30 primary).
- **INC ransomware Rust encryptors:** The Hacker News (via a Hexnode summary) describes INC with Rust Windows and Linux/ESXi encryptors, Veeam credential theft and edge exploitation; useful contrast with Contracon's Go and C builds (single secondary source).
- **FortiBleed context:** SOCRadar's July 2026 reporting tied mass FortiGate credential theft to INC and Lynx operations; today's case shows the same asset class feeding a different affiliate.

## Pedagogical anchors
- Deleting a rogue admin is not remediation if an automation object recreates it: audit stitches, triggers and actions, then rebuild the device.
- An exposed operator directory is the best source on tooling and the worst source on initial access; say "unknown" when the evidence is silent.
- Perimeter credentials are a path to the hypervisor and backup tiers: segment vCenter, enforce lockdown mode and keep backup consoles off the user VPN's reach.
- Indicators from a staging server age quickly; hunt on behavior (names, schedules, headers) and treat IPs as short-lived.
- Brand names are cheap: Contracon is a Gentlemen build with new strings, so detect the code and the tradecraft rather than the label.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| kev.md | CISA KEV cross-reference for this case's CVEs. | [kev.md](./kev.md) |
| iocs.csv | Full indicator list with confidence and source. | [iocs.csv](./iocs.csv) |
| sigma/ | Five atomic Sigma rules for Windows, Linux/ESXi and Krybit. | [sigma/](./sigma/) |
| kql/ | Three KQL hunts: FortiGate logs, Windows locker chain, network. | [kql/](./kql/) |
| yara/ | Four YARA rules for notes, hashes, staging scripts and Krybit. | [yara/](./yara/) |
| suricata/ | Eight Suricata rules (sids 915010001-915010008). | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts H1-H3. | [hunts/](./hunts/) |

## Sources
- [SOCRadar: Contracon ransomware, The Gentlemen and Krybit](https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/)
- [BleepingComputer: Exposed ransomware server reveals 238 compromised FortiGate firewalls](https://www.bleepingcomputer.com/news/security/exposed-ransomware-server-reveals-238-compromised-fortigate-firewalls/)
- [SC World: Exposed server reveals campaign targeting Fortinet firewalls with Contracon ransomware](https://www.scworld.com/brief/exposed-server-reveals-campaign-targeting-fortinet-firewalls-with-contracon-ransomware)
- [Runtime Wire: SOCRadar reports 238 FortiGate firewalls compromised](https://runtimewire.com/article/socradar-finds-238-compromised-fortigate-firewalls-and-self-restoring-backdoors)
- [CSO Online: Report on ransomware attacks on Fortinet firewalls (Forescout Mora_001)](https://www.csoonline.com/article/3846180/report-on-ransomware-attacks-on-fortinet-firewalls-also-reveals-possible-defenses.html)
- [Fortinet documentation: Automation stitches](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/139441/automation-stitches)
- [Dark Reading: FortiBleed actors collaborating with INC and Lynx](https://darkreading.com/threat-intelligence/fortibleed-actors-inc-lynx-ransomware-gangs)
