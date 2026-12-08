---
date: 2026-12-08
title: "SnowSoul, QingLong and United Legion: four coexisting lockers whose file handling can destroy data before recovery is possible"
clusters: ["SnowSoul"]
cluster_country: "Unknown (financially motivated; victims mainly in China)"
techniques_enterprise: [T1486, T1485, T1070.004, T1547.001, T1112, T1491.001, T1657]
techniques_ics: []
platforms: [windows]
sectors: [manufacturing, materials, finance]
category: ransomware
---

# SnowSoul, QingLong and United Legion: four coexisting lockers whose file handling can destroy data before recovery is possible

## TL;DR
On 2026-12-03 Check Point Exposure Management (Uriel Sigal) tied the SnowSoul and QingLong lockers and the United Legion leak site into one low-ransom extortion operation active since September 2025, aimed mostly at Chinese manufacturing, materials and finance organizations. Six samples map to four coexisting Windows builds: two .NET SnowSoul, one Go SnowSoul derived from the public Prince-Ransomware project, and Go QingLong v3 (elliptic-curve keys) and v4 (Kyber768). The key finding is destructive file handling: v3 deletes the original after only a marker and minimum-size check on the encrypted copy, and v4 overwrites in place before writing its `.meta` recovery sidecar, so an interruption can make even a paid decryption impossible. Median public demand is about USD 2,000, no sample implements the data theft its notes threaten, and initial access is not published. It matters today because the leak site went live a month ago, coverage landed on 2026-12-07, and the IR lesson (capture memory, preserve `.tmp`/`.meta`/remnants, do not reboot) is the opposite of the usual "wipe and restore" reflex.

## Attribution and confidence
- **Cluster:** SnowSoul (operator brand), also marketed as QingLong; leak site branded United Legion. Confidence: **medium** that the three names are one operation (shared contact details, victim identifiers and infrastructure, per Check Point). No nation-state link; motivation is financial.
- **Vendor and date:** Check Point Exposure Management, 2026-12-03 (blog plus a PDF with the IOC table). IOC values here come from that PDF as relayed by Cyber Security News on 2026-12-07; two .NET hashes and the onion host are also on Threadlinqs TL-2026-7595, and the legacy contacts match the 360 Community family profile of 2025-09-08.
- **Victimology:** the captured leak site (first recorded 2026-11-04/05) lists 43 entries: 32 labeled CN, 1 CN-TW, 10 others including India, the United States, Finland and Brazil. These are attacker claims.

| Overlap | Source says | Assessment |
|---|---|---|
| Prince-Ransomware (public Go project) | One Go SnowSoul build is derived from it; the PRIN file marker is inherited | Code reuse, not attribution; any actor can build from it |
| 360 Win32/Ransom.SnowSoul (2025-09-08) | `SnowSoul.txt`, XMR demand, tutamail/onionmail contacts, legacy qTox, Discord handle | Same legacy contacts as the Check Point table; high confidence on continuity |
| Malpedia actor "SnowSoul" | Low-ransom extortion of Chinese organizations, forum leaks, numbered victim IDs | Consistent with Check Point; no aliases listed |
| Earlier decryptor (reported previously) | Applies only to an earlier build | Does not cover the six samples analysed |

**Genealogy with previous repo cases:** first SnowSoul or Prince-lineage case in the repo. Same category as the Rhysida affiliate case (2026-12-01) and the Chaos affiliates case (2026-11-24), but the contrast is instructive: those were big-game operations with exfiltration, this is commodity locker code where the lack of engineering, not malice, is what destroys data.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Initial access | not published | No source describes the entry route; remote-access hypotheses in H3 are labelled as analyst assumptions |
| 2. Execution | T1486 (precursor) | One of four builds runs on Windows: .NET SnowSoul, Go SnowSoul (Prince-derived), Go QingLong v3 or v4 |
| 3. Persistence | T1547.001, T1112 | .NET builds only: HKCU Run value `UpdateTask` / `SnowSoul` |
| 4. Replace then destroy (v3) | T1486, T1485, T1070.004 | Encrypted copy in a temp file; marker and minimum size checked; original destroyed |
| 5. In place then sidecar (v4) | T1486, T1485 | Original overwritten first; `.meta` recovery data written after |
| 6. Note and rename | T1486, T1491.001 | `.SnowSoul`, `.qinglong` or random five-character suffix; `SnowSoul.txt` / `qinglong.txt`; wallpaper change in some versions |
| 7. Extortion | T1657 | Median public demand about USD 2,000; leak threat via United Legion; no theft code in samples |

![SnowSoul / QingLong / United Legion kill chain](./kill_chain.svg)

The left lane is the victim host: seven stages, with red boxes for the two destructive file-handling variants and the extortion step. The right lane is the operator side: brand and affiliate program, the six samples, mail, qTox and Discord contacts, the Tor leak site and earlier forum extortion. Dashed purple arrows link builds to execution, contacts to the note and the leak site to extortion; detection anchors are in the footer.

## Stage-by-stage detail
### 1. Initial access (not published)
Check Point, Threadlinqs and Cyber Security News all state that initial access is not described. The 360 family profile only gives defensive advice (unique, strong, rotated passwords per machine; access control on shared folders; timely patching; review of new accounts, enabled Guest accounts and anomalous logs). Treat any entry route as a hypothesis until local evidence shows it.

### 2. Execution of one of four builds (T1486 precursor)
```text
.NET SnowSoul      x2  sha256 3408763918...0b24, 86170f0bdb...7068
Go SnowSoul        x1  Prince-Ransomware derived, sha256 6d80ce1529...d93f
Go QingLong v3     x2  elliptic-curve key protection, sha256 3505d52593...e536, 4c579c18f4...a931
Go QingLong v4     x1  Kyber768 key protection, sha256 427d4bbd66...0c26
```
Builds coexist rather than replace each other, so one victim estate can meet different file-handling logic. Some builds encrypt only selected regions of a file; others encrypt every third byte. None of the six samples implements the data theft threatened in the notes or autonomous lateral movement.

### 3. Persistence (T1547.001, T1112)
Only the .NET SnowSoul builds persist, under `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. Sources disagree on the shape: Cyber Security News lists `UpdateTask` and a Run value named `SnowSoul`; Threadlinqs reports value name `UpdateTask` with data `SnowSoul`. The executable path written as data is not published. Sigma 01 matches either form.

### 4. QingLong v3: replace, check weakly, destroy (T1486, T1485, T1070.004)
```text
read original -> write encrypted replacement to a temp file (.tmp)
check: file marker present AND size >= minimum      <- no integrity or completeness check
destroy original -> rename replacement
```
A partial or corrupt replacement passes the check, so the original can be destroyed while the only remaining copy is unusable. Encrypted files carry a `PRIN` marker (v3 bytes `50 52 49 4E 00 03` per Threadlinqs) inherited from Prince; it is not unique. v3 also has incomplete key cleanup: memory captured during or shortly after processing could contain key material (no key was recovered).

### 5. QingLong v4: overwrite in place, sidecar later (T1486, T1485)
```text
overwrite original content in place (Kyber768-protected key)
write <file>.meta recovery sidecar                <- crash, kill or reboot before this = no restore data
```
Leftovers to preserve: `.tmp` and `.meta` files and zero-length remnants with 3 to 5 character suffixes. Deleting them during clean-up can remove the last chance of recovery.

### 6. Ransom note and renamed files (T1486, T1491.001)
Extensions `.SnowSoul`, `.qinglong` or a random five-character suffix. Notes `SnowSoul.txt`, `qinglong.txt`, `Qinglong.txt`. The 360 profile describes the SnowSoul note: data is encrypted, do not try to decrypt, pay in Monero (XMR), data will be published on black-market forums otherwise, and the key is deleted after long silence; victims send their ID. Some versions change the desktop wallpaper.

### 7. Extortion (T1657)
Across 16 publicly reported incidents the median demand was about USD 2,000; notes carry higher amounts. Affiliates are offered a 10% commission. Contacts: proton.me, protonmail.com, mail2tor.co and onionmail.org mailboxes, older tutamail.com addresses, two qTox IDs, a Discord handle and the hidden service `torpje7g...uzid.onion` on port 88. Forum extortion preceded the leak site.

## Detection strategy
### Telemetry that matters
- **Sysmon:** EID 13 (registry value set, HKCU Run), EID 11 (file create: notes, `.meta`, `.tmp`, renamed extensions), EID 23/26 (file delete) for the replace-then-destroy pattern, EID 1 (process creation for unsigned .NET or Go binaries in user-writable paths), EID 22 (DNS query for the onion label via tor2web or leaking resolvers).
- **Defender XDR:** `DeviceFileEvents` (FileCreated, FileRenamed, FileDeleted with SHA256), `DeviceRegistryEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents`.
- **Network:** DNS, TLS SNI and HTTP Host carrying the onion label or mail2tor.co.
- **Memory:** a RAM image taken before any reboot is evidence and possibly a recovery path for QingLong v3.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [01_snowsoul_hkcu_run_value_updatetask_or_snowsoul.yml](./sigma/01_snowsoul_hkcu_run_value_updatetask_or_snowsoul.yml) | HKCU Run value named `SnowSoul` or `UpdateTask`, or data containing `SnowSoul` |
| Sigma | [02_snowsoul_qinglong_ransom_note_written.yml](./sigma/02_snowsoul_qinglong_ransom_note_written.yml) | File written ending `SnowSoul.txt`, `qinglong.txt`, `Qinglong.txt` |
| Sigma | [03_snowsoul_qinglong_encrypted_extension_written.yml](./sigma/03_snowsoul_qinglong_encrypted_extension_written.yml) | Files ending `.SnowSoul` or `.qinglong`; burst threshold in SIEM |
| Sigma | [04_qinglong_meta_sidecar_created_in_user_document_folders.yml](./sigma/04_qinglong_meta_sidecar_created_in_user_document_folders.yml) | `.meta` files created in user document folders (low) |
| KQL | [k1_snowsoul_qinglong_hash_sweep_and_hkcu_run_persistence.kql](./kql/k1_snowsoul_qinglong_hash_sweep_and_hkcu_run_persistence.kql) | 7 locker and 6 note hashes plus the HKCU Run value |
| KQL | [k2_snowsoul_qinglong_destructive_file_processing_burst.kql](./kql/k2_snowsoul_qinglong_destructive_file_processing_burst.kql) | Per-process 5-minute score: renames, `.tmp` plus deletes, `.meta` bursts, notes, zero-length remnants |
| KQL | [k3_snowsoul_qinglong_contact_strings_onion_and_mail_services.kql](./kql/k3_snowsoul_qinglong_contact_strings_onion_and_mail_services.kql) | Contact strings and onion host in command lines and network events |
| YARA | [snowsoul_qinglong_notes_prin_marker_and_published_hashes.yar](./yara/snowsoul_qinglong_notes_prin_marker_and_published_hashes.yar) | 3 rules: note contacts (high), PRIN v3 marker (low, not unique), 7 executable hashes |
| Suricata | [snowsoul_qinglong_onion_leak_host_and_mail2tor_contact.rules](./suricata/snowsoul_qinglong_onion_leak_host_and_mail2tor_contact.rules) | 5 sids (902730001-902730005): onion label in DNS, HTTP Host, TLS SNI; mail2tor.co DNS and SNI (low) |

None of the rules was run against live telemetry; YARA compiles with yara-python. No byte strings from the binaries, file paths, mutexes or IPs were published, so the behavioural rules are generic and say so in their headers.

### Threat hunting hypotheses
- **H1:** A per-user Run value `UpdateTask` / `SnowSoul` or a published hash is present on endpoints or shares. [peak_h1](./hunts/peak_h1_snowsoul_hkcu_run_persistence_and_published_hash_sweep.md)
- **H2:** One process wrote `.tmp` files and deleted originals, or created `.meta` sidecars in bulk; recovery triage preserves leftovers and memory. [peak_h2](./hunts/peak_h2_qinglong_destructive_file_processing_and_recovery_triage.md)
- **H3:** Contact or leak-site traces exist, and the unpublished entry route can be scoped from remote logons and account changes before the first note (analyst hypothesis). [peak_h3](./hunts/peak_h3_united_legion_contact_infrastructure_and_initial_access_gap.md)

## Incident response playbook
### First 60 minutes (triage)
1. Isolate affected hosts from the network but do **not** reboot or power them off; QingLong v3 may leave key material in memory.
2. Capture RAM (and a process dump if the locker is still running) on each affected host first.
3. Identify the build from the extension and note name: `.SnowSoul` / `SnowSoul.txt` (.NET or Go SnowSoul) versus `.qinglong` / `Qinglong.txt` (QingLong); check for `.meta` sidecars (v4).
4. Freeze clean-up: no deletion of `.tmp`, `.meta` or zero-length files, no "restore over the top" on affected volumes.
5. Collect `$MFT` and `$UsnJrnl:$J` to reconstruct create, rename and delete order per file.
6. Check HKCU Run on every logged-on profile; record the value data path before removal.
7. Scope the entry route: remote logons, new accounts and Guest status in the 14 days before the first note.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Physical memory | live system | WinPmem, Velociraptor `Windows.Memory.Acquisition` | QingLong v3 key cleanup is incomplete |
| MFT and USN journal | `C:\$MFT`, `C:\$Extend\$UsnJrnl:$J` | MFTECmd | Order of temp write, original delete, rename |
| Recovery leftovers | alongside encrypted files (`*.tmp`, `*.meta`, zero-length remnants) | robocopy /B, Velociraptor | Only possible restore data |
| NTUSER.DAT | `C:\Users\<user>\NTUSER.DAT` | RECmd | HKCU Run value and data path |
| Ransom notes | `SnowSoul.txt`, `qinglong.txt`, `Qinglong.txt` | Velociraptor | Victim ID, contacts, build variant |
| Security log | `C:\Windows\System32\winevt\Logs\Security.evtx` | EvtxECmd | 4624 type 10/3, 4720, 4722, 4732 before impact |
| Locker binary | path from Run data or process telemetry | Velociraptor, hash | Confirm against the seven published hashes |

### IR queries and commands
```powershell
# HKCU Run values on every loaded profile
Get-ChildItem Registry::HKEY_USERS | ForEach-Object {
  $k = "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"
  if (Test-Path $k) { Get-ItemProperty $k | Select-Object @{n='SID';e={$_.PSParentPath}}, UpdateTask, SnowSoul }
}

# Inventory leftovers WITHOUT deleting them
Get-ChildItem D:\Shares -Recurse -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Extension -in '.tmp','.meta' -or $_.Length -eq 0 } |
  Select-Object FullName, Length, LastWriteTime | Export-Csv C:\IR\leftovers.csv -NoTypeInformation
```
```bash
# USN journal timeline (offline, on the collected artifact)
MFTECmd.exe -f 'C:\IR\$J' -m 'C:\IR\$MFT' --csv C:\IR\usn --csvf usn.csv
```
```kql
DeviceFileEvents
| where FileName endswith ".meta" or FileName endswith ".SnowSoul" or FileName endswith ".qinglong"
| summarize Files = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessSHA256
| order by Files desc
```

### Containment, eradication, recovery
- **Exit criteria:** memory captured on all affected hosts; locker binary identified and hashed; HKCU Run entries removed after evidence capture; entry route identified and closed (credentials reset, exposed remote access removed); restores performed from offline or immutable backups to clean volumes.
- **Do NOT:** reboot before capturing memory; delete `.tmp`, `.meta` or zero-length files; run third-party "decryptors" on the only copy (the reported decryptor covers an earlier build only); assume data was stolen or not stolen from the note alone (the samples lack theft code, but operators may exfiltrate by other means); pay on the assumption that the operator's key will restore files destroyed by the v3 or v4 logic.

### Recovery validation
Re-run H1 and H2 daily for 14 days; confirm no new Run values, no new notes or renamed files, and that restored files open and match pre-incident hashes where available.

## IOCs
| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| sha256 | 3408763918356dd0440b3cedbb4a0e2d20c509e004e87963499f23c9da620b24 | .NET SnowSoul locker | high | Check Point via CSN 2026-12-07; Threadlinqs |
| sha256 | 86170f0bdbd542e3464b459a48b62f29cd62537505efa0b8f80ba856b7727068 | .NET SnowSoul locker | high | Check Point via CSN 2026-12-07; Threadlinqs |
| sha256 | 6d80ce152922b693b11f77619b96bb5b2e8f45b4128f4f8ee815c8e12343d93f | Go SnowSoul (Prince-derived) | medium | Check Point via CSN 2026-12-07 |
| sha256 | 3505d5259348aae88fb042e05cb12cdef5f9a1ca2354ee8abb18e43ac5b1e536 | Go QingLong v3 | medium | Check Point via CSN 2026-12-07 |
| sha256 | 4c579c18f434c8a54fa57ed243fbf204933e5e7a2480d6490bae5588a731c931 | Go QingLong v3 | medium | Check Point via CSN 2026-12-07 |
| sha256 | 427d4bbd668be7741748b60a4dedaf9c862713acc62d28936281764ca5760c26 | Go QingLong v4 (Kyber768) | medium | Check Point via CSN 2026-12-07 |
| domain | torpje7g4vkxiqgc473dro7onbpkgmryhj6jd67anwy5jh7jknsjuzid.onion | United Legion leak and contact site, port 88 | high | CSN 2026-12-07; Threadlinqs |
| email | qinglong@onionmail.org | QingLong note contact | medium | Check Point via CSN 2026-12-07 |
| email | snowsoul@mail2tor.co | SnowSoul note contact | medium | Check Point via CSN 2026-12-07 |
| email | qingtam@proton.me | Note contact | medium | Check Point via CSN 2026-12-07 |
| email | troyal@tutamail.com | Legacy note contact (2025) | high | 360 Community 2025-09-08; CSN |
| string | 526ABCCA94B1043037D633BDC8DC42C0561A0CC9851D7D2B009375652C33C16E0F2AAFB96A8B | qTox ID, later notes and leak site | medium | Check Point via CSN 2026-12-07 |
| string | 2383E6FB5C55CA86EE55B4A278170EF97A0D2B57FDEDFDBD888B151F9E62EA097429A2461128 | Legacy qTox ID | high | 360 Community 2025-09-08; CSN |
| regkey | HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\UpdateTask | .NET SnowSoul persistence | medium | CSN 2026-12-07; Threadlinqs |
| string | SnowSoul.txt / qinglong.txt / Qinglong.txt; .SnowSoul / .qinglong | Ransom notes and extensions | high | Check Point via CSN 2026-12-07 |

**KEV:** this case has no CVE, so there is no `kev.md` and no CISA KEV cross-reference.

No IP addresses were published. The six note hashes, the remaining mailboxes, the Discord handle and the PRIN marker are in [iocs.csv](./iocs.csv) (37 rows). Contact mailboxes are on shared anonymous mail services; block or alert on the full address, not the provider.

## Secondary findings
- **SEVA laundering service shut down (BKA and ZIT, 2026-12-01/02):** German, Serbian, Czech and US authorities took SEVA's chat servers offline, arrested suspects in Belgrade, the Rhein-Erft district and Prague and froze over EUR 270 million; per the BKA, Conti, Rhysida and Trickbot used it, and its Bitcoin cluster handled over USD 620 million (Help Net Security, 2026-12-07).
- **WhiteArmor claims against Foxconn and INC claims against Accenture (week of 2026-12-06):** WhiteArmor posted samples and a USD 15 million demand for about 55 GB of HR and recruitment files; Foxconn confirmed a server incident. INC claimed about 35 GB from Accenture, which says the intrusion was contained to one environment. Claims only, no technical write-up yet.
- **Same week, different scale:** a USD 2,000 commodity operation (SnowSoul) and multi-million demands (WhiteArmor) run in parallel; the defensive controls that matter (offline backups, remote-access hygiene, memory-first IR) are the same for both.

## Pedagogical anchors
- Poor locker engineering is a data-destruction risk in its own right: a weak completeness check (marker plus size) turns "encrypted" into "destroyed", so paying does not guarantee recovery.
- Order of operations is evidence: temp write, delete, rename (v3) versus overwrite, then sidecar (v4) are visible in `$UsnJrnl`, and identify the build without the binary.
- Memory first, reboot never: incomplete key cleanup is only useful if someone captured RAM before the host was restarted.
- Leftovers are evidence and recovery material: `.tmp`, `.meta` and zero-length remnants must be preserved, not cleaned.
- Public ransomware code (Prince) lowers the barrier for low-ransom crews; markers inherited from such projects are lineage clues, not attribution.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A, ransomware accent). | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list (37 rows) with context and confidence. | [iocs.csv](./iocs.csv) |
| sigma/ | Four atomic Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three Defender XDR KQL hunting queries. | [kql/](./kql/) |
| yara/ | One YARA file with three rules. | [yara/](./yara/) |
| suricata/ | One Suricata file with five sids. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts H1 to H3. | [hunts/](./hunts/) |

## Sources
- [Check Point: Inside SnowSoul's Multi-Brand Ransomware Operation (2026-12-03)](https://blog.checkpoint.com/security/snowsoul-brings-multiple-ransomware-lockers-under-a-new-extortion-brand/)
- [Cyber Security News: SnowSoul Ransomware Can Destroy Original Files and Leave Victims Unable to Recover Data (2026-12-07)](https://cybersecuritynews.com/snowsoul-ransomwareyou/)
- [Threadlinqs TL-2026-7595: SnowSoul / QingLong / United Legion Ransomware (2026-12-07)](https://intel.threadlinqs.com/threat/TL-2026-7595)
- [360 Community: SnowSoul ransomware family profile (2025-09-08)](https://bbs.360.cn/thread-16168961-1-1.html)
- [Malpedia: SnowSoul actor entry](https://malpedia.caad.fkie.fraunhofer.de/actor/snowsoul)
- [CyberPress: New SnowSoul Ransomware Analysis Reveals Risk of Permanent File Loss (2026-12-07)](https://cyberpress.org/snowsoul-risks-permanent-data-loss/)
- [Help Net Security: Police dismantle crypto laundering service used by Conti and Rhysida (2026-12-07)](https://www.helpnetsecurity.com/2026/12/07/seva-crypto-laundering-service-shut-down/)
- [Check Point Research: 7th December Threat Intelligence Report (2026-12-07)](https://research.checkpoint.com/2026/7th-december-threat-intelligence-report/)
