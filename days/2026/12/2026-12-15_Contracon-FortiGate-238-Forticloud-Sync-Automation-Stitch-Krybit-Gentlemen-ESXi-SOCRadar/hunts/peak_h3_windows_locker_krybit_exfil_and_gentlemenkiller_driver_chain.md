# PEAK hunt H3 - Contracon Windows locker, Krybit exfiltration client and the GentleKiller-class EDR killer driver chain

> Limits: derived from SOCRadar "Contracon ransomware, The Gentlemen, Krybit" (2026-12-10). Published: hashes of locker_phw8up.exe, kry.exe and edr.exe; locker flags (--gpo --no-admin --spread --system --T --shares --full --silent --print --wipe --keep), scheduled task names (contracon_system, UpdateSystem, UpdateUser), Run values (GupdateS HKLM, GupdateU HKCU), PsExec drop path C:\Temp\psexec.exe, anti-forensic targets; Krybit endpoints, header names, flags and upload server; six edr.exe driver names matching ESET GentleKiller. NOT published: the exact command lines the locker uses for log clearing, icacls or GPO creation; the names of the 152 killed processes / 101 services; the paths and names of the four PowerShell stagers and of the alternate data stream; driver hashes. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a Contracon affiliate reached our Windows estate, then before encryption we will see (1) a GentleKiller-class EDR killer loading one or more of eb.sys, nseckrnl.sys, vgk.sys, stpm_old.sys, stpm_new.sys, havoc.sys as a kernel service from %TEMP%, after PowerShell stagers rebuilt edr.exe from Base64 chunks (one stored in an NTFS alternate data stream); (2) Krybit (kry.exe or a renamed copy) uploading in batches to 65.108.233.211:8443 or through a local Tor SOCKS port 127.0.0.1:9050; and (3) the locker creating contracon_system / UpdateSystem / UpdateUser tasks and GupdateS / GupdateU Run values, dropping C:\Temp\psexec.exe, clearing event logs and execution artifacts, granting Everyone (S-1-1-0) full control with icacls, running powercfg /h off, and possibly creating a new "System Update" GPO.

**ATT&CK.** T1068 (BYOVD), T1562.001 (Disable or Modify Tools), T1059.001 (PowerShell), T1564.004 (NTFS File Attributes - ADS), T1041 / T1048 (Exfiltration), T1090.003 (Multi-hop Proxy - Tor), T1053.005 (Scheduled Task), T1547.001 (Run Keys), T1021.002 (SMB/Admin Shares - PsExec), T1047 (WMI), T1070.001 (Clear Windows Event Logs), T1490 (Inhibit System Recovery), T1486 (Data Encrypted for Impact).

**Data sources.** Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents` (`kql/k2_contracon_windows_locker_krybit_edr_killer_hash_tasks_drivers_log_clearing.kql`), `DeviceNetworkEvents` (`kql/k3`); Sysmon EID 1/6/11/13 via `sigma/01`, `02`, `03`, `05`; Security EID 1102, 4697, 4698, 7045 (System); GPO change auditing (Security EID 5136/5137 on DCs); Suricata sids 915010005-915010008.

**Scope window.** 30 days on EDR; 90 days for network and DC directory-service changes.

## Execute

1. Run `kql/k2`. Any Part A hash hit is an incident. Part C (driver loaded from \Temp\ with one of the six names) is the earliest pre-encryption signal - act on it immediately.
2. Kernel services from Temp (live host, read-only):

```powershell
# Author: Jarmi
Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -match '\\Temp\\' -or $_.Name -match '^(eb|nseckrnl|vgk|stpm_old|stpm_new|havoc)$' } |
  Select-Object Name, State, StartMode, PathName
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 500 | Where-Object { $_.Message -match '\\Temp\\' } |
  Select-Object TimeCreated, Message
```

3. Alternate data streams written by stagers (path not published; search user-writable folders):

```powershell
# Author: Jarmi
Get-ChildItem -Path $env:TEMP, C:\Users\Public, C:\ProgramData -Recurse -File -ErrorAction SilentlyContinue |
  ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue } |
  Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier' } | Select-Object FileName, Stream, Length
```

4. Krybit: run `sigma/05` and `kql/k3`. On hits, list processes with connections to loopback 9050 or remote 8443 and check the parent chain; the no-argument mode hides the console and self-deletes through a cmd.exe child running ping then del - hunt `cmd.exe` children of an unsigned binary with both `ping` and `del` in the command line.
5. Locker persistence and anti-forensics: run `sigma/01`, `sigma/03` and `kql/k2` Parts B and D; on DCs, review new GPOs whose display name contains "System Update" (Security EID 5137 or `Get-GPO -All | Where-Object DisplayName -like '*System Update*'`).
6. Note printing: printer spoolers with a sudden job of 666 copies on many printers is a late-stage impact signal (the locker uses Out-Printer -Copies 666).

## Act

**Success criteria.**
- Benign: no published hashes; drivers load only from System32\drivers or vendor folders (vgk.sys from Riot Vanguard is legitimate); no loopback 9050 except approved Tor users.
- Malicious: a killer driver loaded from %TEMP%, kry.exe flags or Krybit headers, any contracon_system / GupdateS / GupdateU artifact, or event-log clearing on multiple hosts within minutes.

**False positives.** Gaming PCs with Vanguard; admins using PsExec from C:\Temp; IT scripts that run powercfg /h off or wevtutil cl on images; backup tools with batch upload flags.

**Escalation / action on match.**
- A Temp-loaded killer driver means EDR may already be blind: isolate at the network layer (switch / firewall), not only through the EDR console.
- Block 65.108.233.211 and local Tor egress; preserve kry.exe and any YBRK containers to scope stolen data (each batch carries X-Batch-ID / X-File-Count).
- Expect wiped artifacts (Amcache, Prefetch, SRUM, ShimCache, BAM, ShellBags, UserAssist, jump lists, PowerShell history, RDP logs): rely on EDR cloud telemetry, network logs and memory captures for the timeline.
- Disable the "System Update" GPO, remove tasks and Run values, and add the six driver names to the vulnerable-driver blocklist (Microsoft recommended driver block rules / WDAC).

## Knowledge

The EDR killer is the decisive pre-encryption step: detect driver loads from user-writable paths and you get minutes of warning. Exfiltration tools that batch and number uploads leave countable traces (batches, file counts) that help scope a breach even after the locker wipes host artifacts. Locker anti-forensics only removes host evidence - off-host telemetry survives.
