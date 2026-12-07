# PEAK hunt H1 - Endpoint: every-minute scheduled tasks and DLL side-loading from C:\Users\Public or C:\Windows\Tasks (Patchwork BADNEWS)

> Limits: based on Group-IB "Patchwork Exposed: Revealing the Tradecraft and Operations" (2026-12-03) and The Hacker News (2026-12-07). No CVE is involved. No mutexes, user agents or registry keys are published, so persistence is hunted through scheduled tasks and file placement only. Commands below were not executed against a live estate.

## Prepare

**Hypothesis.** A Patchwork LNK stager has run on a workstation in a Pakistan / China / Sri Lanka facing organisation (government, telco, ISP, defence, research): a signed or benign-looking executable plus a malicious MinGW DLL, msvcp140.dll and vcruntime140.dll were written to `C:\Users\Public` or `C:\Windows\Tasks`, and a scheduled task named like a Google or Edge updater (GoogleReport, MicrosoftEdgeUpdateTask, GoogleTaskMachineQ, GoogleUpdateTaskMachineBA, GoogleUpdateTask, GoogleErrorReport) runs that executable every minute, side-loading the DLL that decrypts BADNEWS in memory.

**ATT&CK.** T1204.002, T1059.001, T1059.003, T1053.005, T1574.001, T1036.004, T1036.005, T1027, T1140, T1620, T1070.004.

**Data sources.** Sysmon EID 1 / 7 / 11, Security EID 4698 (task created), Microsoft-Windows-TaskScheduler/Operational EID 106 / 200 / 201, Defender XDR (DeviceProcessEvents, DeviceImageLoadEvents, DeviceFileEvents, DeviceEvents ScheduledTaskCreated), PowerShell 4104 script block logs, live response / Velociraptor.

**Linked content.** `../sigma/01_patchwork_lnk_obfuscated_powershell_download_and_task.yml`, `../sigma/02_patchwork_scheduled_task_masquerade_public_or_tasks_path.yml`, `../sigma/03_patchwork_known_sideload_pairs_from_public_or_tasks.yml`, `../kql/k2_patchwork_sideload_pairs_tasks_and_hash_sweep.kql`, `../yara/patchwork_badnews_protego_lnk_loader.yar`.

## Execute

1. Run `k2_patchwork_sideload_pairs_tasks_and_hash_sweep.kql` over 30 to 90 days. Any hash hit or pair-in-staging-folder hit is an incident, not a hunt lead.

2. Every-minute tasks are rare. Sweep all task definitions for a one-minute repetition whose action points to a user-writable folder:

```kql
// Author: Jarmi
DeviceEvents
| where Timestamp > ago(90d)
| where ActionType == "ScheduledTaskCreated"
| extend TaskName = tostring(parse_json(AdditionalFields).TaskName), TaskContent = tostring(parse_json(AdditionalFields).TaskContent)
| where TaskContent has "PT1M"
| where TaskContent matches regex @"(?i)\\(Users\\Public|Windows\\Tasks|ProgramData|AppData)\\"
| project Timestamp, DeviceName, TaskName, TaskContent, InitiatingProcessFileName, InitiatingProcessCommandLine
```

3. On a suspect host, enumerate tasks and staging folders (live response or local admin shell):

```powershell
# Author: Jarmi
Get-ScheduledTask | Where-Object { $_.Actions.Execute -match '\\Users\\Public\\|\\Windows\\Tasks\\' } |
  Select-Object TaskName, TaskPath, @{n='Exec';e={$_.Actions.Execute}}, @{n='Interval';e={$_.Triggers.Repetition.Interval}}
Get-ChildItem C:\Users\Public, C:\Windows\Tasks -File -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Extension -in '.exe','.dll','.cpl','.png','.dat','.md','.lib','.ini' } |
  Select-Object FullName, Length, CreationTime, @{n='SHA256';e={(Get-FileHash $_.FullName -Algorithm SHA256).Hash}},
                @{n='Signer';e={(Get-AuthenticodeSignature $_.FullName).SignerCertificate.Subject}}
schtasks /query /fo LIST /v | Select-String -Pattern 'GoogleReport|MicrosoftEdgeUpdateTask|GoogleTaskMachineQ|GoogleUpdateTaskMachineBA|GoogleUpdateTask|GoogleErrorReport' -Context 0,25
```

4. Pair check: a signed host (for example a Tencent-signed cef_frame.exe, NVIDIA_Share.exe, java.exe, vlc.exe, dpapimig.exe, Fondue.exe) next to a same-folder DLL that is unsigned or MinGW-built, plus a companion data file (cef.md, Nvidia.png, readme.DAT, Cisco.lib, Update.dat, sys.ini, editor.dat). Also check for msvcp140.dll / vcruntime140.dll dropped alongside. Run the loader YARA rule on the folder:

```bash
# Author: Jarmi
yara -s -r ../yara/patchwork_badnews_protego_lnk_loader.yar ./evidence/Users_Public ./evidence/Windows_Tasks
```

5. Trace back to the LNK: the stager deletes the LNK by wildcard (e.g. `*6.?n?`), so look for the RAR extraction and LNK execution in Sysmon EID 11 / DeviceFileEvents (WinRAR or 7-Zip writing a `.lnk` into Downloads or a Temp `Rar$` folder), then explorer.exe spawning powershell.exe or cmd.exe within seconds. Parse the jump lists and `%APPDATA%\Microsoft\Windows\Recent\*.lnk` (LECmd / JLECmd) for the lure name (Ufone_annual_2026, ZONG, Advisory_2026, ICASSE2026, PICT, Report_2026, Application_Form, etc.).

6. Memory: if the side-loading host is running, dump it and run rule `Patchwork_BADNEWS_Protego_Network_Strings_Memory`; BADNEWS is decrypted only in memory.

## Expected benign

- Google Update / Edge Update tasks with names such as GoogleUpdateTaskMachineCore, GoogleUpdateTaskMachineUA and MicrosoftEdgeUpdateTaskMachineCore / UA pointing to `C:\Program Files (x86)\Google\Update\` or `C:\Program Files (x86)\Microsoft\EdgeUpdate\`.
- Monitoring agents with one-minute tasks that live under Program Files and are signed by the vendor.
- `C:\Windows\Tasks` normally holds only legacy `.job` files and `SA.DAT`; an `.exe` or `.dll` there is abnormal.

## Escalation

- Any executable + DLL pair in `C:\Users\Public` or `C:\Windows\Tasks` run by a one-minute task: isolate the host, preserve memory before killing the process, open an incident (Patchwork BADNEWS suspected).
- Then pivot with H2 (network beacons) for the same host and scope the mailbox that received the RAR (compromised legitimate sender: notify that organisation).

## Act with Knowledge

**Outcome criteria.** Hunt is closed negative when no one-minute task points to a user-writable folder and no known pair exists in the staging folders across the fleet for 90 days. Positive outcome: incident opened, hashes / task names / folders added to the IOC set, Sigma rules 02 and 03 promoted from experimental to test.

**Hardening follow-up.** Alert on any PE write to `C:\Windows\Tasks`; block execution from `C:\Users\Public` with WDAC / AppLocker path rules; enable Security EID 4698 and TaskScheduler Operational logging; associate `.lnk` inside archives with mail-gateway quarantine.
